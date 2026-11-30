/**
 * Runs one external job as a seam job: an array of arguments (never a shell string), a timeout, a size cap, a minimal
 * environment, and one job at a time per process so a burst of requests cannot start a burst of heavy children.
 *
 * Each child is its own process group and a timeout kills the group, so a grandchild (the `python` that `uv run` starts, the `node`
 * a harness script starts) does not outlive the answer. The queue is bounded: at most MAX_WAITING jobs wait behind the running one,
 * and one caller (`actor`) has one job running or waiting at a time. Beyond that the job is refused as "busy" at once.
 */
import { spawn } from "node:child_process";

export class JobError extends Error {
  readonly kind: "timeout" | "failed" | "missing" | "busy";
  constructor(kind: "timeout" | "failed" | "missing" | "busy", message: string) {
    super(message);
    this.kind = kind;
  }
}

/** Jobs allowed to wait behind the one running. */
export const MAX_WAITING = 4;
const MAX_BUFFER = 64 * 1024 * 1024;

/** One lane per tenant (platform mode runs several tenants in one process; a shared lane would let one starve the rest). Single-tenant mode has the one lane "". */
interface Lane { chain: Promise<unknown>; queued: number; byActor: Set<string> }
const lanes = new Map<string, Lane>();
const laneOf = (tenant?: string): Lane => {
  const k = tenant ?? "";
  let l = lanes.get(k);
  if (!l) { l = { chain: Promise.resolve(), queued: 0, byActor: new Set() }; lanes.set(k, l); }
  return l;
};

/** The refusal `runJob` would give right now for this caller, or null. A caller that must refuse before it claims anything asks first. */
export function admit(actor?: string, tenant?: string): JobError | null {
  const { queued, byActor } = laneOf(tenant);
  if (queued >= MAX_WAITING + 1) return new JobError("busy", `${MAX_WAITING + 1} jobs are already running or waiting, the queue is full`);
  if (actor && byActor.has(actor)) return new JobError("busy", "you already have a job running or waiting, one at a time per caller");
  return null;
}

export function runJob(cmd: string, args: string[], o: { cwd: string; timeoutMs: number; env?: Record<string, string>; actor?: string; tenant?: string }): Promise<{ stdout: string; stderr: string; code: number }> {
  const refused = admit(o.actor, o.tenant);
  if (refused) return Promise.reject(refused);
  const L = laneOf(o.tenant);
  L.queued++;
  if (o.actor) L.byActor.add(o.actor);
  const release = () => { L.queued--; if (o.actor) L.byActor.delete(o.actor); if (L.queued === 0 && o.tenant !== undefined) lanes.delete(o.tenant); };

  const go = () =>
    new Promise<{ stdout: string; stderr: string; code: number }>((resolve, reject) => {
      const env: Record<string, string> = { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "", ...(o.env ?? {}) };
      const child = spawn(cmd, args, { cwd: o.cwd, env, detached: true, stdio: ["ignore", "pipe", "pipe"] });
      const out: Buffer[] = [];
      const err: Buffer[] = [];
      let size = 0;
      let settled = false;
      let why: "timeout" | "buffer" | null = null;
      const killGroup = () => {
        try { if (child.pid) process.kill(-child.pid, "SIGKILL"); } catch { try { child.kill("SIGKILL"); } catch { /* already gone */ } }
      };
      const finish = (fn: () => void) => { if (settled) return; settled = true; clearTimeout(timer); fn(); };
      const timer = setTimeout(() => { why = "timeout"; killGroup(); }, o.timeoutMs);
      const take = (into: Buffer[]) => (c: Buffer) => { size += c.length; if (size > MAX_BUFFER) { why = "buffer"; killGroup(); } else into.push(c); };
      child.stdout.on("data", take(out));
      child.stderr.on("data", take(err));
      child.on("error", (e: NodeJS.ErrnoException) => finish(() => reject(e.code === "ENOENT" ? new JobError("missing", `${cmd} is not installed on this host`) : new JobError("failed", `${cmd} failed: ${String(e.message).slice(0, 200)}`))));
      child.on("close", (code) => {
        // Whatever the child leaves in its group goes with it, finished or not.
        killGroup();
        finish(() => {
          if (why === "timeout") return reject(new JobError("timeout", `${cmd} did not finish in ${Math.round(o.timeoutMs / 1000)} s`));
          if (why === "buffer") return reject(new JobError("failed", `${cmd} failed: output larger than the limit`));
          resolve({ stdout: Buffer.concat(out).toString("utf8"), stderr: Buffer.concat(err).toString("utf8"), code: code ?? 1 });
        });
      });
    });
  const next = L.chain.then(go, go).finally(release);
  L.chain = next.catch(() => undefined);
  return next;
}
