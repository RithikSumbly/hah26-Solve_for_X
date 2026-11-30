/**
 * Sandboxed evaluation workers (security pass 5, F2). Code that evaluates untrusted event text runs in a
 * child process, not a thread: a thread shares the service's uid, file system and environment, so code
 * running in it could read the signing key file and open the database. The child is started with
 *
 *   - an EMPTY environment (no key path, no database path, no tokens),
 *   - Node's permission model (`--permission`): no file-system write, no child processes, no worker
 *     threads, no native addons, and file-system READ only for the few paths the evaluation needs
 *     (this service's source, the engine and its packages, the corpus and the rules),
 *   - the heap limits the thread had, as V8 flags,
 *   - an IPC channel as its only link to the service. Its inputs (including the certificate-only key a
 *     response worker signs with) cross that channel, never argv or the environment.
 *
 * `ProcWorker` has the small surface of a `worker_threads.Worker` the pools use, so the budget, quarantine
 * and crash handling stay as they were: `terminate()` is SIGKILL, which stops even a backtracking regular
 * expression, and an exit the pool did not ask for replaces the worker.
 *
 * Not covered by the permission model, so residual: network access from the child, and the memory of the
 * child itself (it holds the certificate-only key while it works).
 */
import { fork, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import type { WorkerInit } from "./worker.ts";

export interface WorkerLike {
  on(ev: "message", fn: (m: { type: string; [k: string]: unknown }) => void): void;
  on(ev: "error", fn: (e: Error) => void): void;
  on(ev: "exit", fn: (code: number | null) => void): void;
  postMessage(m: unknown): void;
  terminate(): Promise<unknown>;
}

const WORKER_FILE = fileURLToPath(new URL("./worker.ts", import.meta.url));

export class SandboxError extends Error {}

/** The nearest package.json at or above `dir`, or null. */
function packageJsonAbove(dir: string): string | null {
  for (let d = dir; ; d = path.dirname(d)) {
    const p = path.join(d, "package.json");
    if (fs.existsSync(p)) return p;
    if (path.dirname(d) === d) return null;
  }
}

const within = (parent: string, child: string) => {
  const rel = path.relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
};

/** Paths a worker may read. Only what evaluation needs; never the keys volume or the database directory. */
export function readAllowList(init: WorkerInit): string[] {
  const out = new Set<string>();
  const add = (p: string | null) => {
    if (p) out.add(path.resolve(p));
  };
  add(path.dirname(WORKER_FILE));
  add(packageJsonAbove(path.dirname(WORKER_FILE)));
  const entry = path.resolve(init.engineEntry);
  add(path.dirname(entry));
  const pkg = packageJsonAbove(path.dirname(entry));
  add(pkg);
  if (pkg && fs.existsSync(path.join(path.dirname(pkg), "node_modules"))) add(path.join(path.dirname(pkg), "node_modules"));
  if (init.source.kind === "files") {
    add(init.source.corpusDir);
    add(init.source.rulesDir);
  }
  return [...out];
}

/**
 * Refuses to start when any allowed path would expose a protected path (the signing key file, the
 * database, the signed head, the directories holding them). A misconfigured corpus directory must fail
 * closed, not quietly hand the key to the sandbox.
 */
export function assertSandbox(allow: string[], protect: string[]): void {
  for (const a of allow) {
    for (const p of protect) {
      if (within(a, path.resolve(p))) {
        throw new SandboxError(`Not started. The worker sandbox would be allowed to read ${path.basename(a) || a}, which holds or contains a protected path (${path.basename(p)}). Move the corpus, rules or engine away from the keys and database directories.`);
      }
    }
  }
  for (const p of [...allow, ...protect]) if (p.includes(",")) throw new SandboxError("Not started. A path used by the worker sandbox contains a comma.");
  if (!process.allowedNodeEnvironmentFlags.has("--no-experimental-sqlite")) throw new SandboxError("Not started. This Node.js cannot switch node:sqlite off in the evaluation workers (--no-experimental-sqlite), and the permission model does not gate it. Node 24 or later is required.");
  if (!process.allowedNodeEnvironmentFlags.has("--permission")) throw new SandboxError("Not started. This Node.js has no permission model (--permission); the evaluation workers cannot be sandboxed. Node 24 or later is required.");
}

export function spawnProcWorker(init: WorkerInit, limits: { maxOldMb: number; maxYoungMb: number }, protect: string[]): WorkerLike {
  const allow = readAllowList(init);
  assertSandbox(allow, protect);
  const execArgv = [
    "--permission",
    ...allow.map((p) => `--allow-fs-read=${p}`),
    `--max-old-space-size=${limits.maxOldMb}`,
    `--max-semi-space-size=${Math.max(1, Math.round(limits.maxYoungMb / 3))}`,
    // node:sqlite opens files through the C library, which the permission model does not gate: without this
    // flag worker code could open the database. The workers never need it.
    "--no-experimental-sqlite",
    "--disable-warning=ExperimentalWarning",
  ];
  const child: ChildProcess = fork(WORKER_FILE, [], { execArgv, env: {}, serialization: "advanced", stdio: ["ignore", "inherit", "inherit", "ipc"], cwd: path.dirname(WORKER_FILE) });
  const handlers: { message: ((m: { type: string }) => void)[]; error: ((e: Error) => void)[]; exit: ((c: number | null) => void)[] } = { message: [], error: [], exit: [] };
  let exited: Promise<void> = new Promise((r) => child.once("exit", () => r()));
  child.on("message", (m) => {
    for (const f of handlers.message) f(m as { type: string });
  });
  child.on("error", (e) => {
    for (const f of handlers.error) f(e);
  });
  child.on("exit", (code) => {
    for (const f of handlers.exit) f(code);
  });
  // The inputs go over the channel: the first message is the init.
  try {
    child.send({ type: "init", init, protect, allow });
  } catch (err) {
    queueMicrotask(() => handlers.error.forEach((f) => f(err as Error)));
  }
  return {
    on(ev: string, fn: never) {
      (handlers as unknown as Record<string, unknown[]>)[ev]!.push(fn);
    },
    postMessage(m: unknown) {
      if (!child.connected) return;
      try {
        child.send(m as never, (err) => {
          if (err) handlers.error.forEach((f) => f(err));
        });
      } catch (err) {
        handlers.error.forEach((f) => f(err as Error));
      }
    },
    terminate() {
      child.kill("SIGKILL");
      return exited;
    },
  } as WorkerLike;
}
