/** Playbook rules that do not touch the service: step validation, the fixed approval policy, the plan, and the Mock EDR client. */
import { createHash } from "node:crypto";

export const STEP_TYPES = ["enrich", "notify", "contain", "release"] as const;
export type StepType = (typeof STEP_TYPES)[number];
export const LOOKUPS = ["entity_risk", "coverage", "hunts"] as const;
export type Lookup = (typeof LOOKUPS)[number];
export interface Step { type: StepType; lookup?: Lookup; message?: string }

export const TARGET_SYSTEM = "Mock EDR";
export const MOCK_NOTE = "MOCK EDR: a local receiver with the same contract as a generic EDR. No vendor, nothing real is isolated.";
export const MAX_STEPS = 20;
export const MAX_DESTRUCTIVE = 5;

/**
 * The approval policy is fixed in code, not data: no playbook, request or setting can weaken it, and a step type that is not here is
 * forbidden. `approvals` is how many different people must approve before the step runs; a person who asks cannot be one of them.
 */
export const POLICY: Record<StepType, { role: "analyst"; approvals: 0 | 2; step_up: boolean; reversible: boolean; summary: string }> = {
  enrich: { role: "analyst", approvals: 0, step_up: false, reversible: false, summary: "Reads internal state. Needs the analyst role." },
  notify: { role: "analyst", approvals: 0, step_up: false, reversible: false, summary: "Queues a webhook notification. Needs the analyst role. Cannot be taken back." },
  contain: { role: "analyst", approvals: 2, step_up: true, reversible: true, summary: `Isolates the host in the ${TARGET_SYSTEM}. Needs two different approvers, each with a step-up bound to the run and the host.` },
  release: { role: "analyst", approvals: 2, step_up: true, reversible: false, summary: `Releases the host in the ${TARGET_SYSTEM}. Needs two different approvers, each with a step-up bound to the run and the host.` },
};
export const isDestructive = (t: string): boolean => t === "contain" || t === "release";

export const sha = (x: unknown): string => createHash("sha256").update(typeof x === "string" ? x : JSON.stringify(x)).digest("hex");

export function validateSteps(x: unknown): { ok: true; steps: Step[] } | { ok: false; message: string } {
  const bad = (m: string) => ({ ok: false as const, message: `Rejected. ${m}` });
  if (!Array.isArray(x) || x.length < 1) return bad("A playbook has at least one step.");
  if (x.length > MAX_STEPS) return bad(`A playbook has at most ${MAX_STEPS} steps.`);
  const out: Step[] = [];
  for (let i = 0; i < x.length; i++) {
    const s = x[i] as Record<string, unknown> | null;
    const at = `Step ${i + 1}`;
    if (!s || typeof s !== "object" || Array.isArray(s)) return bad(`${at} is not an object.`);
    const type = s.type;
    if (typeof type !== "string" || !(STEP_TYPES as readonly string[]).includes(type)) return bad(`${at} has type ${JSON.stringify(type)}; a step is one of ${STEP_TYPES.join(", ")}.`);
    const allowed = type === "enrich" ? ["type", "lookup"] : type === "notify" ? ["type", "message"] : ["type"];
    for (const k of Object.keys(s)) if (!allowed.includes(k)) return bad(`${at} (${type}) has an unknown field "${k}".`);
    if (type === "enrich") {
      if (typeof s.lookup !== "string" || !(LOOKUPS as readonly string[]).includes(s.lookup)) return bad(`${at} (enrich) needs a lookup: ${LOOKUPS.join(", ")}.`);
      out.push({ type: "enrich", lookup: s.lookup as Lookup });
    } else if (type === "notify") {
      const m = s.message === undefined ? "" : s.message;
      if (typeof m !== "string" || m.length > 500) return bad(`${at} (notify) has a message of at most 500 characters.`);
      out.push({ type: "notify", ...(m ? { message: m } : {}) });
    } else out.push({ type: type as StepType });
  }
  if (out.filter((s) => isDestructive(s.type)).length > MAX_DESTRUCTIVE) return bad(`A playbook has at most ${MAX_DESTRUCTIVE} contain or release steps.`);
  return { ok: true, steps: out };
}

export interface PlannedStep {
  n: number; type: StepType; summary: string; request: Record<string, unknown> | null; approvals_required: number; step_up: boolean;
  reversible: boolean; verification: string; target_system: string | null; mock: boolean;
}

/** What one step would do, with the exact request it would send. The same function writes the plan a dry run shows. */
export function planStep(step: Step, n: number, host: string, requestId: string, reason: string): PlannedStep {
  const pol = POLICY[step.type];
  const base = { n, type: step.type, approvals_required: pol.approvals, step_up: pol.step_up, reversible: pol.reversible };
  if (step.type === "enrich") return { ...base, summary: `Read ${step.lookup} for host ${host}. Nothing is written but the run's record.`, request: { lookup: step.lookup, host }, verification: "The lookup answered without an error.", target_system: null, mock: false };
  if (step.type === "notify") return { ...base, summary: `Queue one webhook notification (kind playbooks.notify) about host ${host}. It cannot be taken back.`, request: { kind: "playbooks.notify", message: step.message ?? "", host, run_id: requestId }, verification: "The delivery is found in the webhook outbox, or the step is marked skipped when no webhook is configured.", target_system: null, mock: false };
  const isolate = step.type === "contain";
  return {
    ...base,
    summary: `${isolate ? "Isolate" : "Release"} host ${host} in the ${TARGET_SYSTEM}. ${isolate ? "Reversible: a rollback releases it." : "Not reversible by a rollback."} Needs two different approvers.`,
    request: { method: "POST", path: `/v1/hosts/${host}/${isolate ? "isolate" : "release"}`, body: { reason, request_id: requestId } },
    verification: `Read the host back (GET /v1/hosts/${host}); it must report ${isolate ? "isolated" : "connected"}.`,
    target_system: TARGET_SYSTEM, mock: true,
  };
}

/** The step-up actions for a destructive step, and for turning the kill switch off. The identity feature knows them by these names. */
export const STEPUP_ACTION = { contain: "automation.contain", release: "automation.release", resume: "automation.resume" } as const;
/** What the confirmation to turn the kill switch off is bound to. */
export const KILL_SWITCH_TARGET = "kill-switch";
/** A host the service accepts: 1 to 128 printable characters. The identity feature checks the same rule when it binds a confirmation to a run and host. */
export const validHost = (h: string): boolean => h.length >= 1 && h.length <= 128 && !/[\x00-\x1f\x7f]/.test(h);
/** What a step-up is bound to: this run and this host. */
export const stepUpTarget = (runId: string, host: string): string => `${runId}:${host}`;

export class EdrError extends Error {}

/** A call to the Mock EDR. Refuses anything but a loopback address, and anything that does not identify itself as the mock. */
export async function edrCall(base: string, method: "GET" | "POST", path: string, body: unknown, timeoutMs: number): Promise<{ status: number; json: Record<string, unknown> }> {
  let u: URL;
  try { u = new URL(path, base); } catch { throw new EdrError("The Mock EDR address is not a valid URL."); }
  if (!["127.0.0.1", "localhost", "[::1]"].includes(u.hostname) || u.protocol !== "http:") throw new EdrError("The Mock EDR address must be a local http address (127.0.0.1, localhost or [::1]). This service never sends containment anywhere else.");
  let r: Response;
  try {
    r = await fetch(u, { method, headers: body === undefined ? {} : { "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }), redirect: "manual", signal: AbortSignal.timeout(timeoutMs) });
  } catch (e) { throw new EdrError(`The Mock EDR did not answer (${(e as Error).name === "TimeoutError" ? "timed out" : "unreachable"}).`); }
  // The loopback check above ran on the configured address only, so a redirect (which would carry the request elsewhere) is a failed call.
  if (r.status >= 300 && r.status < 400) { await r.body?.cancel().catch(() => {}); throw new EdrError(`The Mock EDR answered with a redirect (${r.status}). Redirects are not followed: containment goes only to the configured address.`); }
  let json: Record<string, unknown> = {};
  try { json = (await r.json()) as Record<string, unknown>; } catch { /* not JSON */ }
  if (json.service !== "mock-edr" || json.mock !== true) throw new EdrError("The answer did not come from the Mock EDR. Containment only talks to the mock.");
  return { status: r.status, json };
}
