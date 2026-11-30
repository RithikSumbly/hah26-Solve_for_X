/**
 * Child-process entry. Every evaluation of untrusted event text happens here, never on the thread that serves
 * HTTP, and (security pass 5, F2) never in the service's own process: the pools start this file as a sandboxed
 * child (procworker.ts: empty environment, Node's permission model, an IPC channel). The service holds the time
 * budget and kills a worker that runs over it (SIGKILL stops even a backtracking regular expression), so one
 * hostile event costs one worker restart, not the service, and code that gets to run here cannot read the key
 * file, open the database, write a file or start a process.
 */
import { loadEngine, type CompiledRule, type Engine, type ImmuneContext, type ProcEvent } from "./engine-adapter.ts";
import { certifyProposedRule, type CertifyJob } from "./certify-job.ts";
import { loadScoringInputs, type ScoringSource } from "./scoring.ts";

export interface WorkerInit {
  role: "analysis" | "response";
  engineEntry: string;
  source: ScoringSource;
  seed: number;
  /** Certificate signing seed (hex); response workers only. */
  signingKey: string | null;
  /** The operator's provenance note (MITHRIDATE_SELF_PROVENANCE), read by the service: the worker's environment is empty. */
  selfNote?: string | null;
}

type InMsg =
  | { type: "rules"; version: number; rules: { id: string; yaml: string }[] }
  | { type: "analyze"; job: number; events: ProcEvent[] }
  | { type: "scan"; job: number; text: string }
  | { type: "respond"; job: number; incident: ProcEvent[]; seed: number }
  | { type: "certify"; job: number; spec: CertifyJob };

/**
 * This file runs only as a sandboxed child process (see procworker.ts): empty environment, Node's permission
 * model, an IPC channel to the service. The first message carries the init; nothing secret is in argv or env.
 */
const send = process.send?.bind(process);
if (!send) throw new Error("worker.ts is a child process entry point.");
const post = (m: unknown): void => void send(m as never);
let init!: WorkerInit;
// The service is gone: do not outlive it.
process.on("disconnect", () => process.exit(0));

let engine: Engine | null = null;
let ctx: ImmuneContext | null = null;
let existing: CompiledRule[] = [];
const bred = new Map<string, { yaml: string; test: (e: ProcEvent) => boolean }>();
/** Rules that once took long to evaluate: the service is told which rule is running before each, so a stop for time can name it. */
const slow = new Set<string>();
const SLOW_MS = 20;
const MARK_ALL_UP_TO = 16;
const MAX_ERROR_IDS = 50;

function message(err: unknown): string {
  return err instanceof Error ? err.message.split("\n")[0]!.slice(0, 300) : String(err).slice(0, 300);
}

/** The sandbox the service asked for is in force: no write, no child, no worker, no read of any protected path. */
function sandboxProblem(protect: string[]): string | null {
  const perm = (process as unknown as { permission?: { has(scope: string, ref?: string): boolean } }).permission;
  if (!perm) return "the permission model is not active in the worker";
  if (perm.has("fs.write") || perm.has("child") || perm.has("worker") || perm.has("addon")) return "the worker holds a permission it must not (write, child, worker or addon)";
  for (const p of protect) if (perm.has("fs.read", p)) return "the worker could read a protected path";
  // macOS adds __CF_USER_TEXT_ENCODING to every process it starts; nothing else may be there.
  if (Object.keys(process.env).some((k) => k !== "__CF_USER_TEXT_ENCODING")) return "the worker's environment is not empty";
  return null;
}

async function start(protect: string[]): Promise<void> {
  const t0 = performance.now();
  const bad = sandboxProblem(protect);
  if (bad) return post({ type: "fatal", reason: `Worker sandbox not in force: ${bad}.` });
  const loaded = await loadEngine(init.engineEntry);
  if (!loaded.engine) return post({ type: "fatal", reason: loaded.reason });
  engine = loaded.engine;
  const inputs = loadScoringInputs(init.source, { holdout: init.role === "response", note: init.selfNote ?? null });
  if ("problem" in inputs) return post({ type: "fatal", reason: inputs.problem });
  try {
    ctx = engine.createContext({
      seed: init.seed,
      benignTrain: inputs.benignTrain,
      benignHoldout: inputs.benignHoldout,
      rules: inputs.rules,
      signingKey: init.role === "response" ? init.signingKey : null,
      selfProvenance: inputs.selfProvenance,
    });
  } catch (err) {
    return post({ type: "fatal", reason: `Context not built: ${message(err)}` });
  }
  existing = ctx.ruleset.rules;
  const stats = {
    benignEvents: inputs.benignTrain.length,
    holdoutEvents: inputs.benignHoldout.length,
    existingRules: ctx.ruleset.rules.length,
    unsupportedRules: Array.isArray(ctx.ruleset.issues) ? ctx.ruleset.issues.length : 0,
  };
  // An analysis worker needs only the fitted baseline and the compiled ruleset: let the raw events go.
  if (init.role === "analysis") ctx = { seed: ctx.seed, baseline: ctx.baseline, ruleset: ctx.ruleset };
  post({
    type: "ready",
    ms: Math.round(performance.now() - t0),
    stats,
  });
}

function setRules(version: number, rules: { id: string; yaml: string }[]): void {
  const errors: { id: string; message: string }[] = [];
  const keep = new Set(rules.map((r) => r.id));
  for (const id of [...bred.keys()]) if (!keep.has(id)) bred.delete(id);
  for (const r of rules) {
    const have = bred.get(r.id);
    if (have && have.yaml === r.yaml) continue;
    try {
      bred.set(r.id, { yaml: r.yaml, test: engine!.compile(engine!.parseSigma(r.yaml)) });
    } catch (err) {
      bred.delete(r.id);
      errors.push({ id: r.id, message: message(err) });
    }
  }
  post({ type: "rules_ack", version, errors });
}

/**
 * Each component runs on its own (security pass 2, N13): the existing ruleset first, so an exception
 * in novelty scoring or the injection scan never skips SigmaHQ matching for the event.
 */
function analyze(job: number, events: ProcEvent[]): void {
  for (let i = 0; i < events.length; i++) {
    const e = events[i]!;
    const t = performance.now();
    const errors: string[] = [];
    let knownBy: string[] | null = null;
    let novelty: unknown = null;
    let injection: unknown = null;
    try {
      knownBy = engine!.knownBy(existing, e);
    } catch (err) {
      errors.push(`existing rules: ${message(err)}`);
    }
    const hits: string[] = [];
    const ruleErrors: string[] = [];
    const markAll = bred.size <= MARK_ALL_UP_TO;
    for (const [id, r] of bred) {
      if (markAll || slow.has(id)) post({ type: "rule_mark", job, i, rule: id });
      const t1 = performance.now();
      try {
        if (r.test(e)) hits.push(id);
      } catch {
        /* a throwing rule does not match; the service is told it errored */
        if (ruleErrors.length < MAX_ERROR_IDS) ruleErrors.push(id);
      }
      if (performance.now() - t1 > SLOW_MS) slow.add(id);
    }
    // Security pass 3, P3-1: the rule results cross to the main thread before novelty and the scan run,
    // so a worker stopped for time or memory later in this event loses only those components. A known
    // attack stays known.
    if (knownBy !== null) post({ type: "rules_result", job, i, knownBy, hits, ruleErrors, evaluated: bred.size, ms: performance.now() - t });
    try {
      novelty = engine!.noveltyScore(ctx!.baseline, e);
    } catch (err) {
      errors.push(`novelty: ${message(err)}`);
    }
    try {
      injection = engine!.scanInjection(e);
    } catch (err) {
      errors.push(`injection scan: ${message(err)}`);
    }
    if (knownBy === null) post({ type: "result", job, i, ok: false, error: errors.join("; "), ms: performance.now() - t });
    else post({ type: "result", job, i, ok: true, novelty, knownBy, injection: injection ?? [], hits, ruleErrors, evaluated: bred.size, partial: errors.length ? errors.join("; ") : null, ms: performance.now() - t });
  }
  post({ type: "done", job });
}

function scan(job: number, text: string): void {
  try {
    const pseudo = { id: "free-text", UtcTime: "", Image: "", CommandLine: text, _source: "free-text", _label: "unknown" } as ProcEvent;
    post({ type: "scan_result", job, findings: engine!.scanInjection(pseudo) });
  } catch (err) {
    post({ type: "scan_result", job, error: message(err) });
  }
}

async function respond(job: number, incident: ProcEvent[], seed: number): Promise<void> {
  try {
    const gen = engine!.respond(incident, { ...ctx!, seed });
    for (;;) {
      const r = await gen.next();
      if (r.done) {
        const v = (r.value ?? {}) as { verdict?: unknown; reasons?: unknown; coverage?: unknown; uncovered?: unknown; groups?: unknown };
        // Engine 0.4.0: per-event coverage and the ids no group bred (plain data; checked on the main thread).
        let extra: { coverage?: unknown; uncovered?: unknown; groups?: unknown } = {};
        try {
          extra = JSON.parse(JSON.stringify({
            coverage: v.coverage,
            uncovered: v.uncovered,
            groups: Array.isArray(v.groups) ? (v.groups as { verdict?: unknown }[]).map((g) => ({ verdict: g?.verdict ?? null })) : undefined,
          }));
        } catch {
          extra = {};
        }
        post({ type: "respond_done", job, verdict: typeof v.verdict === "string" ? v.verdict : null, reasons: Array.isArray(v.reasons) ? v.reasons.filter((x) => typeof x === "string") : [], ...extra });
        return;
      }
      // Plain data only: whatever the engine yields crosses as JSON.
      let ev: unknown;
      try {
        ev = JSON.parse(JSON.stringify(r.value));
      } catch {
        ev = { type: "trace", t: 0, stage: "worker", message: "An engine event could not be serialised and was withheld." };
      }
      post({ type: "event", job, ev });
    }
  } catch (err) {
    post({ type: "respond_error", job, message: message(err) });
  }
}

/** Certifies one proposed rule text with the engine's gate, signing with this response worker's certificate-only key. */
async function certify(job: number, spec: CertifyJob): Promise<void> {
  try {
    if (init.role !== "response") return post({ type: "certify_error", job, message: "Only a response worker certifies." });
    post({ type: "certify_done", job, result: await certifyProposedRule(init, ctx, spec) });
  } catch (err) {
    post({ type: "certify_error", job, message: message(err) });
  }
}

process.on("message", (m: InMsg | { type: "init"; init: WorkerInit; protect: string[] }) => {
  if (m.type === "init") {
    if (init) return;
    init = m.init;
    start(m.protect).catch((err) => post({ type: "fatal", reason: `Worker failed to start: ${message(err)}` }));
    return;
  }
  if (!engine || !ctx) return;
  if (m.type === "rules") setRules(m.version, m.rules);
  else if (m.type === "analyze") analyze(m.job, m.events);
  else if (m.type === "scan") scan(m.job, m.text);
  else if (m.type === "respond") void respond(m.job, m.incident, m.seed);
  else if (m.type === "certify") void certify(m.job, m.spec);
});

