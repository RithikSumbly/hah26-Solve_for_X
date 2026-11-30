/**
 * Worker pools with time budgets. The main thread never runs engine code on untrusted input; it
 * hands events to analysis workers and incidents to response workers, arms a timer per event (or per
 * response), and terminates any worker that overruns. A terminated analysis worker is replaced by an
 * initialised spare at once; the event that overran is held as a finding, never filed as normal.
 */
import { asFindings, asIdList, asNovelty, type InjectionFinding, type Novelty, type ProcEvent } from "./engine-adapter.ts";
import type { ScoringStats } from "./scoring.ts";
import type { CertifyJob, CertifyResult } from "./certify-job.ts";
import { assertSandbox, readAllowList, spawnProcWorker, type WorkerLike } from "./procworker.ts";
import type { WorkerInit } from "./worker.ts";

/** Events per worker message. Small, so a tenant's turn and a waiting free-text scan come round often. */
const CHUNK = 16;

/** `partial`: a component other than the existing ruleset failed (its result is a placeholder); the service holds the event unless a rule matched. */
export interface AnalysisOk { ok: true; novelty: Novelty; knownBy: string[]; injection: InjectionFinding[]; hits: string[]; ms: number; partial?: string; /** Rules that threw while testing this event (they did not match). */ ruleErrors?: string[]; /** How many bred rules the worker tested against this event. */ evaluated?: number }
/** Prefixes of `partial` when a worker stopped after the existing rules answered (the service maps them back to the held pattern). */
export const PARTIAL_PREFIX = { "analysis-budget-exceeded": "analysis budget exceeded", "worker-failed": "analysis worker failed" } as const;
export type HeldPattern = "analysis-budget-exceeded" | "analysis-deadline" | "worker-failed" | "engine-error" | "engine-output-malformed";
export interface AnalysisHeld { ok: false; pattern: HeldPattern; detail: string; ms: number }
export type AnalysisResult = AnalysisOk | AnalysisHeld;

interface Log { warn: (o: object, m: string) => void; error: (o: object, m: string) => void; info: (o: object, m: string) => void }

type State = "starting" | "idle" | "busy" | "dead";

interface Handle {
  n: number;
  w: WorkerLike;
  state: State;
  stats: ScoringStats | null;
  readyAt: number;
  rulesVersion: number;
  timer: NodeJS.Timeout | null;
  task: AnalyzeTask | ScanTask | RespondTask | CertifyTask | null;
  onReady: Promise<void>;
}

interface AnalyzeJob {
  kind: "analyze";
  tenant: string;
  events: ProcEvent[];
  results: (AnalysisResult | undefined)[];
  next: number;
  deadlineAt: number;
  ms: number;
  resolve: (r: { results: AnalysisResult[]; ms: number }) => void;
  deadlineTimer: NodeJS.Timeout | null;
  done: boolean;
}
interface ScanJob { kind: "scan"; text: string; resolve: (r: InjectionFinding[] | null) => void; done: boolean }
interface AnalyzeTask { kind: "analyze"; id: number; job: AnalyzeJob; start: number; end: number; cur: number; rules?: { i: number; knownBy: string[]; hits: string[]; ruleErrors: string[]; evaluated: number }; /** The bred rule the worker said it was testing when the event in flight began. */ mark?: { i: number; rule: string } }
interface ScanTask { kind: "scan"; id: number; job: ScanJob }
interface RespondTask {
  kind: "respond"; id: number;
  onEvent: (ev: unknown) => void;
  resolve: (r: RespondOutcome) => void;
  reject: (e: Error) => void;
}

interface CertifyTask {
  kind: "certify"; id: number;
  resolve: (r: CertifyResult) => void;
  reject: (e: Error) => void;
}

/** Per-event coverage from the engine (0.4.0): the group that seeded it, that group's verdict, released rules that bind it. */
export interface CoverageEntry { eventId: string; knownBy: string[]; group: number | null; verdict: string | null; boundBy: string[] }
export interface RespondOutcome { verdict: string | null; reasons: string[]; coverage: CoverageEntry[] | null; uncovered: string[]; groups: { verdict: string | null }[] }

function asCoverage(x: unknown): CoverageEntry[] | null {
  if (!Array.isArray(x) || x.length > 5000) return null;
  const ids = (v: unknown) => (Array.isArray(v) ? v.filter((s): s is string => typeof s === "string" && s.length <= 200).slice(0, 200) : []);
  const out: CoverageEntry[] = [];
  for (const c of x as Record<string, unknown>[]) {
    if (!c || typeof c !== "object" || typeof c.eventId !== "string") return null;
    out.push({
      eventId: c.eventId.slice(0, 200), knownBy: ids(c.knownBy), boundBy: ids(c.boundBy),
      group: typeof c.group === "number" && Number.isInteger(c.group) ? c.group : null,
      verdict: typeof c.verdict === "string" ? c.verdict.slice(0, 32) : null,
    });
  }
  return out;
}

const ruleIds = (x: unknown): string[] => (Array.isArray(x) ? x.filter((s): s is string => typeof s === "string" && s.length <= 200).slice(0, 50) : []);
const count = (x: unknown): number => (typeof x === "number" && Number.isInteger(x) && x >= 0 && x <= 100_000 ? x : 0);

export class BudgetError extends Error {}
export class WorkerFailed extends Error {}

let taskSeq = 0;

abstract class BasePool {
  protected readonly init: WorkerInit;
  protected readonly log: Log;
  protected readonly maxOldMb: number;
  protected fatal: string | null = null;
  protected closed = false;
  /** At least one worker of this pool finished initialising. Jobs queue while a worker is replaced. */
  protected everReady = false;
  private n = 0;
  private crashes: number[] = [];

  /** Paths no worker may read (the signing key file, the database, the signed head, the directories holding them). */
  protected readonly protect: string[];

  constructor(init: WorkerInit, log: Log, maxOldMb: number, protect: string[] = []) {
    this.init = init;
    this.log = log;
    this.maxOldMb = maxOldMb;
    this.protect = protect;
    // F2: the sandbox is checked before anything starts. A fault is a startup failure, never a worker without one.
    try {
      assertSandbox(readAllowList(init), protect);
    } catch (err) {
      this.fatal = (err as Error).message;
      this.sandboxFault = true;
      log.error({ role: init.role, reason: this.fatal }, "Worker sandbox cannot be set up. No worker starts.");
    }
  }

  private sandboxFault = false;

  get failure(): string | null {
    return this.fatal;
  }

  protected spawn(): Handle {
    let readyResolve!: () => void;
    const w: WorkerLike = this.sandboxFault
      ? { on: () => {}, postMessage: () => {}, terminate: async () => {} }
      : spawnProcWorker(this.init, { maxOldMb: this.maxOldMb, maxYoungMb: 16 }, this.protect);
    const h: Handle = {
      n: ++this.n, w, state: "starting", stats: null, readyAt: 0, rulesVersion: 0, timer: null, task: null,
      onReady: new Promise<void>((r) => (readyResolve = r)),
    };
    w.on("message", (m: { type: string; [k: string]: unknown }) => {
      if (m.type === "ready") {
        if (h.state !== "starting") return;
        h.state = "idle";
        h.stats = m.stats as ScoringStats;
        h.readyAt = Date.now();
        this.fatal = null;
        this.everReady = true;
        readyResolve();
        this.onReady(h);
      } else if (m.type === "fatal") {
        this.fatal = String(m.reason ?? "Worker failed to start.");
        this.log.error({ role: this.init.role, reason: this.fatal }, "Worker could not start.");
        h.state = "dead";
        readyResolve();
        void w.terminate();
        this.onDead(h, false);
      } else {
        this.onMessage(h, m);
      }
    });
    if (this.sandboxFault) {
      h.state = "dead";
      readyResolve();
      return h;
    }
    w.on("error", (err: Error) => {
      this.log.error({ role: this.init.role, err: err.message }, "Worker error.");
    });
    w.on("exit", () => {
      if (h.timer) clearTimeout(h.timer);
      const intentional = h.state === "dead";
      h.state = "dead";
      readyResolve();
      if (!intentional && !this.closed) {
        this.log.warn({ role: this.init.role }, "Worker exited unexpectedly. Replacing it.");
        this.onDead(h, true);
      }
    });
    return h;
  }

  /** Terminates a worker on purpose (budget overrun). */
  protected kill(h: Handle): void {
    if (h.timer) clearTimeout(h.timer);
    h.state = "dead";
    void h.w.terminate();
  }

  /** Spawn delay after crashes: a worker that keeps dying is not restarted in a hot loop. */
  protected crashDelay(): number {
    const now = Date.now();
    this.crashes = this.crashes.filter((t) => now - t < 60_000);
    this.crashes.push(now);
    return this.crashes.length > 5 ? Math.min(30_000, 1000 * (this.crashes.length - 5)) : 0;
  }

  protected abstract onReady(h: Handle): void;
  protected abstract onMessage(h: Handle, m: { type: string; [k: string]: unknown }): void;
  protected abstract onDead(h: Handle, crashed: boolean): void;
}

export interface AnalysisPoolOptions { protect?: string[]; size: number; spare: boolean; eventBudgetMs: number; maxOldMb?: number; onRuleErrors?: (errors: { id: string; message: string }[]) => void; /** A worker was stopped for time while testing this bred rule (it had told the service it was running it). */ onRuleTimeout?: (ruleId: string) => void }

export class AnalysisPool extends BasePool {
  private active: Handle[] = [];
  private spareHandle: Handle | null = null;
  /**
   * Fair queue (security pass 2, N2): free-text scans first (the control plane), then one chunk per
   * tenant in turn. One key's flood waits behind itself, not in front of every other sensor.
   */
  private scans: ScanJob[] = [];
  private tenants = new Map<string, AnalyzeJob[]>();
  private rules: { version: number; rules: { id: string; yaml: string }[] } = { version: 0, rules: [] };
  private pending = 0;
  private readonly o: AnalysisPoolOptions;
  restarts = 0;

  constructor(init: WorkerInit, log: Log, o: AnalysisPoolOptions) {
    super(init, log, o.maxOldMb ?? 256, o.protect ?? []);
    this.o = o;
  }

  async start(timeoutMs = 120_000): Promise<void> {
    for (let i = 0; i < this.o.size; i++) this.active.push(this.spawn());
    if (this.o.spare) this.spareHandle = this.spawn();
    const all = Promise.all(this.active.map((h) => h.onReady));
    await Promise.race([all, new Promise((r) => setTimeout(r, timeoutMs).unref())]);
  }

  get ready(): boolean {
    return this.everReady && !this.fatal && !this.closed;
  }

  get stats(): ScoringStats | null {
    return this.active.find((h) => h.stats)?.stats ?? null;
  }

  /** Events accepted but not yet analysed. */
  get pendingEvents(): number {
    return this.pending;
  }

  get load(): { workers: number; busy: number; spare: boolean; queued: number; pendingEvents: number; restarts: number } {
    return {
      workers: this.active.filter((h) => h.state !== "dead").length,
      busy: this.active.filter((h) => h.state === "busy").length,
      spare: this.spareHandle?.state === "idle",
      queued: this.queuedJobs,
      pendingEvents: this.pending,
      restarts: this.restarts,
    };
  }

  setRules(version: number, rules: { id: string; yaml: string }[]): void {
    this.rules = { version, rules };
    for (const h of [...this.active, ...(this.spareHandle ? [this.spareHandle] : [])]) this.pushRules(h);
  }

  private pushRules(h: Handle): void {
    if (h.state === "dead" || h.state === "starting" || h.rulesVersion === this.rules.version) return;
    h.w.postMessage({ type: "rules", version: this.rules.version, rules: this.rules.rules });
    h.rulesVersion = this.rules.version;
  }

  private get queuedJobs(): number {
    let n = this.scans.length;
    for (const q of this.tenants.values()) n += q.length;
    return n;
  }

  private enqueueJob(job: AnalyzeJob, front = false): void {
    const q = this.tenants.get(job.tenant) ?? [];
    if (front) q.unshift(job);
    else q.push(job);
    this.tenants.set(job.tenant, q);
  }

  private removeJob(job: AnalyzeJob): boolean {
    const q = this.tenants.get(job.tenant);
    const i = q ? q.indexOf(job) : -1;
    if (i < 0) return false;
    q!.splice(i, 1);
    if (q!.length === 0) this.tenants.delete(job.tenant);
    return true;
  }

  /** Next job: a scan if one waits, else the head job of the tenant whose turn it is (that tenant then goes last). */
  private nextJob(): AnalyzeJob | ScanJob | undefined {
    const s = this.scans.shift();
    if (s) return s;
    for (const [tenant, q] of this.tenants) {
      this.tenants.delete(tenant);
      const job = q.shift();
      if (q.length) this.tenants.set(tenant, q);
      if (job) return job;
    }
    return undefined;
  }

  /** Events of one tenant accepted but not yet analysed. */
  pendingFor(tenant: string): number {
    return this.pendingByTenant.get(tenant) ?? 0;
  }
  private pendingByTenant = new Map<string, number>();

  analyze(events: ProcEvent[], deadlineAt: number, tenant = "default"): Promise<{ results: AnalysisResult[]; ms: number }> {
    return new Promise((resolve) => {
      const job: AnalyzeJob = { kind: "analyze", tenant, events, results: new Array(events.length), next: 0, deadlineAt, ms: 0, resolve, deadlineTimer: null, done: false };
      this.pending += events.length;
      this.pendingByTenant.set(tenant, (this.pendingByTenant.get(tenant) ?? 0) + events.length);
      job.deadlineTimer = setTimeout(() => {
        // Still waiting in the queue at the deadline: hold what was not analysed.
        if (this.removeJob(job)) {
          this.holdRest(job, job.next, "analysis-deadline");
          this.finish(job);
        }
      }, Math.max(0, deadlineAt - Date.now()));
      job.deadlineTimer.unref();
      this.enqueueJob(job);
      this.dispatch();
    });
  }

  /** Injection scan of free text (reasons, tickets). Resolves null when the text could not be checked in time. */
  scanText(text: string): Promise<InjectionFinding[] | null> {
    return new Promise((resolve) => {
      const job: ScanJob = { kind: "scan", text, resolve: (r) => { clearTimeout(timer); resolve(r); }, done: false };
      // Never wait forever for a worker: an unchecked text is refused by the caller, not recorded.
      const timer = setTimeout(() => {
        const i = this.scans.indexOf(job);
        if (i >= 0) this.scans.splice(i, 1);
        if (!job.done) {
          job.done = true;
          resolve(null);
        }
      }, Math.max(1000, this.o.eventBudgetMs * 5));
      timer.unref();
      this.scans.push(job);
      this.dispatch();
    });
  }

  close(): void {
    this.closed = true;
    for (const h of [...this.active, ...(this.spareHandle ? [this.spareHandle] : [])]) {
      const t = h.task;
      h.task = null;
      this.kill(h);
      if (t?.kind === "analyze") {
        this.holdRest(t.job, t.cur, "worker-failed");
        this.finish(t.job);
      } else if (t?.kind === "scan") {
        t.job.done = true;
        t.job.resolve(null);
      }
    }
    for (const j of this.scans) j.resolve(null);
    this.scans = [];
    for (const q of this.tenants.values()) {
      for (const j of q) {
        this.holdRest(j, j.next, "worker-failed");
        this.finish(j);
      }
    }
    this.tenants.clear();
  }

  private held(pattern: HeldPattern, detail: string, ms = 0): AnalysisHeld {
    return { ok: false, pattern, detail, ms };
  }

  private holdRest(job: AnalyzeJob, from: number, pattern: HeldPattern): void {
    for (let i = from; i < job.events.length; i++) {
      if (!job.results[i]) {
        job.results[i] = this.held(pattern, pattern === "analysis-deadline"
          ? "Not analysed. The request reached its analysis deadline first. Held as a finding."
          : "Not analysed. The analysis worker failed. Held as a finding.");
      }
    }
    job.next = job.events.length;
  }

  private finish(job: AnalyzeJob): void {
    if (job.done) return;
    job.done = true;
    if (job.deadlineTimer) clearTimeout(job.deadlineTimer);
    this.holdRest(job, 0, "analysis-deadline");
    this.pending -= job.events.length;
    const left = (this.pendingByTenant.get(job.tenant) ?? 0) - job.events.length;
    if (left > 0) this.pendingByTenant.set(job.tenant, left);
    else this.pendingByTenant.delete(job.tenant);
    job.resolve({ results: job.results as AnalysisResult[], ms: job.ms });
  }

  private dispatch(): void {
    if (this.closed) return;
    for (const h of this.active) {
      if (h.state !== "idle") continue;
      const job = this.nextJob();
      if (!job) return;
      this.assign(h, job);
    }
  }

  private assign(h: Handle, job: AnalyzeJob | ScanJob): void {
    this.pushRules(h);
    if (job.kind === "scan") {
      const task: ScanTask = { kind: "scan", id: ++taskSeq, job };
      h.state = "busy";
      h.task = task;
      h.w.postMessage({ type: "scan", job: task.id, text: job.text });
      h.timer = setTimeout(() => this.overrun(h), this.o.eventBudgetMs);
      return;
    }
    if (Date.now() > job.deadlineAt) {
      this.holdRest(job, job.next, "analysis-deadline");
      this.finish(job);
      return this.dispatch();
    }
    const start = job.next;
    const end = Math.min(job.events.length, start + CHUNK);
    const task: AnalyzeTask = { kind: "analyze", id: ++taskSeq, job, start, end, cur: start };
    h.state = "busy";
    h.task = task;
    h.w.postMessage({ type: "analyze", job: task.id, events: job.events.slice(start, end) });
    this.arm(h);
  }

  private arm(h: Handle): void {
    if (h.timer) clearTimeout(h.timer);
    h.timer = setTimeout(() => this.overrun(h), this.o.eventBudgetMs);
  }

  protected onReady(h: Handle): void {
    this.pushRules(h);
    this.dispatch();
  }

  protected onMessage(h: Handle, m: { type: string; [k: string]: unknown }): void {
    const t = h.task;
    if (m.type === "rules_ack") {
      const errors = Array.isArray(m.errors) ? (m.errors as { id: string; message: string }[]) : [];
      if (errors.length) this.o.onRuleErrors?.(errors);
      return;
    }
    if (m.type === "rules_result" && t?.kind === "analyze" && m.job === t.id) {
      const i = t.start + Number(m.i);
      const knownBy = asIdList(m.knownBy);
      const hits = asIdList(m.hits);
      if (i === t.cur && knownBy && hits) {
        t.rules = { i, knownBy, hits, ruleErrors: ruleIds(m.ruleErrors), evaluated: count(m.evaluated) };
        t.mark = undefined;
        // Each half has its own budget: the rules had theirs; novelty and the scan get a fresh one.
        this.arm(h);
      }
      return;
    }
    if (m.type === "rule_mark" && t?.kind === "analyze" && m.job === t.id) {
      const i = t.start + Number(m.i);
      if (i === t.cur && typeof m.rule === "string" && m.rule.length <= 200) t.mark = { i, rule: m.rule };
      return;
    }
    if (m.type === "result" && t?.kind === "analyze" && m.job === t.id) {
      const i = t.start + Number(m.i);
      if (!(i >= t.start && i < t.end)) return;
      const ms = typeof m.ms === "number" && Number.isFinite(m.ms) ? m.ms : 0;
      t.job.ms += ms;
      t.job.results[i] = this.validate(m, ms);
      t.cur = i + 1;
      t.rules = undefined;
      t.mark = undefined;
      if (t.cur < t.end && Date.now() > t.job.deadlineAt) {
        // Past the request deadline mid-chunk: stop this worker rather than finish work nobody will read.
        this.kill(h);
        this.restarts++;
        this.holdRest(t.job, t.cur, "analysis-deadline");
        h.task = null;
        this.finish(t.job);
        this.replace(h);
        return;
      }
      if (t.cur < t.end) this.arm(h);
      else if (h.timer) clearTimeout(h.timer);
      return;
    }
    if (m.type === "done" && t?.kind === "analyze" && m.job === t.id) {
      if (h.timer) clearTimeout(h.timer);
      h.state = "idle";
      h.task = null;
      t.job.next = t.end;
      if (t.job.next < t.job.events.length) this.enqueueJob(t.job, true);
      else this.finish(t.job);
      this.dispatch();
      return;
    }
    if (m.type === "scan_result" && t?.kind === "scan" && m.job === t.id) {
      if (h.timer) clearTimeout(h.timer);
      h.state = "idle";
      h.task = null;
      t.job.done = true;
      t.job.resolve(m.error ? null : asFindings(m.findings));
      this.dispatch();
    }
  }

  /** The trust boundary: what came back from engine code is checked before the service reads it. */
  private validate(m: { [k: string]: unknown }, ms: number): AnalysisResult {
    if (m.ok !== true) return this.held("engine-error", `Not analysed. The engine failed on this event (${String(m.error ?? "no message").slice(0, 160)}). Held as a finding.`, ms);
    const partial = typeof m.partial === "string" && m.partial ? m.partial.slice(0, 300) : null;
    const knownBy = asIdList(m.knownBy);
    const hits = asIdList(m.hits);
    let novelty = asNovelty(m.novelty);
    let injection = asFindings(m.injection);
    if (!knownBy || !hits) {
      return this.held("engine-output-malformed", "Not analysed. The engine's answer did not match the contract. Held as a finding, never filed as normal.", ms);
    }
    if (partial || !novelty || !injection) {
      // The existing ruleset ran; the rest did not answer usably. Placeholders, flagged, never "self".
      novelty = novelty ?? { score: 0, novel: false, reasons: [] };
      injection = injection ?? [];
      return { ok: true, novelty, knownBy, injection, hits, ms, ruleErrors: ruleIds(m.ruleErrors), evaluated: count(m.evaluated), partial: partial ?? "the engine's novelty or injection answer did not match the contract" };
    }
    return { ok: true, novelty, knownBy, injection, hits, ms, ruleErrors: ruleIds(m.ruleErrors), evaluated: count(m.evaluated) };
  }

  /**
   * The existing rules already answered for the event in flight (P3-1): a partial result carrying their
   * answer, so a known attack is filed known and an unmatched one is held with the reason.
   */
  private afterRules(t: AnalyzeTask, pattern: HeldPattern, why: string, ms: number): AnalysisOk | null {
    if (!t.rules || t.rules.i !== t.cur) return null;
    const r = t.rules;
    t.rules = undefined;
    return { ok: true, novelty: { score: 0, novel: false, reasons: [] }, knownBy: r.knownBy, injection: [], hits: r.hits, ms, ruleErrors: r.ruleErrors, evaluated: r.evaluated, partial: `${PARTIAL_PREFIX[pattern as "analysis-budget-exceeded" | "worker-failed"]}: the existing rules ran, then it ${why} before novelty and the injection scan finished` };
  }

  private overrun(h: Handle): void {
    const t = h.task;
    if (!t || h.state !== "busy") return;
    this.kill(h);
    this.restarts++;
    h.task = null;
    if (t.kind === "scan") {
      t.job.done = true;
      t.job.resolve(null);
    } else if (t.kind === "analyze") {
      // The worker said which bred rule it was testing; no answer for this event's rules yet means that rule ran out of time.
      if (t.mark && t.mark.i === t.cur && !t.rules) this.o.onRuleTimeout?.(t.mark.rule);
      const ms = this.o.eventBudgetMs;
      t.job.ms += ms;
      t.job.results[t.cur] = this.afterRules(t, "analysis-budget-exceeded", `ran past its ${this.o.eventBudgetMs} ms budget, so the worker was stopped`, ms)
        ?? this.held("analysis-budget-exceeded", `Not analysed. It ran past its ${this.o.eventBudgetMs} ms budget, so the worker was stopped. Held as a finding.`, ms);
      t.job.next = t.cur + 1;
      if (t.job.next < t.job.events.length) this.enqueueJob(t.job, true);
      else this.finish(t.job);
    }
    this.log.warn({ budget_ms: this.o.eventBudgetMs }, "Analysis over budget. Worker stopped and replaced.");
    this.replace(h);
  }

  protected onDead(h: Handle, crashed: boolean): void {
    const t = h.task;
    h.task = null;
    if (t?.kind === "analyze") {
      t.job.results[t.cur] = this.afterRules(t, "worker-failed", "the analysis worker stopped (for example out of memory)", 0)
        ?? this.held("worker-failed", "Not analysed. The analysis worker stopped while reading this event. Held as a finding.");
      t.job.next = t.cur + 1;
      if (t.job.next < t.job.events.length) this.enqueueJob(t.job, true);
      else this.finish(t.job);
    } else if (t?.kind === "scan") {
      t.job.done = true;
      t.job.resolve(null);
    }
    if (crashed) this.restarts++;
    if (h === this.spareHandle) {
      this.spareHandle = null;
      if (crashed && !this.closed && !this.fatal) setTimeout(() => this.spawnSpare(), this.crashDelay()).unref();
      return;
    }
    if (!this.fatal) this.replace(h);
  }

  private spawnSpare(): void {
    if (this.closed || !this.o.spare || this.spareHandle) return;
    this.spareHandle = this.spawn();
  }

  private replace(dead: Handle): void {
    if (this.closed) return;
    const i = this.active.indexOf(dead);
    if (i < 0) return;
    if (this.spareHandle && this.spareHandle.state === "idle") {
      this.active[i] = this.spareHandle;
      this.spareHandle = null;
      this.spawnSpare();
      this.dispatch();
      return;
    }
    const delay = this.crashDelay();
    const spawnNow = () => {
      if (this.closed) return;
      this.active[i] = this.spawn();
    };
    if (delay) {
      // Keep the slot dead until the delay passes; the queue waits or reaches its deadline.
      setTimeout(spawnNow, delay).unref();
    } else spawnNow();
  }
}

export interface ResponsePoolOptions { protect?: string[]; size: number; budgetMs: number; maxOldMb?: number; /** Time budget of one rule certification (default: the response budget). */ certifyBudgetMs?: number }

export class ResponsePool extends BasePool {
  private workers: Handle[] = [];
  private waiters: (() => void)[] = [];
  private readonly o: ResponsePoolOptions;
  restarts = 0;

  constructor(init: WorkerInit, log: Log, o: ResponsePoolOptions) {
    super(init, log, o.maxOldMb ?? 512, o.protect ?? []);
    this.o = o;
  }

  async start(timeoutMs = 120_000): Promise<void> {
    for (let i = 0; i < this.o.size; i++) this.workers.push(this.spawn());
    await Promise.race([Promise.all(this.workers.map((h) => h.onReady)), new Promise((r) => setTimeout(r, timeoutMs).unref())]);
  }

  get ready(): boolean {
    return this.everReady && !this.fatal && !this.closed;
  }

  get idleCount(): number {
    return this.workers.filter((h) => h.state === "idle").length;
  }

  get busyCount(): number {
    return this.workers.filter((h) => h.state === "busy").length;
  }

  get stats(): ScoringStats | null {
    return this.workers.find((h) => h.stats)?.stats ?? null;
  }

  close(): void {
    this.closed = true;
    for (const h of this.workers) {
      const t = h.task;
      this.kill(h);
      if (t?.kind === "respond" || t?.kind === "certify") t.reject(new WorkerFailed("The service is shutting down."));
    }
  }

  /** Runs one immune response in a worker under the response budget. Streams engine events to `onEvent`. */
  run(incident: ProcEvent[], seed: number, onEvent: (ev: unknown) => void): Promise<RespondOutcome> {
    const h = this.workers.find((x) => x.state === "idle");
    if (!h) return Promise.reject(new WorkerFailed("No response worker is free."));
    return new Promise((resolve, reject) => {
      const task: RespondTask = { kind: "respond", id: ++taskSeq, onEvent, resolve, reject };
      h.state = "busy";
      h.task = task;
      h.w.postMessage({ type: "respond", job: task.id, incident, seed });
      h.timer = setTimeout(() => {
        if (h.task !== task) return;
        this.kill(h);
        this.restarts++;
        h.task = null;
        reject(new BudgetError(`The response ran past its ${Math.round(this.o.budgetMs / 1000)} s budget and was stopped.`));
        this.replaceWorker(h, 0);
      }, this.o.budgetMs);
    });
  }

  /**
   * Certifies a proposed rule text in a sandboxed response worker (the one holding the certificate-only key), under a time budget.
   * Waits for a free worker up to `waitMs`; a worker that overruns is killed and replaced, as a response worker is.
   */
  async certify(spec: CertifyJob, o: { waitMs?: number; budgetMs?: number } = {}): Promise<CertifyResult> {
    const until = Date.now() + (o.waitMs ?? 120_000);
    let h: Handle | undefined;
    for (;;) {
      if (this.closed) throw new WorkerFailed("The service is shutting down.");
      h = this.workers.find((x) => x.state === "idle");
      if (h) break;
      if (Date.now() > until) throw new WorkerFailed("No certification worker was free in time.");
      await Promise.race([this.whenIdle(), new Promise((r) => setTimeout(r, 500).unref())]);
      // whenIdle resolves at once when a worker is idle; yield so a claimed worker is not found twice.
      await new Promise((r) => setImmediate(r));
    }
    const worker = h;
    const budget = Math.min(o.budgetMs ?? this.o.certifyBudgetMs ?? this.o.budgetMs, this.o.budgetMs);
    return new Promise((resolve, reject) => {
      const task: CertifyTask = { kind: "certify", id: ++taskSeq, resolve, reject };
      worker.state = "busy";
      worker.task = task;
      worker.w.postMessage({ type: "certify", job: task.id, spec });
      worker.timer = setTimeout(() => {
        if (worker.task !== task) return;
        this.kill(worker);
        this.restarts++;
        worker.task = null;
        reject(new BudgetError(`The certification ran past its ${Math.round(budget / 1000)} s budget and was stopped.`));
        this.replaceWorker(worker, 0);
      }, budget);
    });
  }

  /** Resolves when a worker is idle (or the pool is closed). */
  whenIdle(): Promise<void> {
    if (this.idleCount > 0 || this.closed) return Promise.resolve();
    return new Promise((r) => this.waiters.push(r));
  }

  private wake(): void {
    const ws = this.waiters;
    this.waiters = [];
    for (const w of ws) w();
  }

  protected onReady(_h: Handle): void {
    this.wake();
  }

  protected onMessage(h: Handle, m: { type: string; [k: string]: unknown }): void {
    const t = h.task;
    if (t && t.kind === "certify" && m.job === t.id && (m.type === "certify_done" || m.type === "certify_error")) {
      if (h.timer) clearTimeout(h.timer);
      h.state = "idle";
      h.task = null;
      if (m.type === "certify_done" && m.result && typeof m.result === "object") t.resolve(m.result as CertifyResult);
      else t.reject(new Error(String(m.message ?? "The certification failed.")));
      this.wake();
      return;
    }
    if (!t || t.kind !== "respond" || m.job !== t.id) return;
    if (m.type === "event") {
      try {
        t.onEvent(m.ev);
      } catch (err) {
        this.log.error({ err: (err as Error).message }, "Response event handler failed.");
      }
    } else if (m.type === "respond_done") {
      if (h.timer) clearTimeout(h.timer);
      h.state = "idle";
      h.task = null;
      t.resolve({
        verdict: typeof m.verdict === "string" ? m.verdict : null,
        reasons: Array.isArray(m.reasons) ? (m.reasons as string[]).slice(0, 50) : [],
        coverage: asCoverage(m.coverage),
        uncovered: Array.isArray(m.uncovered) ? (m.uncovered as unknown[]).filter((s): s is string => typeof s === "string").slice(0, 5000) : [],
        groups: Array.isArray(m.groups) ? (m.groups as { verdict?: unknown }[]).slice(0, 64).map((g) => ({ verdict: typeof g?.verdict === "string" ? g.verdict : null })) : [],
      });
      this.wake();
    } else if (m.type === "respond_error") {
      if (h.timer) clearTimeout(h.timer);
      h.state = "idle";
      h.task = null;
      t.reject(new Error(String(m.message ?? "The engine failed.")));
      this.wake();
    }
  }

  protected onDead(h: Handle, crashed: boolean): void {
    const t = h.task;
    h.task = null;
    if (t?.kind === "respond" || t?.kind === "certify") t.reject(new WorkerFailed("The response worker stopped."));
    if (crashed) this.restarts++;
    if (!this.fatal) this.replaceWorker(h, crashed ? this.crashDelay() : 0);
  }

  private replaceWorker(dead: Handle, delay: number): void {
    if (this.closed) return;
    const i = this.workers.indexOf(dead);
    if (i < 0) return;
    const go = () => {
      if (this.closed) return;
      this.workers[i] = this.spawn();
    };
    if (delay) setTimeout(go, delay).unref();
    else go();
  }
}
