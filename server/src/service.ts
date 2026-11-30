import { createHash, randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import path from "node:path";
import { actorOf, APPROVER_KEY_REVOKED, hostsOf, keyIsActive, keyNeedsSeal, normalizePerson, roleAtLeast, sealMessage, type KeyRow, type Principal } from "./auth.ts";
import { canaryDefinition, CanaryMembership, definitionIsEmpty, describeDefinition, isComparableHost, normalizeHost, type CanaryDefinition } from "./canary.ts";
import type { Config } from "./config.ts";
import type { Db, Store } from "./db.ts";
import {
  asCertificate, asImmuneEvent, publicReason, type ApprovalToken, type Certificate, type Engine, type ImmuneEvent, type InjectionFinding,
  type ProcEvent, type RingStateLike,
} from "./engine-adapter.ts";
import { behaviourSignature, normalizeEvent, parseBody, type ServiceFinding } from "./ingest.ts";
import { AuditLedger, BREAK_ACCEPTED_KIND, MIGRATION_KIND, MIGRATION_OVERRIDE_KIND, type LedgerVerify } from "./ledger.ts";
import { Lru, RateLimiter } from "./limits.ts";
import { AnalysisPool, BudgetError, PARTIAL_PREFIX, ResponsePool, WorkerFailed, type AnalysisOk, type AnalysisResult, type CoverageEntry } from "./pool.ts";
import { Retrohunter, type RetrohuntRow } from "./retrohunt.ts";
import { sourceProblem, type ScoringSource } from "./scoring.ts";
import { ed25519Verify, keyIdOf, type KeyRing } from "./signing.ts";
import { checkTicket, cleanText } from "./text.ts";
import type { Webhooks } from "./webhook.ts";

export const RINGS = ["shadow", "canary", "enforce"] as const;
export type Ring = (typeof RINGS)[number];

export class ServiceError extends Error {
  readonly status: number;
  readonly code: string;
  readonly retryAfter: number | undefined;
  /** Evidence sent with the refusal (for example the retrohunt hits that block a promotion). */
  readonly details: Record<string, unknown> | undefined;
  constructor(status: number, code: string, message: string, retryAfter?: number, details?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
    this.details = details;
  }
}

export interface RuleRow {
  id: string; response_id: string; yaml: string; title: string | null; ring: Ring; paused: number; pinned: number;
  retired: number; certificate_id: string | null; created_at: string; version: number; yaml_sha256: string | null;
  integrity: string; integrity_reason: string | null; canary_at: string | null; canary_by: string | null; canary_group: string | null;
  state_version: number; state_sig: string | null; quarantined_at: string | null; quarantine_reason: string | null;
}
export type Listener = (seq: number, ev: ImmuneEvent) => void;

interface Log { error: (o: object, m: string) => void; warn: (o: object, m: string) => void; info: (o: object, m: string) => void }

export interface ServiceDeps {
  store: Store;
  cfg: Config;
  engine: Engine | null;
  engineReason: string | null;
  engineEntry: string;
  keys: KeyRing | null;
  keyReason: string | null;
  source: ScoringSource;
  webhooks: Webhooks;
  log: Log;
}

const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const personOf = (p: Principal) => p.person ?? normalizePerson(p.label);
/** Same person: compared by person identity; older records that hold a label are compared case-folded. */
const sameDuty = (person: string, label: string, recorded: string | null) =>
  !!recorded && (normalizePerson(recorded) === person || normalizePerson(recorded) === normalizePerson(label));
const nowIso = () => new Date().toISOString();
const MAX_RESPONSES_PER_REQUEST = 4;
/** Restarts in a row that a running response survives before it is failed (P3-13). */
const MAX_INTERRUPTIONS = 10;
/**
 * The program an event runs, as the engine groups seeds: OriginalFileName, else the Image file name.
 * The service uses the engine's own `programIdentity` when the engine exports it (0.4.1, P3-11), so
 * the two can never disagree; this copy is the fallback for older engines and matches it (trimmed,
 * `-` treated as absent).
 */
export function programOf(e: ProcEvent, engine?: Engine | null): string {
  if (engine?.programIdentity) {
    try {
      return engine.programIdentity(e);
    } catch {
      /* fall back to the service's copy */
    }
  }
  const ofn = typeof e.OriginalFileName === "string" ? e.OriginalFileName.trim() : "";
  const img = typeof e.Image === "string" ? e.Image.trim().replace(/^"+|"+$/g, "") : "";
  return (ofn && ofn !== "-" ? ofn : img.split(/[\\/]/).pop() ?? "").toLowerCase();
}

/** The held pattern for a partial result: budget and worker failures keep their own names (P3-1). */
function partialPattern(partial: string): string {
  if (partial.startsWith(PARTIAL_PREFIX["analysis-budget-exceeded"])) return "analysis-budget-exceeded";
  if (partial.startsWith(PARTIAL_PREFIX["worker-failed"])) return "worker-failed";
  return partial.startsWith("the engine's") ? "engine-output-malformed" : "engine-error";
}

/**
 * Deferred order within a key (security pass 3, P3-6; security pass 4, P4-4). Priority 0 only for
 * features the sender pays for: a hit by a bred rule (the event is bound to an incident this deployment
 * already answered) or by a SigmaHQ rule (the event reveals itself to existing detection). Never for a
 * file name, an invisible character, an injection-shaped string or a cut field: those cost nothing to
 * add to junk. 1 for fresh novelty, 2 for events re-queued after a response already rejected them.
 */
export function deferPriority(r: { res: AnalysisResult; hits: unknown[] }): number {
  if (r.hits.length) return 0;
  if (r.res.ok && (r.res.knownBy.length || r.res.hits.length)) return 0;
  return 1;
}
const REQUEUED_PRIORITY = 2;

interface IngestRow {
  e: ProcEvent;
  svc: ServiceFinding[];
  res: AnalysisResult;
  disposition: string;
  responseId: string | null;
  dupOf: IngestRow | null;
  sig: string;
  hits: { ruleId: string; ring: Ring; ruleRing: Ring; responseId: string }[];
}

export class Service {
  readonly store: Store;
  readonly db: Db;
  readonly cfg: Config;
  readonly engine: Engine | null;
  readonly keys: KeyRing | null;
  readonly ledger: AuditLedger | null;
  readonly webhooks: Webhooks;
  /** The seam's event bus (set by buildApp). Hooks below publish through it; without a bus they do nothing. */
  bus: { emit(type: string, data: unknown): void } | null = null;
  /** Set by buildApp from the auth seam: whether a credential feature still stands behind an approval's issuer (see auth-seam.ts). */
  approverCheck: ((approverRef: string, approverPerson: string | null) => { ok: true } | { ok: false; message: string } | null) | null = null;
  readonly analysis: AnalysisPool | null;
  readonly responses: ResponsePool | null;
  readonly canary: CanaryMembership | null;
  readonly deploymentCanary: CanaryDefinition | null;
  private readonly engineReason: string | null;
  private readonly keyReason: string | null;
  private readonly source: ScoringSource;
  private readonly log: Log;
  private listeners = new Map<string, Set<Listener>>();
  private running = new Set<string>();
  private rulesVersion = 0;
  private timers: NodeJS.Timeout[] = [];
  private pumpTimer: NodeJS.Timeout | null = null;
  private sweeping = false;
  private closing = false;
  private started = false;
  private certCache = new Lru<string, { ok: boolean; reason: string }>(2000);
  private ruleErrorsLogged = new Set<string>();
  private costEvents: RateLimiter;
  private costAnalysis: RateLimiter;
  private startProblem: string | null = null;
  readonly retro: Retrohunter;

  constructor(d: ServiceDeps) {
    this.store = d.store;
    this.db = d.store.db;
    this.cfg = d.cfg;
    this.engine = d.engine;
    this.engineReason = d.engineReason;
    this.keys = d.keys;
    this.keyReason = d.keyReason;
    this.source = d.source;
    this.webhooks = d.webhooks;
    this.log = d.log;
    this.costEvents = new RateLimiter(d.cfg.eventsPerMinutePerKey);
    this.costBytes = new RateLimiter(d.cfg.bytesPerMinutePerKey);
    this.costAnalysis = new RateLimiter(d.cfg.analysisMsPerMinutePerKey);
    this.ledger = d.engine ? new AuditLedger(d.store, d.engine, d.keys, {
      checkpointEvery: d.cfg.checkpointEvery,
      headFile: d.cfg.ledgerHeadFile,
      resetHead: d.cfg.ledgerHeadReset,
      onCheckpoint: (c) => this.webhooks.enqueue("ledger.checkpoint", { seq: c.seq, hash: c.hash, time: c.time, key_id: c.key_id, signature: c.signature }),
    }) : null;
    this.canary = d.keys ? new CanaryMembership(d.keys) : null;
    this.deploymentCanary = d.keys ? canaryDefinition(d.cfg.canaryHosts, d.cfg.canaryPercent, d.keys) : null;
    const problem = sourceProblem(d.source);
    const canStart = !!(d.engine && d.keys && !problem);
    // F2: paths no evaluation worker may read. The workers run sandboxed (procworker.ts); startup refuses a layout that would let them.
    const protect = [d.cfg.signingKeyFile, path.dirname(d.cfg.signingKeyFile), path.join(path.dirname(d.cfg.signingKeyFile), "legacy-certificate-key.json"), ...(d.cfg.dbPath !== ":memory:" ? [d.cfg.dbPath, `${d.cfg.dbPath}-wal`, `${d.cfg.dbPath}-shm`] : []), ...(d.cfg.ledgerHeadFile ? [d.cfg.ledgerHeadFile] : []), ...(d.cfg.trustedKeysFile ? [d.cfg.trustedKeysFile] : [])].map((x) => path.resolve(x));
    const selfNote = process.env.MITHRIDATE_SELF_PROVENANCE ?? null;
    this.analysis = canStart ? new AnalysisPool(
      { role: "analysis", engineEntry: d.engineEntry, source: d.source, seed: d.cfg.seed, signingKey: null, selfNote },
      d.log,
      { protect, size: d.cfg.analysisWorkers, spare: d.cfg.analysisSpare, eventBudgetMs: d.cfg.eventBudgetMs, onRuleErrors: (errs) => this.onRuleErrors(errs), onRuleTimeout: (id) => this.noteRuleTimeout(id) },
    ) : null;
    this.responses = canStart ? new ResponsePool(
      { role: "response", engineEntry: d.engineEntry, source: d.source, seed: d.cfg.seed, signingKey: d.keys!.certificateSeed /* certificate-only child key, never the root seed (N15) */, selfNote },
      d.log,
      { protect, size: d.cfg.maxConcurrentResponses, budgetMs: d.cfg.responseBudgetMs },
    ) : null;
    if (!canStart && problem) this.startProblem = problem;
    this.retro = new Retrohunter({ store: d.store, cfg: d.cfg, engine: () => this.engine, ledger: () => this.ledger, log: d.log as never, closing: () => this.closing });
  }

  get publicKey(): string | null {
    return this.keys?.certificatePublic ?? null;
  }

  get ready(): boolean {
    return !!(this.started && !this.closing && this.engine && this.keys && this.ledger && !this.ledger.anchorProblem && !this.ledger.migrationProblem && this.analysis?.ready && this.responses?.ready);
  }

  /** Why the service is not ready, with paths reduced to file names (the full reason is in the server log). */
  get notReadyReason(): string {
    return publicReason(this.rawNotReadyReason);
  }

  get rawNotReadyReason(): string {
    if (!this.engine) return this.engineReason ?? "Engine not loaded.";
    if (!this.keys) return this.keyReason ?? "No signing key.";
    if (this.startProblem) return this.startProblem;
    if (this.ledger?.anchorProblem) return `Not started. The audit ledger does not match its signed head: ${this.ledger.anchorProblem}. Investigate, then set MITHRIDATE_LEDGER_HEAD_RESET=1 once to accept this database (recorded in the ledger).`;
    if (this.ledger?.migrationProblem) return `Not started. Integrity failure: ${this.ledger.migrationProblem}. Rule states are not trusted and nothing is re-sealed. Investigate, then set MITHRIDATE_MIGRATION_OVERRIDE=1 once to accept this database (recorded in the ledger and the signed head; no rule state is sealed, rows that do not match the ledger stay held).`;
    const f = this.analysis?.failure ?? this.responses?.failure;
    if (f) return f;
    if (!this.started) return "Starting. The workers are loading the baseline.";
    return "Not ready.";
  }

  get stats(): { benignEvents: number; holdoutEvents: number; existingRules: number; unsupportedRules: number } | null {
    const a = this.analysis?.stats;
    const r = this.responses?.stats;
    if (!a && !r) return null;
    return { benignEvents: (a ?? r)!.benignEvents, holdoutEvents: r?.holdoutEvents ?? 0, existingRules: (a ?? r)!.existingRules, unsupportedRules: (a ?? r)!.unsupportedRules };
  }

  async start(): Promise<void> {
    if (this.analysis && this.responses) {
      await Promise.all([this.analysis.start(), this.responses.start()]);
    }
    if (this.ledger) {
      if (this.engine && this.keys && !this.ledger.anchorProblem) await this.migrate();
      if (this.cfg.ledgerHeadReset && this.cfg.ledgerHeadFile && !this.ledger.migrationProblem) this.ledger.append("service", "ledger.head_reset", null, { reason: "MITHRIDATE_LEDGER_HEAD_RESET: the operator accepted this database as the ledger of record.", entries: this.ledger.size });
      if (this.cfg.sandbox) this.ledger.append("service", "service.sandbox_started", null, { reset_hours: this.cfg.sandboxResetHours, started_at: new Date(this.cfg.sandboxStartedAt).toISOString(), next_reset_at: new Date(this.cfg.sandboxStartedAt + this.cfg.sandboxResetHours * 3_600_000).toISOString(), outbound_network: false, body_limit: this.cfg.bodyLimit, upload_max_bytes: this.cfg.uploadMaxBytes, requests_per_minute_per_address: this.cfg.addressRateLimitPerMinute });
      this.ledger.startTimer(300_000);
      if (this.cfg.ledgerVerifyS > 0) {
        const chain = setInterval(() => void this.checkChain().catch((err) => this.log.error({ err: (err as Error).message }, "Ledger chain check failed.")), this.cfg.ledgerVerifyS * 1000);
        chain.unref();
        this.timers.push(chain);
      }
    }
    this.started = true;
    if (this.engine && this.keys && !this.ledger?.migrationProblem) {
      this.loadClosedNonces();
      this.loadKeyState();
      this.observeKeys();
      this.recover();
      this.integrityScan();
      this.recordWithdrawnApprovals();
      if (this.cfg.retrohunt) this.retro.recover();
    }
    this.webhooks.start();
    const sweep = setInterval(() => this.sweepDeferred(), 2000);
    sweep.unref();
    const integrity = setInterval(() => {
      try {
        this.integrityScan();
      } catch (err) {
        this.log.error({ err: (err as Error).message }, "Integrity sweep failed.");
      }
    }, 300_000);
    integrity.unref();
    const held = setInterval(() => void this.sweepHeld(), 5000);
    held.unref();
    const retention = setInterval(() => {
      try {
        this.retentionSweep();
      } catch (err) {
        this.log.error({ err: (err as Error).message }, "Retention sweep failed.");
      }
    }, 3_600_000);
    retention.unref();
    const withdrawn = setInterval(() => {
      try {
        this.observeKeys();
        this.recordWithdrawnApprovals();
      } catch (err) {
        this.log.error({ err: (err as Error).message }, "Recording withdrawn approvals failed.");
      }
    }, 10_000);
    withdrawn.unref();
    this.timers.push(sweep, integrity, held, retention, withdrawn);
    try {
      this.retentionSweep();
    } catch (err) {
      this.log.error({ err: (err as Error).message }, "Retention sweep failed.");
    }
    this.pump();
    this.sweepDeferred();
  }

  async close(): Promise<void> {
    this.closing = true;
    for (const t of this.timers) clearInterval(t);
    if (this.pumpTimer) clearTimeout(this.pumpTimer);
    this.analysis?.close();
    this.responses?.close();
    this.ledger?.stop();
    this.webhooks.stop();
  }

  /** Publishes a core event on the seam's bus: delivered after the surrounding transaction commits, never when it rolls back. */
  private publish(type: string, data: unknown): void {
    this.bus?.emit(type, data);
  }

  /** P4-2: while the ledger chain does not verify, no rule is promoted and no approval is issued. */
  requireChain(verb: string): void {
    if (this.chainProblem) {
      throw new ServiceError(409, "ledger_broken", `Not ${verb}. Integrity error: the audit ledger chain does not verify (${this.chainProblem.reason}), so rule states cannot be reconciled from it. Every rule transition, approval and promotion is refused until an operator restores the ledger from a backup or accepts the break with MITHRIDATE_LEDGER_BREAK_ACCEPT=${this.chainProblem.first_bad} and restarts (recorded in the ledger).`);
    }
  }

  requireReady(): void {
    if (!this.ready) throw new ServiceError(503, "not_ready", `Not ready. ${this.notReadyReason}`, 5);
  }

  /** Test hook: waits until no response is queued or running and no deferred event is waiting. */
  async idle(timeoutMs = 60_000): Promise<void> {
    const until = Date.now() + timeoutMs;
    for (;;) {
      const q = (this.db.prepare("SELECT COUNT(*) c FROM responses WHERE status IN ('queued','running')").get() as { c: number }).c;
      const d = (this.db.prepare("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred'").get() as { c: number }).c;
      const rh = (this.db.prepare("SELECT COUNT(*) c FROM retrohunts WHERE status IN ('queued','running')").get() as { c: number }).c;
      if (q === 0 && d === 0 && rh === 0 && this.running.size === 0) return;
      if (Date.now() > until) throw new Error(`Not idle after ${timeoutMs} ms: ${q} responses queued or running, ${d} events deferred, ${rh} retrohunts open.`);
      if (rh) this.retro.kick();
      this.pump();
      this.sweepDeferred();
      await new Promise((r) => setTimeout(r, 10));
    }
  }

  // ---- ingest --------------------------------------------------------------------------------------------------

  private reserveOrdinals(source: string, n: number): number {
    const row = this.db
      .prepare("INSERT INTO source_counters (source, next) VALUES (?, ?) ON CONFLICT(source) DO UPDATE SET next = next + excluded.next RETURNING next")
      .get(source, n) as { next: number };
    return row.next - n;
  }

  queueDepth(): number {
    return (this.db.prepare("SELECT COUNT(*) c FROM responses WHERE status IN ('queued','running')").get() as { c: number }).c;
  }

  /**
   * An earlier response for the same behaviour, if it still stands: one queued or running, or one that
   * ended shadow or known within the dedup window, or reject/failed within the shorter window.
   */
  private priorResponse(sig: string): string | null {
    const row = this.db
      .prepare("SELECT b.response_id id, r.status, r.verdict, r.created_at, r.finished_at FROM behaviours b JOIN responses r ON r.id = b.response_id WHERE b.signature=?")
      .get(sig) as { id: string; status: string; verdict: string | null; created_at: string; finished_at: string | null } | undefined;
    if (!row) return null;
    if (row.status === "queued" || row.status === "running") return row.id;
    const age = (Date.now() - Date.parse(row.finished_at ?? row.created_at)) / 1000;
    const window = row.status === "complete" && (row.verdict === "shadow" || row.verdict === "known") ? this.cfg.dedupWindowS : this.cfg.dedupRejectWindowS;
    return age <= window ? row.id : null;
  }

  private inflight = new Map<string, number>();
  private costBytes: RateLimiter;
  private dbSize = { bytes: 0, at: 0, warned: false };
  private fullNotifiedAt = 0;
  private fullRefused = 0;

  /** Database size, sampled at most every 5 s. */
  storageBytes(): number {
    const now = Date.now();
    if (now - this.dbSize.at > 5000) {
      const pc = (this.db.prepare("PRAGMA page_count").get() as { page_count: number }).page_count;
      const fl = (this.db.prepare("PRAGMA freelist_count").get() as { freelist_count: number }).freelist_count;
      const ps = (this.db.prepare("PRAGMA page_size").get() as { page_size: number }).page_size;
      this.dbSize = { ...this.dbSize, bytes: (pc - fl) * ps, at: now };
    }
    return this.dbSize.bytes;
  }

  /** Sandbox only, set by the launcher code: called once when the database passes its cap, to bring the full reset forward. */
  onSandboxFull: (() => void) | null = null;
  private sandboxFullTimer: NodeJS.Timeout | null = null;

  /** Storage quota (N11): ingest stops with 507 at the cap, and an alert goes out at 80% and at the cap. */
  private checkStorage(): void {
    if (!this.cfg.maxDbBytes) return;
    const used = this.storageBytes();
    if (used >= this.cfg.maxDbBytes) {
      // One notification a minute while full, carrying how many ingests were refused since the last one
      // (security pass 3, P3-7): a refused ingest writes nothing to the full database in between.
      this.fullRefused++;
      if (Date.now() - this.fullNotifiedAt >= 60_000) {
        const refused = this.fullRefused;
        this.fullNotifiedAt = Date.now();
        this.fullRefused = 0;
        this.store.tx(() => this.webhooks.enqueue("storage.full", { bytes: used, max_bytes: this.cfg.maxDbBytes, count: refused }));
      }
      if (this.cfg.sandbox && this.onSandboxFull && !this.sandboxFullTimer) {
        // The public sandbox does not stay full until the next planned reset: it resets itself shortly (a fresh database and keys).
        this.log.warn({ bytes: used, max: this.cfg.maxDbBytes }, "The sandbox database is full. Resetting early.");
        try { this.ledger?.append("service", "service.sandbox_reset_early", null, { bytes: used, max_bytes: this.cfg.maxDbBytes, reason: "storage_full" }); } catch { /* the reset goes ahead */ }
        this.sandboxFullTimer = setTimeout(() => this.onSandboxFull?.(), this.cfg.sandboxEarlyResetMs);
      }
      throw new ServiceError(507, "storage_full", `Not stored. The database holds ${used} bytes, its limit is ${this.cfg.maxDbBytes}. Lower MITHRIDATE_RETENTION_DAYS or raise MITHRIDATE_MAX_DB_BYTES.`, 60);
    }
    if (used >= this.cfg.maxDbBytes * 0.8 && !this.dbSize.warned) {
      this.dbSize.warned = true;
      this.log.warn({ bytes: used, max: this.cfg.maxDbBytes }, "Storage above 80% of its limit.");
      this.store.tx(() => this.webhooks.enqueue("storage.warning", { bytes: used, max_bytes: this.cfg.maxDbBytes }));
    } else if (used < this.cfg.maxDbBytes * 0.7) this.dbSize.warned = false;
  }

  async ingest(p: Principal, body: unknown, requestId: string, bytes = 0, idemKey: string | null = null): Promise<Record<string, unknown>> {
    this.requireReady();
    const raws = parseBody(body, this.cfg.maxEventsPerRequest);
    // Idempotency-Key: a sensor that lost the answer (a crash, a dropped connection) sends the same batch
    // again with the same key and gets the original answer; the events are stored once.
    const bodySha = idemKey ? sha256(typeof body === "string" ? body : JSON.stringify(body)) : "";
    if (idemKey) {
      const seen = this.db.prepare("SELECT body_sha256, response FROM idempotency WHERE key_ref=? AND idem_key=?").get(p.ref, idemKey) as { body_sha256: string; response: string } | undefined;
      if (seen) {
        if (seen.body_sha256 !== bodySha) throw new ServiceError(422, "idempotency_conflict", "Not accepted. This Idempotency-Key was used for a different body.");
        return { ...(JSON.parse(seen.response) as Record<string, unknown>), idempotent_replay: true };
      }
    }
    // Admission bounds cost per key before any work (security pass 2, N2 and N11). Nothing is taken
    // from a later budget when an earlier one refuses.
    const busy = this.inflight.get(p.ref) ?? 0;
    if (this.cfg.maxInflightPerKey && busy >= this.cfg.maxInflightPerKey) {
      throw new ServiceError(429, "over_budget", `Over budget. This key has ${busy} requests in analysis; the limit is ${this.cfg.maxInflightPerKey}. Retry in 1 s.`, 1);
    }
    const pool = this.analysis!;
    if (this.cfg.maxPendingEventsPerKey && pool.pendingFor(p.ref) + raws.length > this.cfg.maxPendingEventsPerKey) {
      throw new ServiceError(429, "over_budget", `Over budget. This key has ${pool.pendingFor(p.ref)} events waiting for analysis; the limit is ${this.cfg.maxPendingEventsPerKey}. Retry in 2 s.`, 2);
    }
    if (pool.pendingEvents + raws.length > this.cfg.maxPendingEvents) {
      const wait = Math.max(1, Math.ceil(pool.pendingEvents / 2000));
      throw new ServiceError(503, "saturated", `Saturated. ${pool.pendingEvents} events are waiting for analysis. Retry in ${wait} s.`, wait);
    }
    this.checkStorage();
    const wBytes = this.costBytes.peek(p.ref, bytes);
    if (wBytes) throw new ServiceError(429, "over_budget", `Over budget. This key may send ${this.cfg.bytesPerMinutePerKey} bytes a minute. Wait ${wBytes} s.`, wBytes);
    const wEvents = this.costEvents.peek(p.ref, raws.length);
    if (wEvents) throw new ServiceError(429, "over_budget", `Over budget. This key may send ${this.cfg.eventsPerMinutePerKey} events a minute. Wait ${wEvents} s.`, wEvents);
    // Reserve the analysis cost now (by events), settle it against the measured time afterwards.
    const reserveMs = Math.min(raws.length * this.cfg.analysisReserveMsPerEvent, Math.max(1, this.cfg.analysisMsPerMinutePerKey));
    const wAnalysis = this.costAnalysis.take(p.ref, reserveMs);
    if (wAnalysis) throw new ServiceError(429, "over_budget", `Over budget. This key used its ${this.cfg.analysisMsPerMinutePerKey} ms of analysis for this minute. Wait ${wAnalysis} s.`, wAnalysis);
    this.costBytes.take(p.ref, bytes);
    this.costEvents.take(p.ref, raws.length);
    this.inflight.set(p.ref, busy + 1);
    const source = `ingest:${p.label}`;
    let norm: ReturnType<typeof normalizeEvent>[];
    let analysed: { results: AnalysisResult[]; ms: number };
    try {
      const base = this.reserveOrdinals(source, raws.length);
      norm = raws.map((r, i) => normalizeEvent(r, i + 1, this.cfg, source, base + i));
      analysed = await pool.analyze(norm.map((n) => n.event), Date.now() + this.cfg.requestBudgetMs, p.ref);
    } catch (err) {
      this.costAnalysis.refund(p.ref, reserveMs);
      throw err;
    } finally {
      const n = (this.inflight.get(p.ref) ?? 1) - 1;
      if (n > 0) this.inflight.set(p.ref, n);
      else this.inflight.delete(p.ref);
    }
    const { results, ms } = analysed;
    if (ms >= reserveMs) this.costAnalysis.charge(p.ref, ms - reserveMs);
    else this.costAnalysis.refund(p.ref, reserveMs - ms);
    const events = norm.map((n) => n.event);

    const rows: IngestRow[] = norm.map((n, i) => {
      const res = results[i]!;
      const row: IngestRow = { e: n.event, svc: [...n.findings], res, disposition: "self", responseId: null, dupOf: null, sig: behaviourSignature(n.event), hits: [] };
      if (!res.ok) {
        row.disposition = "quarantined";
        row.svc.push({ kind: "analysis", pattern: res.pattern, detail: res.detail });
      } else if (res.knownBy.length) {
        row.disposition = "known";
        // Known, but novelty or the scan did not finish (P3-1): filed known, and flagged so the event is
        // not mistaken for fully analysed.
        if (res.partial) row.svc.push({ kind: "analysis", pattern: "known-partial", detail: `Known by the existing rules. ${partialPattern(res.partial)}: ${res.partial}. The injection scan and novelty did not finish for this event.` });
      } else if (res.partial) {
        // The existing ruleset ran and nothing matched, but novelty or the scan failed: held, never self.
        row.disposition = "quarantined";
        row.svc.push({ kind: "analysis", pattern: partialPattern(res.partial), detail: `Partly analysed. The existing rules ran and none matched; ${res.partial}. Held as a finding.` });
      }
      else if (res.novelty.novel) row.disposition = "novel";
      else if (res.injection.length) row.disposition = "injection";
      return row;
    });

    // Responses: one per program (a response owns only what it can seed: H5, security pass 2 N1), at
    // most `maxIncidentEvents` events each and a few per request; one known response per request.
    // A key holds at most its share of the response queue. Never dropped: overflow is deferred.
    let capacity = Math.min(this.cfg.maxQueuedResponses - this.queueDepth(), this.keyQueueRoom(p.ref));
    const novelGroups = new Map<string, IngestRow[]>();
    const knownGroup: IngestRow[] = [];
    const firstBySig = new Map<string, IngestRow>();
    for (const r of rows) {
      if (r.disposition !== "novel" && r.disposition !== "injection") continue;
      const prior = this.priorResponse(r.sig);
      const first = firstBySig.get(r.sig);
      const prog = programOf(r.e, this.engine);
      const g = novelGroups.get(prog);
      if (prior) {
        r.disposition = "duplicate";
        r.responseId = prior;
      } else if (first) {
        if (first.disposition === "novel_deferred") r.disposition = "novel_deferred";
        else {
          r.disposition = "duplicate";
          r.dupOf = first;
        }
      } else if (g && g.length < this.cfg.maxIncidentEvents) {
        g.push(r);
        firstBySig.set(r.sig, r);
      } else if (!g && capacity > 0 && novelGroups.size < MAX_RESPONSES_PER_REQUEST) {
        novelGroups.set(prog, [r]);
        capacity--;
        firstBySig.set(r.sig, r);
      } else {
        r.disposition = "novel_deferred";
        firstBySig.set(r.sig, r);
      }
    }
    const reserve = Math.floor(this.cfg.maxQueuedResponses / 10);
    for (const r of rows) {
      if (r.disposition !== "known") continue;
      const prior = this.priorResponse(r.sig);
      const first = firstBySig.get(r.sig);
      if (prior) r.responseId = prior;
      else if (first) r.dupOf = first;
      else if (knownGroup.length < this.cfg.maxIncidentEvents && capacity > reserve) {
        knownGroup.push(r);
        firstBySig.set(r.sig, r);
      }
    }

    // Bred-rule hits, attributed with the rule's state now and the canary host group recorded on the rule.
    const hitIds = [...new Set(rows.flatMap((r) => (r.res.ok ? r.res.hits : [])))];
    const ruleState = new Map<string, RuleRow>();
    for (const id of hitIds) {
      const rr = this.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as RuleRow | undefined;
      if (rr && !rr.paused && !rr.retired && rr.integrity === "ok") ruleState.set(id, rr);
    }
    for (const r of rows) {
      if (!r.res.ok) continue;
      for (const id of r.res.hits) {
        const rr = ruleState.get(id);
        if (!rr) continue;
        r.hits.push({ ruleId: id, ring: this.effectiveRing(rr, r.e), ruleRing: rr.ring, responseId: rr.response_id });
      }
    }

    const answer = (result: { counts: Record<string, number>; injections: number; responseId: string | null; knownResponseId: string | null; responseIds: string[] }): Record<string, unknown> => ({
      accepted: rows.length,
      dispositions: result.counts,
      response_id: result.responseId,
      response_ids: result.responseIds,
      known_response_id: result.knownResponseId,
      injection_findings: result.injections,
      events: rows.map((r) => ({
        id: r.e.id,
        disposition: r.disposition,
        novelty: r.res.ok ? r.res.novelty : null,
        known_by: r.res.ok ? r.res.knownBy : [],
        injection_findings: r.res.ok ? r.res.injection : [],
        findings: r.svc,
        response_id: r.responseId,
        bound_by: r.hits.map((h) => ({ rule_id: h.ruleId, ring: h.ring })),
      })),
    });
    const result = this.store.tx(() => {
      const now = nowIso();
      let responseId: string | null = null;
      let knownResponseId: string | null = null;
      const opened: { id: string; events: string[] }[] = [];
      for (const group of novelGroups.values()) {
        const rid = this.openResponse(group.map((r) => r.e.id), "novel", null, p.ref, Math.min(...group.map((r) => deferPriority(r))));
        responseId ??= rid;
        opened.push({ id: rid, events: group.map((r) => r.e.id) });
        for (const r of group) {
          r.responseId = rid;
          this.db.prepare("INSERT INTO behaviours (signature, response_id, opened_at) VALUES (?,?,?) ON CONFLICT(signature) DO UPDATE SET response_id=excluded.response_id, opened_at=excluded.opened_at").run(r.sig, rid, now);
        }
      }
      if (knownGroup.length) {
        knownResponseId = this.openResponse(knownGroup.map((r) => r.e.id), "known", null, p.ref);
        for (const r of knownGroup) {
          r.responseId = knownResponseId;
          this.db.prepare("INSERT INTO behaviours (signature, response_id, opened_at) VALUES (?,?,?) ON CONFLICT(signature) DO UPDATE SET response_id=excluded.response_id, opened_at=excluded.opened_at").run(r.sig, knownResponseId, now);
        }
      }
      for (const r of rows) if (r.dupOf) r.responseId = r.dupOf.responseId;

      const insEvent = this.db.prepare(
        "INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      );
      const insFinding = this.db.prepare("INSERT INTO findings (ts, event_id, response_id, kind, pattern, field, excerpt, detail, source) VALUES (?,?,?,?,?,?,?,?,?)");
      const insHit = this.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)");
      const findingsSummary: { event_id: string; kind: string; pattern: string; field: string | null }[] = [];
      let maxSeq = 0;
      for (const r of rows) {
        const novelty = r.res.ok ? { score: r.res.novelty.score, novel: r.res.novelty.novel, ...(r.res.novelty.threshold !== undefined ? { threshold: r.res.novelty.threshold } : {}), reasons: r.res.novelty.reasons } : null;
        const injection = r.res.ok ? r.res.injection : [];
        const json = JSON.stringify(r.e);
        const ins = insEvent.run(r.e.id, now, p.ref, r.sig, json, r.disposition, JSON.stringify(novelty), JSON.stringify(r.res.ok ? r.res.knownBy : []),
          JSON.stringify(injection), r.responseId, JSON.stringify(r.svc), source, json.length, deferPriority(r));
        maxSeq = Math.max(maxSeq, Number(ins.lastInsertRowid));
        if (this.cfg.retrohunt) this.retro.index.add(Number(ins.lastInsertRowid), r.e); // same transaction: the index and the history never disagree
        for (const f of r.svc) {
          const { kind, pattern, field, detail, ...extra } = f;
          insFinding.run(now, r.e.id, r.responseId, kind, pattern, field ?? null, null, JSON.stringify({ detail, ...extra }), source);
          if (findingsSummary.length < 50) findingsSummary.push({ event_id: r.e.id, kind, pattern, field: field ?? null });
        }
        for (const f of injection as InjectionFinding[]) {
          insFinding.run(now, r.e.id, r.responseId, "injection", f.pattern, f.field, f.excerpt, JSON.stringify({ description: f.description ?? null, kind: f.kind ?? null }), source);
          if (findingsSummary.length < 50) findingsSummary.push({ event_id: r.e.id, kind: "injection", pattern: f.pattern, field: f.field });
        }
        for (const h of r.hits) insHit.run(h.ruleId, r.e.id, h.ring, now, h.ruleRing);
      }

      this.recordEvaluations(rows.map((r) => r.res), now);
      this.publish("events.ingested", { key_ref: p.ref, count: rows.length, max_seq: maxSeq, source });
      // One bus event per rule, ring and host (ids capped at 200; `count` is the true number).
      const hitGroups = new Map<string, { rule_id: string; ring: string; host: string | null; ids: string[]; count: number }>();
      for (const r of rows) {
        for (const h of r.hits) {
          const host = typeof r.e.Computer === "string" && r.e.Computer.trim() ? r.e.Computer.trim().toLowerCase() : null;
          const k = `${h.ruleId}|${h.ring}|${host ?? ""}`;
          const g = hitGroups.get(k) ?? { rule_id: h.ruleId, ring: h.ring, host, ids: [], count: 0 };
          g.count++;
          if (g.ids.length < 200) g.ids.push(r.e.id);
          hitGroups.set(k, g);
        }
      }
      for (const g of hitGroups.values()) this.publish("detection.hit", { rule_id: g.rule_id, event_ids: g.ids, count: g.count, host: g.host, ring: g.ring, ts: now, source: "rule" });
      // One bound event and at most one webhook per rule and ring per request, never one per hit.
      const byRule = new Map<string, { responseId: string; first: string; count: number; rings: Record<string, number>; alerting: Map<string, string[]> }>();
      for (const r of rows) {
        for (const h of r.hits) {
          const agg = byRule.get(h.ruleId) ?? { responseId: h.responseId, first: r.e.id, count: 0, rings: {} as Record<string, number>, alerting: new Map<string, string[]>() };
          agg.count++;
          agg.rings[h.ring] = (agg.rings[h.ring] ?? 0) + 1;
          if (h.ring !== "shadow") {
            const ids = agg.alerting.get(h.ring) ?? [];
            if (ids.length < 20) ids.push(r.e.id);
            agg.alerting.set(h.ring, ids);
          }
          byRule.set(h.ruleId, agg);
        }
      }
      for (const [ruleId, agg] of byRule) {
        const bound = (this.db.prepare("SELECT COUNT(*) c FROM response_events WHERE response_id=? AND type='bound'").get(agg.responseId) as { c: number }).c;
        if (bound < 500) {
          const created = this.db.prepare("SELECT created_at FROM responses WHERE id=?").get(agg.responseId) as { created_at: string } | undefined;
          const t = created ? Math.max(0, Date.now() - Date.parse(created.created_at)) : 0;
          const top = (agg.rings.enforce ? "enforce" : agg.rings.canary ? "canary" : "shadow") as Ring;
          this.emit(agg.responseId, { type: "bound", t, eventId: agg.first, ruleId, by: "candidate", ring: top, count: agg.count, rings: agg.rings });
        }
        for (const [ring, ids] of agg.alerting) {
          this.webhooks.enqueue("rule.hit", { rule_id: ruleId, ring, count: agg.rings[ring] ?? ids.length, event_ids: ids, request_id: requestId });
        }
      }

      const counts: Record<string, number> = {};
      for (const r of rows) counts[r.disposition] = (counts[r.disposition] ?? 0) + 1;
      const injections = rows.reduce((n, r) => n + (r.res.ok ? r.res.injection.length : 0), 0);
      const bound = rows.reduce((n, r) => n + r.hits.length, 0);
      this.ledger!.append(actorOf(p), "events.ingest", responseId, {
        count: rows.length, dispositions: counts, injection_findings: injections,
        service_findings: rows.reduce((n, r) => n + r.svc.length, 0), findings: findingsSummary, bound,
        first_event_id: rows[0]!.e.id, request_id: requestId, analysis_ms: Math.round(ms),
        payload_sha256: sha256(JSON.stringify(events)),
      });
      for (const o of opened) this.ledger!.append("engine", "response.open", o.id, { events: o.events });
      if (knownResponseId) this.ledger!.append("engine", "response.open", knownResponseId, { events: knownGroup.map((r) => r.e.id), reason: "known" });

      const injected = rows.filter((r) => r.res.ok && r.res.injection.length);
      if (injected.length) {
        this.webhooks.enqueue("injection.found", {
          count: injections,
          events: injected.slice(0, 20).map((r) => ({ event_id: r.e.id, disposition: r.disposition, response_id: r.responseId, patterns: (r.res as { injection: InjectionFinding[] }).injection.map((f) => `${f.field}:${f.pattern}`) })),
          request_id: requestId, source,
        });
      }
      const held = rows.filter((r) => r.disposition === "quarantined");
      if (held.length) {
        this.webhooks.enqueue("analysis.held", { count: held.length, events: held.slice(0, 20).map((r) => ({ event_id: r.e.id, pattern: (r.res as { pattern: string }).pattern })), request_id: requestId, source });
      }
      const cut = rows.filter((r) => r.svc.some((f) => f.kind === "ingest"));
      if (cut.length) {
        this.webhooks.enqueue("ingest.repaired", { count: cut.length, events: cut.slice(0, 20).map((r) => ({ event_id: r.e.id, patterns: r.svc.filter((f) => f.kind === "ingest").map((f) => `${f.field}:${f.pattern}`) })), request_id: requestId, source });
      }
      const deferred = rows.filter((r) => r.disposition === "novel_deferred").length;
      if (deferred) this.webhooks.enqueue("events.deferred", { count: deferred, queue_depth: this.queueDepth(), request_id: requestId, source });
      const out = { counts, injections, responseId, knownResponseId, responseIds: opened.map((o) => o.id) };
      if (idemKey) {
        // Same transaction as the events: either both exist after a crash or neither does.
        const ins = this.db.prepare("INSERT OR IGNORE INTO idempotency (key_ref, idem_key, body_sha256, response, created_at) VALUES (?,?,?,?,?)").run(p.ref, idemKey, bodySha, JSON.stringify(answer(out)), now);
        if (ins.changes !== 1) throw new ServiceError(409, "idempotency_in_flight", "Not accepted. Another request with this Idempotency-Key was stored first. Send it again to read its answer.");
      }
      return out;
    });

    return answer(result);
  }

  /**
   * An analyst hands in an incident: stored events, by id, become one response whatever the innate
   * layer said about them (the engine's "reported" policy). The reason is required and audited.
   */
  async report(p: Principal, body: { event_ids?: unknown; reason?: unknown }, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    const ids = Array.isArray(body.event_ids) ? [...new Set(body.event_ids.filter((x): x is string => typeof x === "string"))] : [];
    if (ids.length === 0) throw new ServiceError(400, "rejected", "Rejected. Name at least one stored event id.");
    if (ids.length > this.cfg.maxIncidentEvents) throw new ServiceError(400, "rejected", `Rejected. One response takes at most ${this.cfg.maxIncidentEvents} events.`);
    const rows = ids.map((id) => this.db.prepare("SELECT seq, id, signature, disposition FROM events WHERE id=? ORDER BY seq DESC LIMIT 1").get(id) as { seq: number; id: string; signature: string; disposition: string } | undefined);
    const missing = ids.filter((_, i) => !rows[i]);
    if (missing.length) throw new ServiceError(404, "not_found", `No such event: ${missing.slice(0, 3).join(", ")}${missing.length > 3 ? " and more" : ""}.`);
    // Held events can be handed in (N2): the response runs in a worker under its own budget.
    const held = rows.filter((r) => r!.disposition === "quarantined").length;
    const reason = (await this.reasonOf(body.reason, true))!;
    if (this.cfg.maxQueuedResponses - this.queueDepth() <= 0) throw new ServiceError(503, "saturated", `Saturated. The response queue holds its limit of ${this.cfg.maxQueuedResponses}. Retry in 10 s.`, 10);
    const id = this.store.tx(() => {
      const rid = this.openResponse(ids, "reported", reason);
      const now = nowIso();
      for (const r of rows) {
        this.db.prepare("UPDATE events SET response_id=? WHERE seq=? AND response_id IS NULL").run(rid, r!.seq);
        this.db.prepare("INSERT INTO behaviours (signature, response_id, opened_at) VALUES (?,?,?) ON CONFLICT(signature) DO UPDATE SET response_id=excluded.response_id, opened_at=excluded.opened_at").run(r!.signature, rid, now);
      }
      if (held) this.emit(rid, { type: "trace", t: 0, stage: "service", message: `${held} of these events were held without full analysis; the analyst handed them in, so the response runs on them under its budget.` });
      this.ledger!.append(actorOf(p), "response.reported", rid, { events: ids, reason, role: p.role, key_ref: p.ref, request_id: requestId, held_events: held });
      this.webhooks.enqueue("response.reported", { response_id: rid, events: ids.length, actor: actorOf(p), reason });
      return rid;
    });
    return { response_id: id, events: ids, status: "queued" };
  }

  /** A canary rule alerts only inside its recorded host group; elsewhere it runs as shadow. */
  private effectiveRing(r: RuleRow, e: ProcEvent): Ring {
    if (r.ring !== "canary") return r.ring;
    const def = r.canary_group ? (JSON.parse(r.canary_group) as CanaryDefinition) : null;
    if (!def || !this.canary) return "shadow";
    return this.canary.contains(def, e.Computer) ? "canary" : "shadow";
  }

  // ---- durable response queue ------------------------------------------------------------------------------------

  /** Room this key has left in the response queue (its share), so one key cannot fill the queue for all. */
  private keyQueueRoom(ref: string): number {
    if (!this.cfg.maxQueuedResponsesPerKey) return Number.MAX_SAFE_INTEGER;
    const used = (this.db.prepare("SELECT COUNT(*) c FROM responses WHERE opened_by=? AND status IN ('queued','running')").get(ref) as { c: number }).c;
    return Math.max(0, this.cfg.maxQueuedResponsesPerKey - used);
  }

  private openResponse(eventIds: string[], kind: "novel" | "known" | "reported", reason: string | null, openedBy: string | null = null, priority = 1): string {
    const id = "resp_" + randomUUID().replace(/-/g, "").slice(0, 16);
    this.db
      .prepare("INSERT INTO responses (id, created_at, status, event_ids, kind, attempts, available_at, reason, opened_by, priority) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .run(id, nowIso(), "queued", JSON.stringify(eventIds), kind, 0, Date.now(), reason, openedBy, kind === "reported" ? 0 : priority);
    this.store.onCommit(() => this.pump());
    return id;
  }

  /** Claims queued responses for free workers. The queue lives in the database, so it survives a restart. */
  pump(): void {
    if (!this.ready || !this.responses) return;
    while (this.responses.idleCount > 0) {
      const row = this.db
        // Fair across keys (N2): the key that least recently started a response goes next, so one key's
        // backlog of junk responses does not hold back another sensor's real novelty.
        .prepare("UPDATE responses SET status='running', attempts=attempts+1, started_at=? WHERE id = (SELECT q.id FROM responses q WHERE q.status='queued' AND q.available_at <= ? ORDER BY (SELECT MAX(r2.started_at) FROM responses r2 WHERE r2.opened_by IS q.opened_by) IS NOT NULL, (SELECT MAX(r2.started_at) FROM responses r2 WHERE r2.opened_by IS q.opened_by), q.priority, q.created_at, q.rowid LIMIT 1) RETURNING id, event_ids, attempts")
        .get(nowIso(), Date.now()) as { id: string; event_ids: string; attempts: number } | undefined;
      if (!row) break;
      this.running.add(row.id);
      void this.runResponse(row);
    }
    const next = this.db.prepare("SELECT MIN(available_at) t FROM responses WHERE status='queued'").get() as { t: number | null };
    if (next.t !== null && next.t > Date.now()) {
      if (this.pumpTimer) clearTimeout(this.pumpTimer);
      this.pumpTimer = setTimeout(() => this.pump(), next.t - Date.now() + 5);
      this.pumpTimer.unref();
    }
  }

  private loadIncident(ids: string[]): ProcEvent[] {
    const get = this.db.prepare("SELECT json FROM events WHERE id=? ORDER BY seq DESC LIMIT 1");
    const out: ProcEvent[] = [];
    for (const id of ids) {
      const r = get.get(id) as { json: string } | undefined;
      if (r) out.push(JSON.parse(r.json) as ProcEvent);
    }
    return out;
  }

  private trace(responseId: string, message: string, stage = "service"): void {
    this.store.tx(() => this.emit(responseId, { type: "trace", t: 0, stage, message }));
  }

  private async runResponse(row: { id: string; event_ids: string; attempts: number }): Promise<void> {
    const id = row.id;
    // Engine 0.4.0 breeds every antigen group of an incident; each group ends with its own winner,
    // certificate and gate, tagged `group`. Events without the tag belong to group 0 (older engines).
    const groups = new Map<number, { winnerYaml: string | null; cert: Certificate | null; verdict: string | null; reasons: string[] }>();
    const groupOf = (ev: ImmuneEvent) => {
      const g = typeof ev.group === "number" && Number.isInteger(ev.group) && ev.group >= 0 && ev.group < 64 ? ev.group : 0;
      let x = groups.get(g);
      if (!x) groups.set(g, (x = { winnerYaml: null, cert: null, verdict: null, reasons: [] }));
      return x;
    };
    const got = { withheld: 0 };
    const targets = new Map<string, { target: boolean; known: boolean; program: string }>();
    let terminal = false;
    try {
      const incident = this.loadIncident(JSON.parse(row.event_ids) as string[]);
      if (incident.length === 0) throw new Error("The incident's events are not in the store.");
      if (row.attempts > 1) this.trace(id, `Attempt ${row.attempts} of ${this.cfg.maxResponseAttempts}. The previous run did not finish; this one starts from the beginning.`);
      const out = await this.responses!.run(incident, this.cfg.seed, (raw) => {
        const v = asImmuneEvent(raw);
        if ("error" in v) {
          got.withheld++;
          this.log.warn({ response_id: id, why: v.error }, "Engine event withheld: not in the contract.");
          return;
        }
        const ev = v.ev;
        if (ev.type === "detected" && typeof ev.event === "object" && ev.event !== null && typeof (ev.event as { id?: unknown }).id === "string") {
          targets.set((ev.event as { id: string }).id, { target: ev.target === true, known: Array.isArray(ev.knownBy) && ev.knownBy.length > 0, program: programOf(ev.event as ProcEvent, this.engine) });
        }
        if (ev.type === "winner" && typeof ev.yaml === "string") groupOf(ev).winnerYaml = ev.yaml;
        else if (ev.type === "certificate") groupOf(ev).cert = asCertificate(ev.certificate);
        else if (ev.type === "gate") {
          const g = groupOf(ev);
          g.verdict = typeof ev.verdict === "string" ? ev.verdict : null;
          g.reasons = Array.isArray(ev.reasons) ? (ev.reasons as unknown[]).filter((x): x is string => typeof x === "string").slice(0, 50) : [];
        }
        this.store.tx(() => this.emit(id, ev));
      });
      const g0 = groups.get(0);
      const verdict = g0?.verdict ?? out.verdict;
      const reasons = g0?.reasons.length ? g0.reasons : out.reasons;
      this.store.tx(() => {
        // One rule per group the gate released to shadow.
        const ruleIds: string[] = [];
        const errors: string[] = [];
        const perGroup: { group: number; verdict: string | null; rule_id: string | null }[] = [];
        for (const [gi, g] of [...groups.entries()].sort((a, b) => a[0] - b[0])) {
          let rid: string | null = null;
          if (g.verdict === "shadow") {
            if (g.winnerYaml && g.cert) {
              const made = this.createRule(id, g.winnerYaml, g.cert);
              rid = made.ruleId;
              if (made.error) errors.push(groups.size > 1 ? `Group ${gi}: ${made.error}` : made.error);
            } else errors.push(`${groups.size > 1 ? `Group ${gi}: ` : ""}Not created. The gate passed, but no signed certificate came back with the rule.`);
          }
          if (rid && !ruleIds.includes(rid)) ruleIds.push(rid);
          perGroup.push({ group: gi, verdict: g.verdict, rule_id: rid });
        }
        const error = errors.length ? errors.join(" ") : null;
        const failed = !!error && ruleIds.length === 0;
        this.db.prepare("UPDATE responses SET status=?, finished_at=?, rule_id=?, rule_ids=?, verdict=?, error=? WHERE id=?")
          .run(failed ? "failed" : "complete", nowIso(), ruleIds[0] ?? null, JSON.stringify(ruleIds), verdict, error, id);
        this.ledger!.append("engine", failed ? "response.failed" : "response.complete", id, {
          verdict, reasons, rule_id: ruleIds[0] ?? null, rule_ids: ruleIds, groups: perGroup.length > 1 ? perGroup : undefined,
          coverage: out.coverage ? out.coverage.slice(0, 50).map((c) => ({ event_id: c.eventId, group: c.group, verdict: c.verdict, bound_by: c.boundBy })) : undefined,
          uncovered: out.uncovered.length ? out.uncovered.slice(0, 50) : undefined,
          attempt: row.attempts, withheld_events: got.withheld, ...(error ? { error } : {}),
        });
        if (error) this.webhooks.enqueue("response.failed", { response_id: id, reason: error });
        this.publish("response.completed", { response_id: id, status: failed ? "failed" : "complete", rule_ids: ruleIds });
        if (out.coverage) this.settleCoverage(id, out.coverage, out.uncovered);
        else this.releaseUncovered(id, targets);
      });
      terminal = true;
    } catch (err) {
      const e = err as Error;
      const retry = e instanceof WorkerFailed && !this.closing && row.attempts < this.cfg.maxResponseAttempts;
      const why = e instanceof BudgetError || e instanceof WorkerFailed ? e.message : `The engine failed: ${e.message.slice(0, 200)}`;
      this.log.error({ response_id: id, err: e.message, attempt: row.attempts }, "Immune response did not finish.");
      if (this.closing && e instanceof WorkerFailed) {
        // Shutting down: leave it running; recovery on the next boot queues it again.
        this.running.delete(id);
        return;
      }
      this.store.tx(() => {
        if (retry) {
          this.db.prepare("UPDATE responses SET status='queued', available_at=? WHERE id=?").run(Date.now() + 2000 * row.attempts, id);
          this.emit(id, { type: "trace", t: 0, stage: "service", message: `Interrupted. ${why} Queued again.` });
          this.ledger!.append("engine", "response.retry", id, { attempt: row.attempts, reason: why });
        } else {
          this.db.prepare("UPDATE responses SET status='failed', finished_at=?, error=? WHERE id=?").run(nowIso(), `Failed. ${why}`, id);
          this.emit(id, { type: "trace", t: 0, stage: "service", message: `Failed. ${why}` });
          this.ledger!.append("engine", "response.failed", id, { attempt: row.attempts, reason: why });
          this.webhooks.enqueue("response.failed", { response_id: id, reason: why });
        }
      });
      terminal = !retry;
    } finally {
      this.running.delete(id);
      if (terminal) for (const l of this.listeners.get(id) ?? []) l(-1, { type: "end", t: 0 });
      this.pump();
      this.sweepDeferred();
    }
  }

  /**
   * Engine 0.4.0 coverage decides what a response owns (N1). A behaviour stays deduplicated only when a
   * rule this response released binds it (or an existing rule knows it). An event no group seeded, an
   * event left unbound after a reject, and every `uncovered` id are queued again for a response of their
   * own (once; after that the normal reject window applies). An event a released rule does not bind
   * after a shadow verdict keeps no dedup record, so its next occurrence is looked at again.
   */
  private settleCoverage(responseId: string, coverage: CoverageEntry[], uncovered: string[]): void {
    const unc = new Set(uncovered);
    const requeued: string[] = [];
    const undeduped: string[] = [];
    const overBound: string[] = [];
    const seen = new Set<string>();
    const entries = [...coverage, ...uncovered.filter((u) => !coverage.some((c) => c.eventId === u)).map((u) => ({ eventId: u, knownBy: [], group: null, verdict: null, boundBy: [] }) as CoverageEntry)];
    for (const c of entries) {
      if (seen.has(c.eventId)) continue;
      seen.add(c.eventId);
      if (c.boundBy.length || c.knownBy.length) continue;
      const row = this.db.prepare("SELECT seq, signature, releases, key_id, priority FROM events WHERE id=? AND response_id=? ORDER BY seq DESC LIMIT 1").get(c.eventId, responseId) as { seq: number; signature: string; releases: number; key_id: string; priority: number } | undefined;
      if (!row) continue;
      const requeue = c.group === null || unc.has(c.eventId) || (c.verdict !== null && c.verdict !== "shadow");
      if (requeue && row.releases < 1) {
        if (this.requeueOverBound(row)) {
          overBound.push(c.eventId);
          continue;
        }
        this.db.prepare("UPDATE events SET disposition='novel_deferred', response_id=NULL, releases=releases+1, priority=? WHERE seq=?").run(Math.max(row.priority, REQUEUED_PRIORITY), row.seq);
        this.db.prepare("DELETE FROM behaviours WHERE signature=? AND response_id=?").run(row.signature, responseId);
        requeued.push(c.eventId);
      } else if (!requeue) {
        this.db.prepare("DELETE FROM behaviours WHERE signature=? AND response_id=?").run(row.signature, responseId);
        undeduped.push(c.eventId);
      }
    }
    if (requeued.length) {
      this.emit(responseId, { type: "trace", t: 0, stage: "service", message: `${requeued.length} event${requeued.length === 1 ? " was" : "s were"} not bound by any rule this response released. Queued again for a response of ${requeued.length === 1 ? "its" : "their"} own, never deduplicated against this one.` });
      this.ledger!.append("service", "response.released", responseId, { events: requeued.slice(0, 50), count: requeued.length, basis: "coverage" });
    }
    if (undeduped.length) this.ledger!.append("service", "response.unbound", responseId, { events: undeduped.slice(0, 50), count: undeduped.length, reason: "a rule was released but does not bind these events; they are not deduplicated" });
    this.flagOverBound(responseId, overBound);
  }

  /** A key's re-queued backlog is bounded (P3-6): beyond it, a rejected event stays with its response, flagged. */
  private requeueOverBound(row: { key_id: string; priority: number }): boolean {
    // Every re-queue counts, whatever its first priority (P4-4): no priority exempts an event from the bound.
    if (!this.cfg.maxRequeuedPerKey) return false;
    const n = (this.db.prepare("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred' AND key_id=? AND releases>=1").get(row.key_id) as { c: number }).c;
    return n >= this.cfg.maxRequeuedPerKey;
  }

  private flagOverBound(responseId: string, ids: string[]): void {
    if (!ids.length) return;
    const ins = this.db.prepare("INSERT INTO findings (ts, event_id, response_id, kind, pattern, detail, source) VALUES (?,?,?,?,?,?,?)");
    const now = nowIso();
    const detail = JSON.stringify({ detail: `Not queued again. This response rejected the event, and this key already holds ${this.cfg.maxRequeuedPerKey} rejected events waiting for responses of their own (a flood of junk looks like this). It stays with this response; hand it in with POST /v1/responses/report if it matters.` });
    for (const id of ids) ins.run(now, id, responseId, "analysis", "requeue-over-bound", detail, "service");
    this.emit(responseId, { type: "trace", t: 0, stage: "service", message: `${ids.length} rejected event${ids.length === 1 ? "" : "s"} not queued again: the key's re-queue backlog is at its bound of ${this.cfg.maxRequeuedPerKey}. Flagged as findings.` });
    this.ledger!.append("service", "response.requeue_over_bound", responseId, { events: ids.slice(0, 50), count: ids.length, bound: this.cfg.maxRequeuedPerKey });
    this.webhooks.enqueue("events.backlog", { count: ids.length, response_id: responseId, bound: this.cfg.maxRequeuedPerKey, reason: "re-queue bound reached" });
  }

  /**
   * A response owns only the events it seeded (security pass 2, N1, service side). Events the engine
   * did not target, that run a program none of its targets run, and that no existing rule knows are
   * given back: their behaviour record is released and they wait, deferred, for a response of their own
   * (once; a second miss stays with this response). Untargeted events of a targeted program are the
   * engine's choice among variants of one behaviour and stay, so junk cannot multiply into responses.
   */
  private releaseUncovered(responseId: string, targets: Map<string, { target: boolean; known: boolean; program: string }>): void {
    if (targets.size < 2 || ![...targets.values()].some((t) => t.target)) return;
    const targeted = new Set([...targets.values()].filter((t) => t.target).map((t) => t.program));
    const released: string[] = [];
    const overBound: string[] = [];
    for (const [eventId, t] of targets) {
      if (t.target || t.known || targeted.has(t.program)) continue;
      const row = this.db.prepare("SELECT seq, signature, releases, key_id, priority FROM events WHERE id=? AND response_id=? ORDER BY seq DESC LIMIT 1").get(eventId, responseId) as { seq: number; signature: string; releases: number; key_id: string; priority: number } | undefined;
      if (!row || row.releases >= 1) continue;
      if (this.requeueOverBound(row)) {
        overBound.push(eventId);
        continue;
      }
      this.db.prepare("UPDATE events SET disposition='novel_deferred', response_id=NULL, releases=releases+1, priority=? WHERE seq=?").run(Math.max(row.priority, REQUEUED_PRIORITY), row.seq);
      this.db.prepare("DELETE FROM behaviours WHERE signature=? AND response_id=?").run(row.signature, responseId);
      released.push(eventId);
    }
    this.flagOverBound(responseId, overBound);
    if (!released.length) return;
    this.emit(responseId, { type: "trace", t: 0, stage: "service", message: `${released.length} event${released.length === 1 ? " was" : "s were"} not targeted by this response. Queued again for a response of ${released.length === 1 ? "its" : "their"} own, never deduplicated against this one.` });
    this.ledger!.append("service", "response.released", responseId, { events: released.slice(0, 50), count: released.length });
  }

  /** Appends one event to a response's stream (inside a transaction); listeners hear it after commit. */
  private emit(responseId: string, ev: ImmuneEvent): number {
    const last = this.db.prepare("SELECT COALESCE(MAX(seq),0) s FROM response_events WHERE response_id=?").get(responseId) as { s: number };
    const seq = last.s + 1;
    this.db.prepare("INSERT INTO response_events (response_id, seq, type, json) VALUES (?,?,?,?)").run(responseId, seq, ev.type, JSON.stringify(ev));
    this.store.onCommit(() => {
      for (const l of this.listeners.get(responseId) ?? []) l(seq, ev);
    });
    return seq;
  }

  subscribe(responseId: string, l: Listener): () => void {
    let set = this.listeners.get(responseId);
    if (!set) this.listeners.set(responseId, (set = new Set()));
    set.add(l);
    return () => {
      set!.delete(l);
      if (set!.size === 0) this.listeners.delete(responseId);
    };
  }

  listenerCount(responseId: string): number {
    return this.listeners.get(responseId)?.size ?? 0;
  }

  /**
   * Boot: responses left running by a crash or kill are queued again. An attempt cut short by a restart
   * is given back (security pass 3, P3-13): restarts count separately, so routine restarts never use up
   * a response's attempts. Only a response interrupted by `MAX_INTERRUPTIONS` restarts in a row (one
   * that may itself be bringing the service down) is failed.
   */
  recover(): void {
    const rows = this.db.prepare("SELECT id, attempts, interruptions FROM responses WHERE status='running'").all() as { id: string; attempts: number; interruptions: number }[];
    for (const r of rows) {
      this.store.tx(() => {
        if (r.interruptions + 1 >= MAX_INTERRUPTIONS) {
          this.db.prepare("UPDATE responses SET status='failed', finished_at=?, error=?, interruptions=interruptions+1 WHERE id=?").run(nowIso(), `Failed. Interrupted by ${r.interruptions + 1} restarts.`, r.id);
          this.emit(r.id, { type: "trace", t: 0, stage: "service", message: `Failed. Interrupted by ${r.interruptions + 1} restarts.` });
          this.ledger!.append("service", "response.failed", r.id, { reason: "interrupted by restarts", interruptions: r.interruptions + 1, attempt: r.attempts });
          this.webhooks.enqueue("response.failed", { response_id: r.id, reason: "interrupted by restarts" });
        } else {
          this.db.prepare("UPDATE responses SET status='queued', available_at=?, attempts=MAX(attempts-1, 0), interruptions=interruptions+1 WHERE id=?").run(Date.now(), r.id);
          this.emit(r.id, { type: "trace", t: 0, stage: "service", message: "Interrupted by a restart. Queued again. The attempt does not count." });
          this.ledger!.append("service", "response.requeued", r.id, { reason: "interrupted by restart", attempt: r.attempts, interruptions: r.interruptions + 1 });
        }
      });
    }
    if (rows.length) this.log.warn({ responses: rows.length }, "Recovered responses interrupted by the last shutdown.");
  }

  /**
   * Deferred novel events are picked up as soon as the queue has room. They are never dropped. One
   * response per program (and a released event alone), and only for keys with room in their share of
   * the queue, so one key's backlog does not hold back everyone else's.
   */
  /** Age in seconds of the oldest deferred event (0 when none). */
  oldestDeferredS(): number {
    const r = this.db.prepare("SELECT MIN(received_at) t FROM events WHERE disposition='novel_deferred'").get() as { t: string | null };
    return r.t ? Math.max(0, Math.round((Date.now() - Date.parse(r.t)) / 1000)) : 0;
  }

  private backlogAlarmAt = 0;

  sweepDeferred(): void {
    if (this.sweeping || !this.ready) return;
    this.sweeping = true;
    try {
      if (this.cfg.deferredAlarmS && Date.now() - this.backlogAlarmAt > 600_000) {
        const age = this.oldestDeferredS();
        if (age > this.cfg.deferredAlarmS) {
          this.backlogAlarmAt = Date.now();
          const n = (this.db.prepare("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred'").get() as { c: number }).c;
          this.log.warn({ oldest_s: age, deferred: n }, "Deferred backlog older than its alarm threshold.");
          this.store.tx(() => this.webhooks.enqueue("events.backlog", { oldest_s: age, deferred: n, threshold_s: this.cfg.deferredAlarmS, reason: "deferred events older than the threshold" }));
        }
      }
      const skipKeys = new Set<string>();
      for (let guard = 0; guard < 20; guard++) {
        if (this.cfg.maxQueuedResponses - this.queueDepth() <= 0) return;
        const rows = this.db.prepare(
          "SELECT seq, id, signature, key_id, releases, priority, json_extract(json, '$.Image') img, json_extract(json, '$.OriginalFileName') ofn FROM events WHERE disposition='novel_deferred' ORDER BY priority, seq LIMIT ?",
        ).all(this.cfg.maxIncidentEvents * 8) as { seq: number; id: string; signature: string; key_id: string; releases: number; priority: number; img: string | null; ofn: string | null }[];
        if (rows.length === 0) return;
        const lead = rows.find((r) => !skipKeys.has(r.key_id) && this.keyQueueRoom(r.key_id) > 0);
        if (!lead) return;
        const prog = (r: (typeof rows)[number]) => programOf({ Image: r.img ?? "", OriginalFileName: r.ofn ?? undefined } as unknown as ProcEvent, this.engine);
        const opened = this.store.tx(() => {
          const group: typeof rows = [];
          const dups: number[] = [];
          const seen = new Set<string>();
          for (const r of rows) {
            if (r.key_id !== lead.key_id) continue;
            const prior = this.priorResponse(r.signature);
            if (prior) {
              this.db.prepare("UPDATE events SET disposition='duplicate', response_id=? WHERE seq=?").run(prior, r.seq);
            } else if (seen.has(r.signature)) {
              dups.push(r.seq);
            } else if (group.length === 0 || (lead.releases === 0 && r.releases === 0 && group.length < this.cfg.maxIncidentEvents && prog(r) === prog(lead))) {
              group.push(r);
              seen.add(r.signature);
            }
          }
          if (!group.length) return false;
          const id = this.openResponse(group.map((r) => r.id), "novel", "deferred", lead.key_id, lead.priority);
          const now = nowIso();
          for (const r of group) {
            this.db.prepare("UPDATE events SET disposition='novel', response_id=? WHERE seq=?").run(id, r.seq);
            this.db.prepare("UPDATE findings SET response_id=? WHERE event_id=? AND response_id IS NULL").run(id, r.id);
            this.db.prepare("INSERT INTO behaviours (signature, response_id, opened_at) VALUES (?,?,?) ON CONFLICT(signature) DO UPDATE SET response_id=excluded.response_id, opened_at=excluded.opened_at").run(r.signature, id, now);
          }
          for (const d of dups) this.db.prepare("UPDATE events SET disposition='duplicate', response_id=? WHERE seq=?").run(id, d);
          this.ledger!.append("engine", "response.open", id, { events: group.map((r) => r.id), reason: "deferred" });
          return true;
        });
        if (!opened) skipKeys.add(lead.key_id);
      }
    } catch (err) {
      this.log.error({ err: (err as Error).message }, "Deferred sweep failed.");
    } finally {
      this.sweeping = false;
    }
  }

  private heldRunning = false;

  /**
   * Events held because the request reached its deadline (or a worker failed) are analysed again in
   * the background when the analysis queue is quiet (N2), up to `heldRetries` times. An event that ran
   * over its own budget is not retried: it would only run over again.
   */
  async sweepHeld(): Promise<number> {
    if (this.heldRunning || !this.ready || !this.analysis) return 0;
    if (this.analysis.pendingEvents > this.cfg.maxPendingEvents / 10) return 0;
    this.heldRunning = true;
    try {
      const rows = this.db.prepare(
        "SELECT seq, id, json, key_id, source FROM events WHERE disposition='quarantined' AND requeues < ? AND (findings LIKE '%\"analysis-deadline\"%' OR findings LIKE '%\"worker-failed\"%') ORDER BY seq LIMIT 64",
      ).all(this.cfg.heldRetries) as { seq: number; id: string; json: string; key_id: string; source: string | null }[];
      if (!rows.length) return 0;
      const events = rows.map((r) => JSON.parse(r.json) as ProcEvent);
      const { results } = await this.analysis.analyze(events, Date.now() + this.cfg.requestBudgetMs, "held");
      const counts: Record<string, number> = {};
      this.store.tx(() => {
        const now = nowIso();
        for (let i = 0; i < rows.length; i++) {
          const r = rows[i]!;
          const res = results[i]!;
          let disp = "quarantined";
          if (res.ok && res.knownBy.length) disp = "known";
          else if (res.ok && !res.partial) disp = res.novelty.novel || res.injection.length ? "novel_deferred" : "self";
          counts[disp] = (counts[disp] ?? 0) + 1;
          if (disp === "quarantined") {
            this.db.prepare("UPDATE events SET requeues=requeues+1 WHERE seq=?").run(r.seq);
            continue;
          }
          const ok = res as AnalysisOk;
          this.db.prepare("UPDATE events SET disposition=?, requeues=requeues+1, novelty=?, known_by=?, injection=? WHERE seq=?")
            .run(disp, JSON.stringify({ score: ok.novelty.score, novel: ok.novelty.novel, reasons: ok.novelty.reasons }), JSON.stringify(ok.knownBy), JSON.stringify(ok.injection), r.seq);
          this.db.prepare("INSERT INTO findings (ts, event_id, kind, pattern, detail, source) VALUES (?,?,?,?,?,?)")
            .run(now, r.id, "analysis", "reanalysed", JSON.stringify({ detail: `Analysed after being held: ${disp}.` }), r.source ?? "service");
          for (const ruleId of ok.hits) {
            const rr = this.db.prepare("SELECT * FROM rules WHERE id=?").get(ruleId) as RuleRow | undefined;
            if (!rr || rr.paused || rr.retired || rr.integrity !== "ok") continue;
            const ring = this.effectiveRing(rr, events[i]!);
            this.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)").run(ruleId, r.id, ring, now, rr.ring);
            if (ring !== "shadow") this.webhooks.enqueue("rule.hit", { rule_id: ruleId, ring, count: 1, event_ids: [r.id], late: true });
            const ev = events[i] as { Computer?: unknown };
            this.publish("detection.hit", { rule_id: ruleId, event_ids: [r.id], count: 1, host: typeof ev.Computer === "string" && ev.Computer.trim() ? ev.Computer.trim().toLowerCase() : null, ring, ts: now, source: "rule" });
          }
        }
        this.recordEvaluations(results.filter((_, i) => rows[i] !== undefined), now);
        this.ledger!.append("service", "events.reanalysed", null, { count: rows.length, dispositions: counts, first_event_id: rows[0]!.id });
        this.webhooks.enqueue("events.requeued", { count: rows.length, dispositions: counts });
      });
      return rows.length;
    } catch (err) {
      this.log.error({ err: (err as Error).message }, "Held-event sweep failed.");
      return 0;
    } finally {
      this.heldRunning = false;
    }
  }

  /**
   * Retention (N11): events and response streams older than `retentionDays` are removed, except the
   * events and stream of any response that produced a rule (the rule's evidence). The ledger keeps
   * counts and payload hashes of everything ingested, so the audit trail survives the deletion.
   */
  retentionSweep(): { events: number; streams: number } {
    if (!this.cfg.retentionDays || !this.ledger) return { events: 0, streams: 0 };
    const cutoff = new Date(Date.now() - this.cfg.retentionDays * 86_400_000).toISOString();
    return this.store.tx(() => {
      const keep = "SELECT id FROM responses WHERE rule_id IS NOT NULL OR status IN ('queued','running')";
      const gone = `received_at < ? AND disposition NOT IN ('novel_deferred') AND (response_id IS NULL OR response_id NOT IN (${keep}))`;
      this.retro.index.forget(gone, cutoff);
      const ev = this.db.prepare(`DELETE FROM events WHERE ${gone}`).run(cutoff).changes;
      this.db.prepare("DELETE FROM idempotency WHERE created_at < ?").run(cutoff);
      this.db.prepare("DELETE FROM sensor_beats WHERE minute < ?").run(cutoff.slice(0, 16));
      const st = this.db.prepare(`DELETE FROM response_events WHERE response_id IN (SELECT id FROM responses WHERE COALESCE(finished_at, created_at) < ? AND id NOT IN (${keep}))`).run(cutoff).changes;
      const wh = this.db.prepare("DELETE FROM webhook_outbox WHERE status IN ('delivered','failed','dropped') AND created_at < ?").run(cutoff).changes;
      if (ev || st || wh) this.ledger!.append("service", "retention.sweep", null, { events_removed: Number(ev), stream_events_removed: Number(st), webhook_rows_removed: Number(wh), older_than: cutoff, retention_days: this.cfg.retentionDays });
      return { events: Number(ev), streams: Number(st) };
    });
  }

  // ---- rules, certificates, integrity ------------------------------------------------------------------------

  /**
   * Certificate check through the engine (round 5, claim 4). Trust is decided on every call, from the
   * key ring's current window (notBefore, notAfter, distrust): a key whose window ended refuses its
   * certificates at once, in a running process. Only the signature check itself is cached, keyed by the
   * certificate bytes and the key id, because it depends on nothing else.
   */
  verifyCertSignature(cert: Certificate, opts: { expiredLegacyOk?: boolean } = {}): { ok: boolean; reason: string } {
    const pub = String(cert.publicKey ?? "").toLowerCase();
    const wellFormed = /^[0-9a-f]{64}$/.test(pub);
    // F7: to RETIRE a rule certified under the legacy key after its window ended, the signature is still checked, only the window is not.
    const trusted = (this.keys?.certificateKeys() ?? []).includes(pub) || (!!opts.expiredLegacyOk && !!this.keys?.isExpiredLegacy(pub));
    if (!wellFormed || !trusted) {
      return { ok: false, reason: `signed by a key this deployment does not trust (key id ${wellFormed ? keyIdOf(pub) : "unreadable"})` };
    }
    const cacheKey = `${sha256(JSON.stringify(cert))}|${keyIdOf(pub)}`;
    const hit = this.certCache.get(cacheKey);
    if (hit) return hit;
    let out: { ok: boolean; reason: string };
    try {
      out = this.engine!.verifyCertificateDetailed
        ? this.engine!.verifyCertificateDetailed(cert, pub)
        : (this.engine!.verifyCertificate(cert, pub) ? { ok: true, reason: "signature valid" } : { ok: false, reason: "signature does not verify" });
    } catch (err) {
      out = { ok: false, reason: `malformed certificate: ${(err as Error).message.slice(0, 120)}` };
    }
    this.certCache.set(cacheKey, out);
    return out;
  }

  /** The certificate must verify and must cover exactly the rule text that runs and is exported. */
  verifyBinding(yaml: string, cert: Certificate | null, opts: { expiredLegacyOk?: boolean } = {}): { ok: boolean; reason: string } {
    if (!cert) return { ok: false, reason: "the certificate is missing or malformed" };
    const sig = this.verifyCertSignature(cert, opts);
    if (!sig.ok) return { ok: false, reason: `the certificate does not verify: ${sig.reason}` };
    if (sha256(yaml) !== cert.body.rule.sha256) return { ok: false, reason: "the stored rule text does not match the sha256 in its certificate" };
    if (typeof cert.body.rule.yaml === "string" && cert.body.rule.yaml !== yaml) return { ok: false, reason: "the stored rule text differs from the text inside its certificate" };
    return { ok: true, reason: "the certificate verifies and covers this rule text" };
  }

  certificateOf(rule: RuleRow): Certificate | null {
    const row = this.db.prepare("SELECT json FROM certificates WHERE id=?").get(rule.certificate_id) as { json: string } | undefined;
    if (!row) return null;
    try {
      return asCertificate(JSON.parse(row.json));
    } catch {
      return null;
    }
  }

  /**
   * Identity and state, not just text (security pass 2, N5): the rule id is derived from its text, the
   * certificate row names this rule, and the state tuple (ring, flags, canary record, version) carries
   * the ledger key's signature made at every change. Swapping text and certificate with another
   * certified rule, or editing a flag in the database, fails here.
   */
  verifyRule(r: RuleRow, opts: { expiredLegacyOk?: boolean } = {}): { ok: boolean; reason: string; cert: Certificate | null } {
    const cert = this.certificateOf(r);
    const b = this.verifyBinding(r.yaml, cert, opts);
    if (!b.ok) return { ...b, cert };
    if (r.id !== "mth-" + sha256(r.yaml).slice(0, 12)) return { ok: false, reason: "the rule id is not the one its text derives (text and certificate were moved from another rule)", cert };
    const owner = this.db.prepare("SELECT rule_id FROM certificates WHERE id=?").get(r.certificate_id) as { rule_id: string | null } | undefined;
    if (!owner || owner.rule_id !== r.id) return { ok: false, reason: "the certificate on record belongs to a different rule", cert };
    if (r.yaml_sha256 && r.yaml_sha256 !== sha256(r.yaml)) return { ok: false, reason: "the stored rule text does not match the sha256 recorded at creation", cert };
    const st = this.verifyState(r);
    if (!st.ok) return { ok: false, reason: st.reason, cert };
    return { ok: true, reason: "the certificate verifies and covers this rule text, and the rule's state carries a valid signature", cert };
  }

  private stateMessage(r: RuleRow): string {
    const tuple = {
      id: r.id, ring: r.ring, paused: r.paused, pinned: r.pinned, retired: r.retired, rule_sha256: sha256(r.yaml), certificate_id: r.certificate_id,
      canary_at: r.canary_at, canary_by: r.canary_by, canary_group_sha256: r.canary_group ? sha256(r.canary_group) : null, state_version: r.state_version,
    };
    return `mithridate.rule-state/1|${JSON.stringify(tuple)}`;
  }

  private verifyState(r: RuleRow): { ok: boolean; reason: string } {
    if (!this.keys) return { ok: false, reason: "no key to check the rule's state" };
    if (!r.state_sig) return { ok: false, reason: "the rule's state carries no signature" };
    const msg = this.stateMessage(r);
    if (!this.keys.ledgerKeys().some((k) => ed25519Verify(k, msg, r.state_sig!))) {
      return { ok: false, reason: "the rule's state (ring, paused, retired, canary record) does not match its signature: it was changed outside the service" };
    }
    const brokenAt = this.afterBreak.get(r.id);
    if (brokenAt !== undefined && this.chainProblem) {
      return { ok: false, reason: `the ledger chain breaks at entry ${this.chainProblem.first_bad}, and entry ${brokenAt} after the break names this rule: the rule's state records cannot be read from an unbroken chain, so its state is not trusted` };
    }
    if (this.ledgerStates) {
      // Round 5: the record is read from the ledger table now, not from a map loaded at boot, so a ledger
      // edit after boot is seen by the next verification (and by `cas`, inside the transaction).
      const rec = this.ledgerRecordOf(r.id);
      if (!rec) return { ok: false, reason: "the ledger holds no state record for this rule: its row was added or re-signed outside the service" };
      if (rec.version !== r.state_version || rec.sha !== sha256(msg)) {
        return { ok: false, reason: `the rule's state is not the latest state the ledger records (row state version ${r.state_version}, ledger state version ${rec.version}): an older copy was restored or the row was edited` };
      }
      // Security pass 5, F1: the ledger table is read by a database writer's rules (rows can be deleted or
      // copied), so the state also has to agree with the map `sealState` keeps in this process. The map is
      // a floor: it only ever rises (every seal, every verified read). A row, or a ledger table, that has
      // fallen below it is held, however consistent the table looks.
      const floor = this.ledgerStates.get(r.id);
      if (floor) {
        if (floor.version > r.state_version) {
          return { ok: false, reason: `the rule's state (version ${r.state_version}) is older than the state this service sealed or accepted (version ${floor.version}): the ledger records for the newer state were removed or an older row was restored` };
        }
        if (floor.version === r.state_version && floor.sha !== rec.sha) {
          return { ok: false, reason: "the rule's state does not match the state this service sealed for that version: the ledger record was replaced" };
        }
      }
      if (!floor || floor.version < rec.version) this.ledgerStates.set(r.id, rec);
    }
    return { ok: true, reason: "state signed and matches the ledger" };
  }

  /**
   * Signs the rule's current state tuple with the ledger key and records (state_version, state sha256)
   * in the ledger (security pass 3, P3-5). Called inside the transaction of every change. The ledger is
   * anchored by the signed head; rule rows are not, so a row is trusted only when it is the state the
   * ledger last recorded for it: an older signed row restored from a backup no longer verifies.
   */
  private sealState(id: string): void {
    const r = this.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as unknown as RuleRow;
    const msg = this.stateMessage(r);
    this.db.prepare("UPDATE rules SET state_sig=? WHERE id=?").run(this.keys!.signLedger(msg), id);
    const rec = { version: r.state_version, sha: sha256(msg) };
    this.ledger!.append("service", "rule.state", id, { state_version: rec.version, state_sha256: rec.sha, ring: r.ring, paused: !!r.paused, retired: !!r.retired, pinned: !!r.pinned });
    if (this.ledgerStates) {
      const prev = this.ledgerStates.get(id);
      this.ledgerStates.set(id, rec);
      this.store.onRollback(() => {
        if (prev) this.ledgerStates!.set(id, prev);
        else this.ledgerStates!.delete(id);
      });
    }
  }

  /** Rule states as the migration record holds them (the baseline for a rule with no later rule.state entry). */
  private migBaseline = new Map<string, { version: number; sha: string }>();
  private migSeq = 0;

  /** The state the ledger table records for a rule now: its latest authentic rule.state entry, else the migration baseline. */
  private ledgerRecordOf(id: string): { version: number; sha: string } | null {
    const limit = this.chainProblem ? this.chainProblem.first_bad : Number.MAX_SAFE_INTEGER;
    const e = this.ledger!.latestRuleState(id, this.migSeq, limit);
    if (e) {
      const d = e.data as { state_version?: unknown; state_sha256?: unknown };
      if (typeof d.state_version === "number" && typeof d.state_sha256 === "string") return { version: d.state_version, sha: d.state_sha256 };
      return null;
    }
    return this.migBaseline.get(id) ?? null;
  }

  /** Rules named by an authentic ledger entry after a chain break (rule id to that entry's seq). */
  private afterBreak = new Map<string, number>();
  /** The latest state the ledger records for each rule; null until the boot migration has loaded it. */
  private ledgerStates: Map<string, { version: number; sha: string }> | null = null;
  /** Ledger entries left unsigned after the migration (forged appends): reported, never signed. */
  ledgerUnsigned: number[] = [];

  /**
   * Boot. Once per database, recorded by a `service.migration` entry signed with the ledger key
   * (security pass 3, P3-3 and P3-4): legacy ledger entries are countersigned (a prefix only, see
   * `countersignLegacy`), rules stored before state signatures are sealed if their text and certificate
   * still bind, and every rule's (state_version, state sha256) is recorded. After that record exists,
   * nothing is ever sealed or countersigned at boot: an unsigned rule row is a state mismatch, an
   * unsigned ledger entry fails verification, and each row is reconciled against the ledger.
   */
  private async migrate(): Promise<void> {
    const ledger = this.ledger!;
    // P4-2: the whole chain, verified before anything is reconciled from it. Before the migration an
    // unsigned legacy prefix is allowed; the structure (sequence, links, hashes) never is.
    let mig: ReturnType<AuditLedger["migrationRecord"]> = null;
    if (ledger.migrationProblem) {
      if (!this.cfg.migrationOverride) {
        this.raiseIntegrity("migration-missing", ledger.migrationProblem, { migration: ledger.migrationAnchor });
        this.log.error({ reason: ledger.migrationProblem }, "The one-time migration record named by the signed head is not trusted. Not ready.");
        return;
      }
      mig = await this.overrideMigration(ledger.migrationProblem);
    }
    mig ??= ledger.anchoredMigration();
    if (!mig && !ledger.migrationAnchor) {
      // A head written before format 2 (round-3 database): adopt an authentic record once, into the signed head.
      const old = ledger.migrationRecord();
      if (old) {
        ledger.adoptMigration(old);
        mig = old;
      } else if (ledger.migrationRowExists()) {
        // A migration entry is present but not authentic (signature removed): never a reason to migrate again.
        ledger.migrationProblem = "the database holds a one-time migration entry that carries no valid signature: its signature was removed or changed";
        if (!this.cfg.migrationOverride) {
          this.raiseIntegrity("migration-missing", ledger.migrationProblem, {});
          this.log.error({ reason: ledger.migrationProblem }, "Not ready.");
          return;
        }
        mig = await this.overrideMigration(ledger.migrationProblem);
      } else {
        const pre = await ledger.verify({ allowUnsigned: true });
        if (!pre.ok) {
          ledger.migrationProblem = `the one-time migration did not run because the ledger chain is broken: ${pre.reason}`;
          this.raiseIntegrity("ledger-chain-broken", ledger.migrationProblem, { first_bad: pre.first_bad });
          return;
        }
        mig = this.runMigration(await ledger.countersignLegacy());
      }
    }
    const v = await this.applyChain(await ledger.verify());
    this.reconcile(mig!, v);
  }

  /** The one-time migration (fresh or legacy database): runs only when no migration was ever recorded. */
  private runMigration(cs: { signed: number; through: number; refused: number[] }): NonNullable<ReturnType<AuditLedger["migrationRecord"]>> {
    const ledger = this.ledger!;
    const sealed: string[] = [];
    const states: { id: string; state_version: number; state_sha256: string }[] = [];
    const rows = this.db.prepare("SELECT * FROM rules").all() as unknown as RuleRow[];
    const mig = this.store.tx(() => {
      for (const r of rows) {
        const b = this.verifyBinding(r.yaml, this.certificateOf(r));
        if (!b.ok || r.id !== "mth-" + sha256(r.yaml).slice(0, 12)) continue;
        if (!r.state_sig) {
          this.db.prepare("UPDATE certificates SET rule_id=? WHERE id=? AND rule_id IS NULL").run(r.id, r.certificate_id);
          this.db.prepare("UPDATE rules SET state_sig=? WHERE id=?").run(this.keys!.signLedger(this.stateMessage(r)), r.id);
          sealed.push(r.id);
        } else if (!this.verifyState(r).ok) continue;
        states.push({ id: r.id, state_version: r.state_version, state_sha256: sha256(this.stateMessage(r)) });
      }
      const e = ledger.append("service", MIGRATION_KIND, null, {
        schema: 3, ledger_countersigned: cs.signed, ledger_countersigned_through: cs.through, ledger_refused: cs.refused.slice(0, 50),
        rules_sealed: sealed, rule_states: states,
        reason: "One-time migration: legacy entries and rule states signed once. From here on an unsigned or mismatched row is an integrity finding, never sealed. Recorded in the signed head on the keys volume.",
      });
      ledger.anchorMigration(e);
      return e;
    });
    if (cs.refused.length) this.log.error({ entries: cs.refused.slice(0, 20) }, "Unsigned ledger entries after a signed entry, past the signed head, or of a signed-only kind were not countersigned.");
    return mig;
  }

  /**
   * MITHRIDATE_MIGRATION_OVERRIDE (P4-1): the operator accepts a database whose migration record is
   * missing or unsigned. Recorded as its own signed entry, which the signed head then names. Nothing is
   * sealed or countersigned: rule states come only from authentic rule.state entries in the unbroken chain,
   * so a row the attacker edited stays held.
   */
  private async overrideMigration(problem: string): Promise<NonNullable<ReturnType<AuditLedger["migrationRecord"]>>> {
    const ledger = this.ledger!;
    const pre = await ledger.verify({ allowUnsigned: true });
    const limit = pre.ok ? Number.MAX_SAFE_INTEGER : pre.first_bad;
    const states = new Map<string, { id: string; state_version: number; state_sha256: string }>();
    for (const e of ledger.entriesOfKind(["rule.state"])) {
      if (e.seq >= limit) continue;
      const d = e.data as { target?: unknown; state_version?: unknown; state_sha256?: unknown };
      if (typeof d.target === "string" && typeof d.state_version === "number" && typeof d.state_sha256 === "string") states.set(d.target, { id: d.target, state_version: d.state_version, state_sha256: d.state_sha256 });
    }
    const anchor = ledger.migrationAnchor;
    ledger.migrationProblem = null;
    const e = this.store.tx(() => {
      const x = ledger.append("operator", MIGRATION_OVERRIDE_KIND, null, {
        reason: "MITHRIDATE_MIGRATION_OVERRIDE: the operator accepted this database although its one-time migration record is not trusted. Nothing was sealed or countersigned.",
        problem, previous_migration: anchor, chain_ok: pre.ok, chain_reason: pre.reason, rule_states: [...states.values()],
      });
      ledger.anchorMigration(x);
      this.db.prepare("INSERT INTO findings (ts, kind, pattern, detail, source) VALUES (?,?,?,?,?)").run(nowIso(), "integrity", "migration-override", JSON.stringify({ detail: `The operator accepted this database with MITHRIDATE_MIGRATION_OVERRIDE. Problem: ${problem}` }), "service");
      this.webhooks.enqueue("integrity.mismatch", { ledger: true, reason: `migration override: ${problem}` });
      return x;
    });
    this.log.warn({ problem }, "Migration override recorded.");
    return e;
  }

  /** Reconciles rule rows from the migration record and the authentic rule.state entries of the unbroken chain only (P4-2). */
  private reconcile(mig: { seq: number; data: unknown }, v: LedgerVerify): void {
    const ledger = this.ledger!;
    const limit = v.ok ? Number.MAX_SAFE_INTEGER : v.first_bad;
    const states = new Map<string, { version: number; sha: string }>();
    if (mig.seq < limit) {
      for (const x of ((mig.data as { rule_states?: unknown }).rule_states as { id: string; state_version: number; state_sha256: string }[] | undefined) ?? []) {
        states.set(x.id, { version: x.state_version, sha: x.state_sha256 });
      }
    }
    for (const e of ledger.entriesOfKind(["rule.state"])) {
      if (e.seq < mig.seq || e.seq >= limit) continue;
      const d = e.data as { target?: unknown; state_version?: unknown; state_sha256?: unknown };
      if (typeof d.target === "string" && typeof d.state_version === "number" && typeof d.state_sha256 === "string") states.set(d.target, { version: d.state_version, sha: d.state_sha256 });
    }
    this.ledgerStates = states;
    this.migSeq = mig.seq;
    this.migBaseline = new Map();
    if (mig.seq < limit) {
      for (const x of ((mig.data as { rule_states?: unknown }).rule_states as { id: string; state_version: number; state_sha256: string }[] | undefined) ?? []) {
        this.migBaseline.set(x.id, { version: x.state_version, sha: x.state_sha256 });
      }
    }
    // A rule named by an authentic entry past the break may have had a state change whose record was
    // removed: it is held, not trusted from the prefix (P4-2).
    this.afterBreak = !v.ok && v.first_bad >= 0 ? this.rulesAfter(v.first_bad) : new Map();
    this.ledgerUnsigned = ledger.unsignedEntries();
    if (this.ledgerUnsigned.length) {
      const detail = `Ledger entries ${this.ledgerUnsigned.slice(0, 10).join(", ")}${this.ledgerUnsigned.length > 10 ? " and more" : ""} carry no signature after the one-time migration: they were not written by this service. They are never countersigned; verification fails at the first one.`;
      this.raiseIntegrity("ledger-unsigned", detail, { entries: this.ledgerUnsigned.slice(0, 50) });
      this.log.error({ entries: this.ledgerUnsigned.slice(0, 20) }, "Unsigned ledger entries after the migration.");
    }
  }

  /** Rules named by an authentic ledger entry at or after entry `from` (rule id to that entry's seq). */
  private rulesAfter(from: number): Map<string, number> {
    const out = new Map<string, number>();
    if (from < 0) return out;
    for (const e of this.ledger!.authenticFrom(from)) {
      const target = (e.data as { target?: unknown }).target;
      if (typeof target === "string" && target.startsWith("mth-") && !out.has(target)) out.set(target, e.seq);
    }
    return out;
  }

  /** An integrity finding without a rule, recorded once per detail, with its webhook. */
  raiseIntegrity(pattern: string, detail: string, extra: Record<string, unknown>): void {
    const have = this.db.prepare("SELECT 1 FROM findings WHERE kind='integrity' AND pattern=? AND detail=?").get(pattern, JSON.stringify({ detail }));
    if (have) return;
    this.store.tx(() => {
      this.db.prepare("INSERT INTO findings (ts, kind, pattern, detail, source) VALUES (?,?,?,?,?)").run(nowIso(), "integrity", pattern, JSON.stringify({ detail }), "service");
      this.webhooks.enqueue("integrity.mismatch", { ledger: true, pattern, reason: detail, ...extra });
    });
  }

  /**
   * Why every rule's promotions are held (P4-2): the ledger chain does not verify. Set at boot and by the
   * chain timer; cleared only when the chain verifies again or the operator accepts the break
   * (MITHRIDATE_LEDGER_BREAK_ACCEPT, recorded in the ledger and the signed head).
   */
  chainProblem: { reason: string; first_bad: number; checked_at: string } | null = null;
  chainCheckedAt: string | null = null;
  chainCheckMs: number | null = null;

  /** Full chain verification on the timer (P4-2). */
  async checkChain(): Promise<LedgerVerify | null> {
    if (!this.ledger || !this.keys || this.ledger.anchorProblem || this.ledger.migrationProblem) return null;
    return this.applyChain(await this.ledger.verify());
  }

  private async applyChain(v: LedgerVerify): Promise<LedgerVerify> {
    const ledger = this.ledger!;
    this.chainCheckedAt = v.checked_at;
    if (!v.ok && v.first_bad >= 0 && this.cfg.ledgerBreakAccept === v.first_bad && !ledger.breaksAccepted.some((b) => b.at === v.first_bad)) {
      const at = v.first_bad;
      this.store.tx(() => {
        const e = ledger.append("operator", BREAK_ACCEPTED_KIND, null, { at, reason: `MITHRIDATE_LEDGER_BREAK_ACCEPT=${at}: the operator accepted the break in the ledger chain.`, verify_reason: v.reason });
        ledger.acceptBreak(at, e.seq);
      });
      this.log.warn({ at, reason: v.reason }, "Ledger chain break accepted by the operator (recorded).");
      return this.applyChain(await ledger.verify());
    }
    if (v.ok) {
      if (this.chainProblem) this.log.warn({ reason: v.reason }, "Ledger chain verifies again; transitions released.");
      this.chainProblem = null;
      this.afterBreak = new Map();
      return v;
    }
    const newBreak = !this.chainProblem || this.chainProblem.first_bad !== v.first_bad;
    this.chainProblem = { reason: v.reason, first_bad: v.first_bad, checked_at: v.checked_at };
    // Security pass 5, F1: the rules the broken tail names are held from this moment, not from boot, and every
    // rule is checked again now so enforcement stops acting on state that no longer verifies.
    this.afterBreak = this.rulesAfter(v.first_bad);
    if (newBreak && this.started && this.ledgerStates) {
      try {
        this.integrityScan();
      } catch (err) {
        this.log.error({ err: (err as Error).message }, "Integrity scan after a chain break failed.");
      }
    }
    this.raiseIntegrity("ledger-chain-broken", `The ledger chain does not verify: ${v.reason}. Every rule's promotions are held until an operator acts (restore the ledger, or accept the break with MITHRIDATE_LEDGER_BREAK_ACCEPT=${v.first_bad}, recorded).`, { first_bad: v.first_bad });
    this.log.error({ reason: v.reason, first_bad: v.first_bad }, "Ledger chain broken; promotions held.");
    return v;
  }

  /** Records an integrity change once (not on every check): ledger, finding, webhook. */
  private markIntegrity(r: RuleRow, ok: boolean, reason: string): void {
    const status = ok ? "ok" : "mismatch";
    if (r.integrity === status) return;
    this.store.tx(() => {
      this.db.prepare("UPDATE rules SET integrity=?, integrity_reason=? WHERE id=?").run(status, ok ? null : reason, r.id);
      if (!ok) {
        this.db.prepare("INSERT INTO findings (ts, rule_id, kind, pattern, detail, source) VALUES (?,?,?,?,?,?)")
          .run(nowIso(), r.id, "integrity", /state/.test(reason) ? "state-mismatch" : /rule id|belongs to a different rule/.test(reason) ? "identity-mismatch" : "certificate-mismatch",
            JSON.stringify({ detail: `Held. ${reason}. The rule does not run, promote or export until its text, certificate and state agree again.` }), "service");
        this.ledger!.append("service", "integrity.mismatch", r.id, { reason, ring: r.ring, yaml_sha256: sha256(r.yaml) });
        this.webhooks.enqueue("integrity.mismatch", { rule_id: r.id, ring: r.ring, reason });
        this.log.error({ rule_id: r.id, reason }, "Rule integrity check failed.");
      } else if (r.integrity === "mismatch") {
        this.ledger!.append("service", "integrity.restored", r.id, { reason });
        this.webhooks.enqueue("integrity.restored", { rule_id: r.id });
      }
    });
    r.integrity = status;
  }

  /** Every rule is checked against its certificate on boot and every five minutes; active rules are re-sent to the workers. */
  integrityScan(): void {
    try {
      this.checkLegacyWindow();
    } catch (err) {
      this.log.error({ err: (err as Error).message }, "Legacy window check failed.");
    }
    const rows = this.db.prepare("SELECT * FROM rules").all() as unknown as RuleRow[];
    for (const r of rows) {
      const v = this.verifyRule(r);
      this.markIntegrity(r, v.ok, v.reason);
    }
    this.refreshRules();
  }

  /** Sends the runnable bred rules to the analysis workers: active, and bound to a verifying certificate. */
  refreshRules(): void {
    if (!this.analysis) return;
    const rows = this.db.prepare("SELECT * FROM rules WHERE paused=0 AND retired=0 AND quarantined_at IS NULL").all() as unknown as RuleRow[];
    const runnable: { id: string; yaml: string }[] = [];
    for (const r of rows) {
      const v = this.verifyRule(r);
      if (!v.ok) {
        this.markIntegrity(r, false, v.reason);
        continue;
      }
      if (r.integrity !== "ok") this.markIntegrity(r, true, v.reason);
      runnable.push({ id: r.id, yaml: r.yaml });
    }
    this.evalRules = new Set(runnable.map((r) => r.id));
    for (const id of this.compileFailed) if (!this.evalRules.has(id)) this.compileFailed.delete(id);
    this.analysis.setRules(++this.rulesVersion, runnable);
  }

  /** Bred rules the workers hold (live: not paused, retired or quarantined), and those of them that did not compile. */
  private evalRules = new Set<string>();
  private compileFailed = new Set<string>();

  /**
   * The per-rule evaluation counter (durable, in `rule_eval_counters`) and the `rule_eval_error` seam events. Call it inside the
   * transaction that stores the events: every analysed event counts once against every live bred rule, and a rule that threw on an
   * event counts an error for it. Held (not analysed) events do not count.
   */
  private recordEvaluations(results: AnalysisResult[], now: string): void {
    const analysed = results.filter((r): r is AnalysisOk => r.ok);
    if (!analysed.length) return;
    const hour = now.slice(0, 13);
    const errors = new Map<string, number>();
    for (const r of analysed) for (const id of r.ruleErrors ?? []) errors.set(id, (errors.get(id) ?? 0) + 1);
    const up = this.db.prepare("INSERT INTO rule_eval_counters (rule_id, hour, evals, errors, timeouts) VALUES (?,?,?,?,0) ON CONFLICT(rule_id, hour) DO UPDATE SET evals = evals + excluded.evals, errors = errors + excluded.errors");
    const ids = new Set<string>([...this.evalRules].filter((id) => !this.compileFailed.has(id)));
    for (const id of errors.keys()) ids.add(id);
    for (const id of ids) {
      const er = errors.get(id) ?? 0;
      up.run(id, hour, this.evalRules.has(id) && !this.compileFailed.has(id) ? analysed.length : 0, er);
      if (er) this.publish("rule_eval_error", { rule_id: id, kind: "error", count: er });
    }
  }

  /** A worker was stopped for time while testing this bred rule: counted and published like an error. */
  private noteRuleTimeout(ruleId: string): void {
    try {
      this.store.tx(() => {
        this.db.prepare("INSERT INTO rule_eval_counters (rule_id, hour, evals, errors, timeouts) VALUES (?,?,0,0,1) ON CONFLICT(rule_id, hour) DO UPDATE SET timeouts = timeouts + 1").run(ruleId, nowIso().slice(0, 13));
        this.publish("rule_eval_error", { rule_id: ruleId, kind: "timeout", count: 1 });
      });
    } catch (err) {
      this.log.error({ err: (err as Error).message }, "A rule timeout could not be counted.");
    }
  }

  private onRuleErrors(errs: { id: string; message: string }[]): void {
    for (const e of errs) {
      this.compileFailed.add(e.id);
      if (this.ruleErrorsLogged.has(e.id)) continue;
      this.ruleErrorsLogged.add(e.id);
      this.log.error({ rule_id: e.id, err: e.message }, "Rule did not compile in the analysis worker. It does not match.");
    }
  }

  /**
   * Intel import (through the facade): a certificate made elsewhere, verified here with this deployment's key ring and bound to the
   * rule text, becomes a shadow rule with its provenance in the `rule.created` ledger entry. Nothing is written when it does not verify.
   * It never touches a ring beyond shadow, and the retrohunt on birth is queued with the rule.
   */
  importCertified(cert: Certificate, yaml: string, p: Principal, provenance: string, requestId: string): { rule_id: string; created: boolean } {
    if (!this.engine || !this.keys) throw new ServiceError(503, "not_ready", "Not ready. The engine or the signing keys are not loaded.", 5);
    this.requireChain("imported");
    const certified = typeof cert.body.rule.yaml === "string" ? cert.body.rule.yaml : yaml;
    const v = this.verifyBinding(certified, cert);
    if (!v.ok || certified !== yaml) throw new ServiceError(422, "certificate_invalid", `Not imported. ${v.ok ? "The certificate covers different text from the rule given" : v.reason[0]!.toUpperCase() + v.reason.slice(1)}.`);
    // The door itself enforces shadow-only: a certificate whose gate did not release the rule to shadow is never imported, whoever calls.
    const verdict = (cert.body as { gate?: { verdict?: unknown } }).gate?.verdict;
    if (verdict !== "shadow") throw new ServiceError(422, "verdict_not_shadow", `Not imported. The gate's verdict is ${JSON.stringify(typeof verdict === "string" ? verdict : "missing")}; only a rule released to shadow is imported.`);
    // Only the certificate's own fields are kept: unsigned top-level extras never reach the database or a rule view.
    const clean = { body: cert.body, bodySha256: cert.bodySha256, ...(cert.alg !== undefined ? { alg: cert.alg } : {}), publicKey: cert.publicKey, ...(cert.keyId !== undefined ? { keyId: cert.keyId } : {}), signature: cert.signature } as Certificate;
    const ruleId = "mth-" + sha256(yaml).slice(0, 12);
    const had = this.db.prepare("SELECT 1 x FROM rules WHERE id=?").get(ruleId) !== undefined;
    const made = this.createRule(`intel-import:${requestId}`, yaml, clean, { actor: actorOf(p), provenance });
    if (!made.ruleId) throw new ServiceError(422, "certificate_invalid", made.error ?? "Not imported.");
    return { rule_id: made.ruleId, created: !had };
  }

  private createRule(responseId: string, winnerYaml: string, cert: Certificate, via?: { actor: string; provenance: string }): { ruleId: string | null; error: string | null } {
    // The certified body is the source of truth for the runnable rule.
    const yaml = typeof cert.body.rule.yaml === "string" ? cert.body.rule.yaml : winnerYaml;
    let v = this.verifyBinding(yaml, cert);
    if (v.ok && yaml !== winnerYaml) v = { ok: false, reason: "the certificate covers different text from the winner the engine reported" };
    if (!v.ok) {
      this.db.prepare("INSERT INTO findings (ts, response_id, kind, pattern, detail, source) VALUES (?,?,?,?,?,?)")
        .run(nowIso(), responseId, "integrity", "certificate-mismatch", JSON.stringify({ detail: `Not created. ${v.reason}.` }), "engine");
      this.ledger!.append("service", "integrity.mismatch", null, { response_id: responseId, reason: v.reason, stage: "create" });
      this.webhooks.enqueue("integrity.mismatch", { response_id: responseId, reason: v.reason });
      return { ruleId: null, error: `Not created. ${v.reason[0]!.toUpperCase()}${v.reason.slice(1)}.` };
    }
    const ruleSha = sha256(yaml);
    const ruleId = "mth-" + ruleSha.slice(0, 12);
    const certId = cert.bodySha256.slice(0, 16);
    let title: string | null = null;
    try {
      const t = this.engine!.parseSigma(yaml).title;
      if (typeof t === "string") title = t.slice(0, 300);
    } catch {
      /* title is optional */
    }
    const now = nowIso();
    this.db.prepare("INSERT OR IGNORE INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)").run(certId, ruleId, JSON.stringify(cert), now);
    const res = this.db
      .prepare("INSERT OR IGNORE INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at, yaml_sha256, integrity) VALUES (?,?,?,?,?,?,?,?,?)")
      .run(ruleId, responseId, yaml, title, "shadow", certId, now, ruleSha, "ok");
    if (res.changes) {
      this.sealState(ruleId);
      this.history(ruleId, "created", null, "shadow", via?.actor ?? "engine", via ? `Imported with a verified certificate (${via.provenance}). Shadow only.` : "Passed the gate. Shadow only.", null, null);
      this.ledger!.append(via?.actor ?? "engine", "rule.created", ruleId, { response_id: responseId, certificate_id: certId, ring: "shadow", rule_sha256: ruleSha, ...(via ? { provenance: via.provenance, via: "intel-import" } : {}) });
      this.webhooks.enqueue("rule.created", { rule_id: ruleId, ring: "shadow", certificate_id: certId, response_id: responseId });
      // Same transaction as the rule: a rule that exists always has its retrohunt queued (it survives a crash).
      if (this.cfg.retrohunt) this.retro.enqueue(ruleId, "shadow", via ? "import" : "engine");
      this.store.onCommit(() => this.refreshRules());
    }
    return { ruleId, error: null };
  }

  getRule(id: string): RuleRow {
    const r = this.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as RuleRow | undefined;
    if (!r) throw new ServiceError(404, "not_found", "No such rule.");
    return r;
  }

  ruleView(r: RuleRow, opts: { history?: boolean; role?: string } = {}): Record<string, unknown> {
    const hits = Object.fromEntries(
      (this.db.prepare("SELECT ring, COUNT(*) c FROM rule_hits WHERE rule_id=? GROUP BY ring").all(r.id) as { ring: string; c: number }[]).map((x) => [x.ring, x.c]),
    );
    const def = r.canary_group ? (JSON.parse(r.canary_group) as CanaryDefinition) : null;
    const seeHosts = opts.role ? roleAtLeast(opts.role as Principal["role"], "analyst") : false;
    const out: Record<string, unknown> = {
      id: r.id, title: r.title, ring: r.ring, paused: !!r.paused || !!r.quarantined_at, pinned: !!r.pinned, retired: !!r.retired,
      ...(r.quarantined_at ? { quarantine: { since: r.quarantined_at, reason: r.quarantine_reason, restore: `two approvers (different people) POST /v1/rules/${r.id}/reattest` } } : {}),
      version: r.version, certificate_id: r.certificate_id, response_id: r.response_id, created_at: r.created_at,
      rule_sha256: sha256(r.yaml),
      // P4-1: while the migration record is not trusted, no stored integrity verdict is shown as current.
      ...(this.ledger?.migrationProblem
        ? { integrity: "unverified", integrity_reason: `not checked: ${this.ledger.migrationProblem}` }
        : { integrity: r.integrity, integrity_reason: r.integrity_reason }),
      ...(this.chainProblem ? { promotions_held: `the audit ledger chain does not verify: ${this.chainProblem.reason}`, transitions_held: true } : {}),
      canary_group: def ? {
        ...(seeHosts ? { hosts: def.hosts } : { hosts_count: def.hosts.length }), percent: def.percent, salt_id: def.salt_id, sha256: def.sha256,
        description: describeDefinition(def), since: r.canary_at,
      } : null,
      hits,
    };
    const rh = this.retro.latest(r.id);
    out.retrohunt = rh ? this.retro.view(rh, { samples: false }) : null;
    if (opts.history) out.history = this.db.prepare("SELECT ts, action, from_ring, to_ring, actor, approver, reason, ticket FROM ring_history WHERE rule_id=? ORDER BY seq").all(r.id);
    return out;
  }

  private history(ruleId: string, action: string, from: string | null, to: string | null, actor: string, reason: string | null, ticket: string | null, requestId: string | null, approver: string | null = null): void {
    this.db.prepare("INSERT INTO ring_history (rule_id, ts, action, from_ring, to_ring, actor, reason, ticket, request_id, approver) VALUES (?,?,?,?,?,?,?,?,?,?)")
      .run(ruleId, nowIso(), action, from, to, actor, reason, ticket, requestId, approver);
  }

  /** After an await, the rule is read again: the change applies only to the state the caller saw, and integrity is checked on current text. */
  private recheck(r: RuleRow): RuleRow {
    const now = this.getRule(r.id);
    if (now.state_version !== r.state_version) throw new ServiceError(409, "conflict", "Not changed. The rule changed while this request ran. Read it again.");
    return now;
  }

  /**
   * Compare-and-swap on the rule's state version: a concurrent change (or a second replica) loses cleanly.
   * Round 5: inside the same transaction, before the UPDATE, the predecessor row is read again and verified
   * (certificate, identity, signed state, and the state the ledger table records), so `sealState` can only
   * ever sign a transition from a verified predecessor. Fails closed. The one operation that must work on
   * a rule that does not verify is the emergency pause, which does not come through here (see `quarantine`).
   */
  private cas(r: RuleRow, set: string, args: (string | number | null)[], opts: { expiredLegacyOk?: boolean } = {}): void {
    // Security pass 5, F1/F9: no transition seals anything while the chain does not verify, checked here, inside
    // the transaction, so a break found while a request was waiting (a retrohunt, a reason scan) still stops it.
    this.requireChain("changed");
    const cur = this.db.prepare("SELECT * FROM rules WHERE id=?").get(r.id) as RuleRow | undefined;
    if (!cur || cur.state_version !== r.state_version) throw new ServiceError(409, "conflict", "Not changed. The rule changed while this request ran. Read it again.");
    this.heldGuard(cur, "changed");
    const v = this.verifyRule(cur, opts);
    if (!v.ok) {
      // The refusal rolls the transaction back; the held verdict is recorded after that.
      this.store.onRollback(() => this.markIntegrity(cur, false, v.reason));
      throw new ServiceError(409, "certificate_invalid", `Not changed. ${v.reason[0]!.toUpperCase()}${v.reason.slice(1)}.`);
    }
    const res = this.db.prepare(`UPDATE rules SET ${set}, state_version=state_version+1 WHERE id=? AND state_version=?`).run(...args, r.id, r.state_version);
    if (res.changes !== 1) throw new ServiceError(409, "conflict", "Not changed. The rule changed while this request ran. Read it again.");
    this.sealState(r.id);
  }

  /** Withdraws the rule's open approvals; each withdrawal is its own ledger entry (the approvals table is not the record of truth). */
  private revokeApprovals(ruleId: string, why: string): number {
    const open = this.db.prepare("SELECT nonce, approver_ref FROM approvals WHERE rule_id=? AND status='issued'").all(ruleId) as { nonce: string; approver_ref: string }[];
    const at = nowIso();
    for (const a of open) {
      this.db.prepare("UPDATE approvals SET status='revoked', revoked_at=?, revoked_reason=? WHERE nonce=? AND status='issued'").run(at, why, a.nonce);
      this.withdrawnNonces.add(a.nonce);
      this.ledger!.append("service", "approval.revoked", ruleId, { nonce: a.nonce, approver_ref: a.approver_ref, reason: why });
    }
    return open.length;
  }

  /** Withdraws one issued approval and records it (the token went stale or was refused for cause). */
  private withdrawApproval(ruleId: string, nonce: string, approverRef: string, why: string): void {
    this.store.tx(() => {
      const res = this.db.prepare("UPDATE approvals SET status='revoked', revoked_at=?, revoked_reason=? WHERE nonce=? AND status='issued'").run(nowIso(), why, nonce);
      if (res.changes) {
        this.withdrawnNonces.add(nonce);
        this.ledger!.append("service", "approval.revoked", ruleId, { nonce, approver_ref: approverRef, reason: why });
      }
    });
  }

  // ---- key rows (security pass 5, F3) ------------------------------------------------------------------------------
  /** Keys this service saw revoked: a ref in here is never active again, whatever the row says later. */
  private revokedKeys = new Set<string>();
  /** Privileged keys the ledger records as created (a row nobody ledgered is still refused unless its seal is valid). */
  private ledgeredKeys = new Set<string>();
  private keysObservedAt = 0;

  /** Boot: the key lifecycle the authentic ledger already records. */
  private loadKeyState(): void {
    if (!this.ledger) return;
    for (const e of this.ledger.entriesOfKind(["key.created", "key.revoked"])) {
      const t = (e.data as { target?: unknown }).target;
      if (typeof t !== "string") continue;
      (e.kind === "key.revoked" ? this.revokedKeys : this.ledgeredKeys).add(t);
    }
  }

  /** The seal of a privileged key row verifies under this deployment's seed. */
  private sealValid(row: KeyRow): boolean {
    if (!this.keys || !row.seal) return false;
    const want = Buffer.from(this.keys.keyRowMac(sealMessage(row)), "hex");
    const got = /^[0-9a-f]{64}$/.test(row.seal) ? Buffer.from(row.seal, "hex") : Buffer.alloc(0);
    return got.length === want.length && timingSafeEqual(got, want);
  }

  /**
   * True when a key row must be refused whatever its flags say: this service saw it revoked, or it is privileged
   * (approver, admin) and its seal does not verify. Called for every authenticated request and every approval
   * check; it also ledgers what it sees (a throttled observation, once a second at most).
   */
  keyDenied(row: KeyRow): boolean {
    if (Date.now() - this.keysObservedAt > 1000) this.observeKeys();
    if (this.revokedKeys.has(row.ref)) return true;
    if (keyNeedsSeal(row.role)) return !this.sealValid(row);
    return false;
  }

  /**
   * Records the key lifecycle in the ledger when the service sees it: a privileged key with a valid seal is
   * `key.created`, a revoked key is `key.revoked`. Revocations made by the CLI (another process, which must not
   * append to the chain) are therefore ledgered here, and once ledgered cannot be undone by a row edit. What this
   * cannot catch: a revocation reverted before any request or sweep saw it (at most about ten seconds of lag).
   */
  observeKeys(): void {
    this.keysObservedAt = Date.now();
    if (!this.ledger || !this.keys || this.ledger.migrationProblem || !this.started) return;
    const rows = this.db.prepare("SELECT * FROM api_keys").all() as unknown as KeyRow[];
    for (const r of rows) {
      if (r.revoked_at && !this.revokedKeys.has(r.ref)) {
        this.revokedKeys.add(r.ref);
        this.store.tx(() => { this.ledger!.append("service", "key.revoked", r.ref, { role: r.role, label: r.label, person: r.person, revoked_at: r.revoked_at }); });
      } else if (!r.revoked_at && keyNeedsSeal(r.role) && !this.ledgeredKeys.has(r.ref) && this.sealValid(r)) {
        this.ledgeredKeys.add(r.ref);
        this.store.tx(() => { this.ledger!.append("service", "key.created", r.ref, { role: r.role, label: r.label, person: r.person, created_at: r.created_at, expires_at: r.expires_at }); });
      }
    }
  }

  /**
   * The ledger entry for a key the platform plane made in this tenant: `key.created` in the tenant's own ledger with the platform
   * actor named, for every role (observeKeys only sees approver and admin keys). The key also shows in the tenant's key list.
   */
  recordPlatformKey(ref: string, platformActor: string, via = "platform"): void {
    if (!this.ledger) return;
    const r = this.db.prepare("SELECT * FROM api_keys WHERE ref=?").get(ref) as KeyRow | undefined;
    if (!r) return;
    this.ledgeredKeys.add(ref);
    this.store.tx(() => { this.ledger!.append("service", "key.created", ref, { role: r.role, label: r.label, person: r.person, created_at: r.created_at, expires_at: r.expires_at, created_by: platformActor, via }); });
  }

  private recordedWithdrawals = new Set<string>();
  /**
   * Approval nonces this process knows are withdrawn or used (security pass 5, F1). The approvals table and the
   * ledger table are both rows a database writer can edit or delete, so a withdrawal is also kept here: a nonce
   * that was ever withdrawn or used never becomes valid again, whatever the rows say. Filled by every withdrawal
   * and promotion in this process, by the sweep, and at boot from the authentic ledger entries.
   */
  private withdrawnNonces = new Set<string>();
  private usedNonces = new Set<string>();

  /** Boot: nonces the authentic ledger already records as withdrawn or used. */
  private loadClosedNonces(): void {
    if (!this.ledger) return;
    for (const e of this.ledger.entriesOfKind(["approval.revoked", "rule.promote"])) {
      const n = (e.data as { nonce?: unknown }).nonce;
      if (typeof n !== "string") continue;
      (e.kind === "approval.revoked" ? this.withdrawnNonces : this.usedNonces).add(n);
    }
  }

  /**
   * Approvals withdrawn outside this process (revoking a key from the CLI, which runs in another process and
   * must not append to the chain) get their ledger entry here: at boot, on the integrity scan, on a short
   * timer, and whenever a withdrawn token is presented. Returns how many entries were written.
   */
  recordWithdrawnApprovals(): number {
    if (!this.ledger || !this.keys || this.ledger.migrationProblem) return 0;
    const rows = this.db.prepare("SELECT nonce, rule_id, approver_ref, revoked_reason FROM approvals WHERE status='revoked'").all() as { nonce: string; rule_id: string; approver_ref: string; revoked_reason: string | null }[];
    let n = 0;
    for (const a of rows) {
      this.withdrawnNonces.add(a.nonce);
      if (this.recordedWithdrawals.has(a.nonce)) continue;
      if (this.ledger.entriesForNonce(a.nonce).some((e) => e.kind === "approval.revoked")) {
        this.recordedWithdrawals.add(a.nonce);
        continue;
      }
      this.store.tx(() => {
        this.ledger!.append("service", "approval.revoked", a.rule_id, { nonce: a.nonce, approver_ref: a.approver_ref, reason: a.revoked_reason ?? "withdrawn", recorded_by_sweep: true });
      });
      this.recordedWithdrawals.add(a.nonce);
      n++;
    }
    return n;
  }

  /** Free text is checked for instructions addressed to a model before it enters the audit trail. */
  /**
   * The control plane has its own lane (N2): scans jump the analysis queue, and if no worker answers
   * within 1.5 s the scan runs here. The text is at most 500 characters from an authenticated person
   * and the engine's matcher is linear, so a flood of telemetry can no longer block pause, rollback,
   * approval, restore or report.
   */
  private async scanFreeText(text: string, what: string): Promise<void> {
    let timer: NodeJS.Timeout | undefined;
    const late = new Promise<"late">((r) => { timer = setTimeout(() => r("late"), 1500); });
    let findings = await Promise.race([this.analysis!.scanText(text), late]);
    clearTimeout(timer);
    if (findings === "late" || findings === null) {
      try {
        const pseudo = { id: "free-text", UtcTime: "", Image: "", CommandLine: text.slice(0, 600), _source: "free-text", _label: "unknown" } as ProcEvent;
        findings = this.engine!.scanInjection(pseudo);
      } catch {
        findings = null;
      }
    }
    if (findings === null) throw new ServiceError(503, "not_checked", `Not recorded. The ${what} could not be checked in time. Try again.`, 2);
    if (findings.length) {
      throw new ServiceError(400, "rejected", `Rejected. The ${what} reads like an instruction to a model (${[...new Set(findings.map((f) => f.pattern))].join(", ")}). Write it for a person.`);
    }
  }

  private async reasonOf(raw: unknown, need: boolean): Promise<string | null> {
    const t = cleanText(raw, "reason", { min: need ? this.cfg.minReasonChars : 0, required: need });
    if (t && !t.ok) throw new ServiceError(400, need && (raw === undefined || raw === null || raw === "") ? "reason_required" : "rejected", t.message);
    if (!t) return null;
    await this.scanFreeText(t.value, "reason");
    return t.value;
  }

  /** A quarantined rule changes only through a two-person re-attestation (F6). */
  private heldGuard(r: RuleRow, verb: string): void {
    if (r.quarantined_at) {
      throw new ServiceError(409, "quarantined", `Not ${verb}. The rule has been quarantined since ${r.quarantined_at} (${r.quarantine_reason ?? "integrity failure"}). Two approvers who are different people restore it with POST /v1/rules/${r.id}/reattest, each giving a reason; the restoration is recorded in the ledger.`);
    }
  }

  private requireIntact(r: RuleRow, verb: string): Certificate {
    this.heldGuard(r, verb);
    const v = this.verifyRule(r);
    if (!v.ok) {
      this.markIntegrity(r, false, v.reason);
      throw new ServiceError(409, "certificate_invalid", `Not ${verb}. ${v.reason[0]!.toUpperCase()}${v.reason.slice(1)}.`);
    }
    if (r.integrity !== "ok") this.markIntegrity(r, true, v.reason);
    return v.cert!;
  }

  async promote(id: string, p: Principal, body: { target?: Ring; reason?: unknown; ticket?: unknown; approval?: ApprovalToken }, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("promoted");
    const r = this.getRule(id);
    this.heldGuard(r, "promoted");
    if (r.retired) throw new ServiceError(409, "conflict", "Not promoted. The rule is retired.");
    if (r.paused) throw new ServiceError(409, "conflict", "Not promoted. The rule is paused.");
    if (r.pinned) throw new ServiceError(409, "conflict", "Not promoted. The rule is pinned.");
    const next = RINGS[RINGS.indexOf(r.ring) + 1];
    if (!next) throw new ServiceError(409, "conflict", "Not promoted. Already in enforce.");
    if (body.target && body.target !== next) throw new ServiceError(409, "conflict", `Not promoted. Rings move one step at a time. Next is ${next}.`);
    const actor = actorOf(p);
    if (next === "canary") {
      const reason = await this.reasonOf(body.reason, false);
      const cur = this.recheck(r);
      const cert = this.requireIntact(cur, "promoted");
      const def = this.deploymentCanary!;
      if (definitionIsEmpty(def)) throw new ServiceError(409, "no_canary_group", "Not promoted. No canary host group is configured. Set MITHRIDATE_CANARY_HOSTS or MITHRIDATE_CANARY_PERCENT.");
      const evidence = this.shadowEvidence(cur);
      if (!evidence.ok) throw new ServiceError(409, "shadow_evidence", `Not promoted. ${evidence.message}`);
      // Retrohunt over ALL stored history, confirmed by the engine's own compiled rule. Hits on the
      // organisation's own normal activity block, with the evidence.
      const retro = await this.retro.gate(cur);
      if (!retro.ok) throw new ServiceError(409, retro.code, `Not promoted. ${retro.message}`, undefined, retro.details);
      this.store.tx(() => {
        this.cas(cur, "ring='canary', canary_at=?, canary_by=?, canary_group=?", [nowIso(), personOf(p), JSON.stringify(def)]);
        this.history(id, "promote", r.ring, "canary", actor, reason, null, requestId);
        this.ledger!.append(actor, "rule.promote", id, {
          from: r.ring, to: "canary", role: p.role, key_ref: p.ref, reason, request_id: requestId, certificate_sha256: cert.bodySha256,
          canary_group: { hosts: def.hosts, percent: def.percent, salt_id: def.salt_id, sha256: def.sha256 },
          shadow_evidence: evidence.record, retrohunt: retro.record,
        });
        this.webhooks.enqueue("rule.promoted", { rule_id: id, from: r.ring, to: "canary", certificate_id: r.certificate_id, actor, canary_group: describeDefinition(def) });
        this.publish("rule.promoted", { rule_id: id, from: r.ring, to: "canary", actor, approver: null });
        this.publish("rule.ring_changed", { rule_id: id, from: r.ring, to: "canary", actor, action: "promote" });
        this.store.onCommit(() => this.refreshRules());
      });
      return this.ruleView(this.getRule(id), { history: true, role: p.role });
    }
    // canary -> enforce: a signed, single-use approval token issued to a named approver.
    if (!body.approval) {
      throw new ServiceError(400, "approval_required", `Not promoted. Enforce needs a signed approval. An approver requests one with POST /v1/rules/${id}/approvals.`);
    }
    const cert = this.requireIntact(r, "promoted");
    const tok = body.approval;
    const why = this.checkToken(r, cert, tok);
    if (why) {
      if (why.code === "approval_stale") this.withdrawApproval(r.id, String(tok.nonce), String(tok.approverRef ?? ""), "new canary hits since the approval was issued");
      throw new ServiceError(why.status, why.code, why.message);
    }
    this.store.tx(() => {
      this.cas(r, "ring='enforce'", []);
      const used = this.db.prepare("UPDATE approvals SET status='used', used_at=?, used_by=? WHERE nonce=? AND status='issued'").run(nowIso(), actor, String(tok.nonce));
      if (used.changes !== 1) throw new ServiceError(409, "approval_used", "Not promoted. This approval was already used.");
      this.history(id, "promote", "canary", "enforce", actor, String(tok.reason ?? ""), tok.ticket, requestId, tok.approver);
      this.ledger!.append(actor, "rule.promote", id, {
        from: "canary", to: "enforce", role: p.role, key_ref: p.ref, approver: tok.approver, approver_ref: tok.approverRef ?? null,
        ticket: tok.ticket, reason: tok.reason ?? null, nonce: tok.nonce, approval_expires_at: tok.expiresAt,
        certificate_sha256: cert.bodySha256, rule_sha256: tok.ruleSha256, request_id: requestId,
      });
      this.webhooks.enqueue("rule.promoted", { rule_id: id, from: "canary", to: "enforce", certificate_id: r.certificate_id, actor, approver: tok.approver, ticket: tok.ticket });
      this.publish("rule.promoted", { rule_id: id, from: "canary", to: "enforce", actor, approver: tok.approver });
      this.publish("rule.ring_changed", { rule_id: id, from: "canary", to: "enforce", actor, action: "promote" });
      this.store.onCommit(() => {
        this.usedNonces.add(String(tok.nonce));
        this.refreshRules();
      });
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }

  /** GET /v1/rules/:id/retrohunt: the latest run in full (with samples), and the recent runs in brief. */
  retrohuntOf(id: string, limit = 10): Record<string, unknown> {
    const r = this.getRule(id);
    const latest = this.retro.latest(id);
    const done = this.retro.latest(id, "complete");
    return {
      rule_id: r.id, enabled: this.cfg.retrohunt, max_self_hits: this.cfg.retrohuntMaxSelfHits, index: { available: this.retro.index.enabled, indexed_through: this.retro.index.indexedThrough() },
      latest: latest ? this.retro.view(latest) : null,
      latest_complete: done && done.id !== latest?.id ? this.retro.view(done) : undefined,
      runs: this.retro.list(id, limit).map((x) => this.retro.view(x, { samples: false })),
    };
  }

  /** POST /v1/rules/:id/retrohunt (analyst): queue a run over all stored history now; `wait` returns the finished run. */
  async retrohuntNow(id: string, p: Principal, wait: boolean): Promise<{ status: 200 | 202; body: Record<string, unknown> }> {
    this.requireReady();
    this.requireChain("retrohunted");
    if (!this.cfg.retrohunt) throw new ServiceError(409, "retrohunt_disabled", "Not run. Retrohunt is switched off (MITHRIDATE_RETROHUNT=0).");
    this.getRule(id);
    const q = this.store.tx(() => this.retro.enqueue(id, "on_demand", actorOf(p)));
    let row: RetrohuntRow = this.retro.get(q.id)!;
    if (wait) row = await this.retro.wait(q.id, 120_000);
    const done = row.status === "complete" || row.status === "failed";
    return { status: done ? 200 : 202, body: { deduped: q.deduped, retrohunt: this.retro.view(row) } };
  }

  /**
   * Shadow evidence before canary (security pass 3, P3-8; security pass 4, P4-3 and P4-5). The
   * certificate's gate ran on a lab self, so before a rule may alert anywhere it must have run in
   * shadow over this organisation's own traffic since it last entered shadow:
   * - at least `shadowMinEvents` distinct analysed events (distinct behaviour signatures; duplicates,
   *   deferred and held events do not count), excluding every event from the seed incident's sensor
   *   keys or hosts;
   * - spanning at least `shadowMinSpanS` seconds, from at least `shadowMinHosts` distinct hosts (both
   *   apply only when `shadowMinEvents` > 0, so MITHRIDATE_SHADOW_MIN_EVENTS=0 still turns the gate off);
   * - from at least `shadowMinSources` distinct sensor keys (provenance: authenticated identity, round 5).
   *   The Computer names the senders report are recorded as supporting detail, and gate only if
   *   `shadowMinHosts` is set above 0. Events with the injection disposition never count;
   * - with at most `shadowMaxHits` false-positive hits. Each hit is classified first: an event of the
   *   seed incident, with a seed event's behaviour signature, or related to a seed event by the engine's
   *   relatedness is attack traffic, not a false positive.
   * All of it goes into the signed rule.promote ledger entry.
   */
  shadowEvidence(r: RuleRow): { ok: boolean; message: string; record: Record<string, unknown> } {
    const back = this.db.prepare("SELECT MAX(ts) t FROM ring_history WHERE rule_id=? AND to_ring='shadow' AND action IN ('created','restore','rollback','resume')").get(r.id) as { t: string | null };
    const lastResume = this.db.prepare("SELECT MAX(ts) t FROM ring_history WHERE rule_id=? AND action='resume'").get(r.id) as { t: string | null };
    const since = [r.created_at, back.t, lastResume.t].filter((x): x is string => !!x).sort().pop()!;
    // The seed incident: its events, their sensor keys and hosts.
    const resp = this.db.prepare("SELECT event_ids FROM responses WHERE id=?").get(r.response_id) as { event_ids: string } | undefined;
    const seedIds = resp ? (JSON.parse(resp.event_ids) as string[]) : [];
    const seedRows = seedIds.map((id) => this.db.prepare("SELECT key_id, signature, json FROM events WHERE id=? ORDER BY seq DESC LIMIT 1").get(id) as { key_id: string; signature: string; json: string } | undefined).filter((x): x is { key_id: string; signature: string; json: string } => !!x);
    const seedKeys = [...new Set(seedRows.map((x) => x.key_id))];
    const seedEvents = seedRows.map((x) => JSON.parse(x.json) as ProcEvent);
    const seedHosts = [...new Set(seedEvents.map((e) => (typeof e.Computer === "string" ? normalizeHost(e.Computer) : "")).filter(Boolean))];
    const seedSigs = new Set(seedRows.map((x) => x.signature));
    const keyIn = seedKeys.length ? `AND key_id NOT IN (${seedKeys.map(() => "?").join(",")})` : "";
    // F8: the service's own host normalisation (the SQL function), the same one the canary group and the JavaScript use.
    const hostIn = seedHosts.length ? `AND mth_normhost(json_extract(json, '$.Computer')) NOT IN (${seedHosts.map(() => "?").join(",")})` : "";
    // F8: only active sensor keys are sources. An analyst key (the promoter's own) or a key revoked since does not count.
    const sensorsOnly = "AND key_id IN (SELECT ref FROM api_keys WHERE role='sensor' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?))";
    const ev = this.db.prepare(
      `SELECT COUNT(DISTINCT signature) c, COUNT(*) rows_, COUNT(DISTINCT mth_normhost(json_extract(json, '$.Computer'))) hosts, COUNT(DISTINCT key_id) keys, MIN(received_at) a, MAX(received_at) b, MIN(seq) sa, MAX(seq) sb
       FROM events WHERE received_at > ? AND disposition IN ('self','known','novel') ${sensorsOnly} ${keyIn} ${hostIn}`,
    ).get(since, nowIso(), ...seedKeys, ...seedHosts) as { c: number; rows_: number; hosts: number; keys: number; a: string | null; b: string | null; sa: number | null; sb: number | null };
    const spanS = ev.a && ev.b ? Math.floor((Date.parse(ev.b) - Date.parse(ev.a)) / 1000) : 0;
    // Classify the hits (P4-5).
    const hitRows = this.db.prepare("SELECT h.event_id, (SELECT e.json FROM events e WHERE e.id=h.event_id ORDER BY e.seq DESC LIMIT 1) json, (SELECT e.signature FROM events e WHERE e.id=h.event_id ORDER BY e.seq DESC LIMIT 1) sig FROM rule_hits h WHERE h.rule_id=? AND h.ts > ? ORDER BY h.seq LIMIT 2001").all(r.id, since) as { event_id: string; json: string | null; sig: string | null }[];
    const seedIdSet = new Set(seedIds);
    const attack: { event_id: string; basis: string }[] = [];
    const unrelated: { event_id: string; reason: string }[] = [];
    for (const h of hitRows.slice(0, 2000)) {
      if (seedIdSet.has(h.event_id)) attack.push({ event_id: h.event_id, basis: "an event of the seed incident" });
      else if (h.sig && seedSigs.has(h.sig)) attack.push({ event_id: h.event_id, basis: "the seed incident's behaviour signature" });
      else {
        const ev2 = h.json ? (JSON.parse(h.json) as ProcEvent) : null;
        let rel: { related: boolean; reason: string } | null = null;
        if (ev2 && this.engine?.relatedness) {
          for (const s0 of seedEvents) {
            try {
              const x = this.engine.relatedness(s0, ev2);
              if (x.related) {
                rel = x;
                break;
              }
              rel ??= x;
            } catch {
              /* unclassified: counted as a false positive */
            }
          }
        }
        if (rel?.related) attack.push({ event_id: h.event_id, basis: `related to the seed incident (engine relatedness): ${rel.reason.slice(0, 160)}` });
        else unrelated.push({ event_id: h.event_id, reason: rel ? rel.reason.slice(0, 160) : "not part of the seed incident" });
      }
    }
    const unclassified = Math.max(0, hitRows.length - 2000);
    const fpHits = unrelated.length + unclassified;
    const gateOn = this.cfg.shadowMinEvents > 0;
    const record = {
      since, distinct_events: ev.c, event_rows: ev.rows_, distinct_sources: ev.keys, distinct_hosts: ev.hosts, distinct_keys: ev.keys, first_event_at: ev.a, last_event_at: ev.b, span_s: spanS,
      first_event_seq: ev.sa, last_event_seq: ev.sb,
      excluded: { seed_keys: seedKeys, seed_hosts: seedHosts, seed_events: seedIds.length, dispositions_counted: ["self", "known", "novel"] },
      shadow_hits: hitRows.length, attack_hits: attack.length, false_positive_hits: fpHits,
      hit_classification: { attack: attack.slice(0, 20), false_positive: unrelated.slice(0, 20), unclassified },
      min_events: this.cfg.shadowMinEvents, min_span_s: gateOn ? this.cfg.shadowMinSpanS : 0, min_sources: gateOn ? this.cfg.shadowMinSources : 0, min_hosts: gateOn ? this.cfg.shadowMinHosts : 0, max_hits: this.cfg.shadowMaxHits,
    };
    const not = (m: string) => ({ ok: false, record, message: `${m} Its certificate was tested on the lab corpus, not on this network.` });
    if (ev.c < this.cfg.shadowMinEvents) {
      return not(`The rule has run in shadow over ${ev.c} distinct analysed events of this organisation since ${since} (duplicates, deferred and held events, and events from the seed incident's sensor key or hosts, are not counted); canary needs at least ${this.cfg.shadowMinEvents} (MITHRIDATE_SHADOW_MIN_EVENTS).`);
    }
    if (gateOn && spanS < this.cfg.shadowMinSpanS) {
      return not(`The counted events span ${spanS} s; canary needs at least ${this.cfg.shadowMinSpanS} s of shadow traffic (MITHRIDATE_SHADOW_MIN_SPAN_S).`);
    }
    if (gateOn && ev.keys < this.cfg.shadowMinSources) {
      return not(`The counted events come from ${ev.keys} distinct sensor key${ev.keys === 1 ? "" : "s"} outside the seed incident's key (${ev.hosts} host name${ev.hosts === 1 ? "" : "s"} reported by the senders, which are supporting detail only); canary needs at least ${this.cfg.shadowMinSources} (MITHRIDATE_SHADOW_MIN_SOURCES). One sensor key is one source, whatever Computer names it reports.`);
    }
    if (gateOn && this.cfg.shadowMinHosts > 0 && ev.hosts < this.cfg.shadowMinHosts) {
      return not(`The counted events come from ${ev.hosts} distinct host${ev.hosts === 1 ? "" : "s"} outside the seed incident; canary needs at least ${this.cfg.shadowMinHosts} (MITHRIDATE_SHADOW_MIN_HOSTS).`);
    }
    if (fpHits > this.cfg.shadowMaxHits) {
      return {
        ok: false, record,
        message: `The rule matched ${fpHits} event${fpHits === 1 ? "" : "s"} unrelated to its seed incident in shadow since ${since} (${attack.length} further hit${attack.length === 1 ? " was" : "s were"} the incident's own behaviour and not counted); canary allows at most ${this.cfg.shadowMaxHits} (MITHRIDATE_SHADOW_MAX_HITS). Review the hits: a rule that fires on normal work would alert on it.`,
      };
    }
    return { ok: true, record, message: "shadow evidence met" };
  }

  private ringState(r: RuleRow, cert: Certificate): RingStateLike {
    return { ruleId: r.id, ring: r.ring, current: { sha256: sha256(r.yaml), yaml: r.yaml, certificateSha256: cert.bodySha256 }, versions: [], paused: !!r.paused, pinned: null, history: [] };
  }

  private canaryHitCount(ruleId: string): number {
    return (this.db.prepare("SELECT COUNT(*) c FROM rule_hits WHERE rule_id=? AND ring='canary'").get(ruleId) as { c: number }).c;
  }

  private checkToken(r: RuleRow, cert: Certificate, tok: ApprovalToken): { status: number; code: string; message: string } | null {
    const bad = (status: number, code: string, m: string) => ({ status, code, message: `Not promoted. ${m}` });
    if (typeof tok !== "object" || tok === null) return bad(400, "approval_invalid", "The approval is not readable.");
    const engineWhy = this.engine!.checkApproval(tok, this.ringState(r, cert), new Date(), this.keys!.approvalKeys());
    if (engineWhy) return bad(403, "approval_invalid", `The approval is not valid: ${engineWhy}.`);
    if (tok.certificateSha256 !== cert.bodySha256) return bad(403, "approval_invalid", "The approval is for a different certificate.");
    if (tok.fromRing !== r.ring) return bad(403, "approval_invalid", `The approval is for a move from ${String(tok.fromRing)}, and the rule is in ${r.ring}.`);
    const nonce = String(tok.nonce ?? "");
    const row = this.db.prepare("SELECT * FROM approvals WHERE nonce=?").get(nonce) as { status: string; token: string; revoked_reason: string | null } | undefined;
    if (!row) return bad(403, "approval_invalid", "This deployment has no record of issuing that approval.");
    if (row.status === "used") return bad(409, "approval_used", "This approval was already used.");
    if (row.status === "revoked") return bad(409, "approval_revoked", `This approval was withdrawn: ${row.revoked_reason ?? "no reason recorded"}.`);
    if (this.withdrawnNonces.has(nonce)) return bad(409, "approval_revoked", "This approval was withdrawn (this service recorded the withdrawal; the stored rows do not say otherwise).");
    if (this.usedNonces.has(nonce)) return bad(409, "approval_used", "This approval was already used (this service recorded the promotion).");
    if ((JSON.parse(row.token) as ApprovalToken).signature !== tok.signature) return bad(403, "approval_invalid", "The approval differs from the one this deployment issued.");
    // Round 5: the approvals table is not the record of truth. The ledger is: it must hold an authentic
    // issue entry for this nonce, and no authentic withdrawal or promotion that used it.
    const led = this.ledger!.entriesForNonce(nonce);
    const issued = led.find((e) => e.kind === "approval.issued" && (e.data as { target?: unknown }).target === r.id);
    if (!issued) return bad(403, "approval_invalid", "The audit ledger holds no record of issuing that approval.");
    const wd = led.find((e) => e.kind === "approval.revoked");
    if (wd) return bad(409, "approval_revoked", `This approval was withdrawn (ledger entry ${wd.seq}): ${String((wd.data as { reason?: unknown }).reason ?? "no reason recorded")}.`);
    if (led.some((e) => e.kind === "rule.promote")) return bad(409, "approval_used", "This approval was already used (the ledger records the promotion).");
    // The issuing credential must be good, now. A credential feature (identity: a signed-in person) answers for the references it
    // minted; any other reference is an API key, which must be active, unexpired and still an approver.
    const signed = typeof tok.approverPerson === "string" ? normalizePerson(tok.approverPerson) : null;
    const ext = this.approverCheck ? this.approverCheck(String(tok.approverRef ?? ""), signed) : null;
    let live: string;
    if (ext) {
      if (!ext.ok) return bad(403, "approver_inactive", ext.message);
      if (!signed) return bad(403, "approval_invalid", "The approval does not name the person who issued it.");
      live = signed;
    } else {
      const key = this.db.prepare("SELECT * FROM api_keys WHERE ref=?").get(String(tok.approverRef ?? "")) as unknown as KeyRow | undefined;
      if (!key || !keyIsActive(key) || !roleAtLeast(key.role as Principal["role"], "approver") || this.keyDenied(key)) {
        this.recordWithdrawnApprovals();
        return bad(403, "approver_key_inactive", "The key that issued this approval is revoked, expired, missing, or no longer holds the approver role. Its approvals are withdrawn; an approver with an active key issues a new one.");
      }
      // Separation of duties binds to the person signed into the approval and recorded in the ledger, not to
      // whatever the live key row says now. A key row relabelled to another person after issue is a refusal.
      live = normalizePerson(key.person ?? key.label);
      if (signed && live !== signed) return bad(403, "approver_key_inactive", "The key that issued this approval now names a different person than the one signed into the approval. It is not accepted.");
    }
    const recorded = (issued.data as { approver_person?: unknown }).approver_person;
    if (signed && typeof recorded === "string" && normalizePerson(recorded) !== signed) return bad(403, "approval_invalid", "The person signed into the approval differs from the one the ledger recorded.");
    const ap = signed ?? live;
    if (sameDuty(ap, String(tok.approver), r.canary_by)) return bad(403, "separation_of_duties", "The approver is the person who put this rule in canary. A second person approves enforce.");
    // New canary hits since the token was issued: the review that produced it is out of date.
    const issuedHits = typeof tok.canaryHits === "number" ? tok.canaryHits : null;
    if (issuedHits === null) return bad(403, "approval_invalid", "The approval does not record the canary hits it was reviewed against.");
    const hits = this.canaryHitCount(r.id);
    if (hits > issuedHits) return bad(409, "approval_stale", `The rule has had ${hits - issuedHits} new canary hit${hits - issuedHits === 1 ? "" : "s"} since this approval was issued (${issuedHits} then, ${hits} now). The approval is withdrawn; an approver reviews the hits and issues a new one.`);
    return null;
  }

  async issueApproval(id: string, p: Principal, body: { reason?: unknown; ticket?: unknown }, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("approved");
    const r = this.getRule(id);
    this.heldGuard(r, "approved");
    if (r.retired || r.paused || r.pinned) throw new ServiceError(409, "conflict", `Not approved. The rule is ${r.retired ? "retired" : r.paused ? "paused" : "pinned"}.`);
    if (r.ring !== "canary") throw new ServiceError(409, "conflict", `Not approved. Approvals are for canary to enforce, and the rule is in ${r.ring}.`);
    if (sameDuty(personOf(p), p.label, r.canary_by)) throw new ServiceError(403, "separation_of_duties", "Not approved. You put this rule in canary (as the same person, whatever the key). A second person approves enforce.");
    const inCanary = r.canary_at ? (Date.now() - Date.parse(r.canary_at)) / 1000 : 0;
    if (inCanary < this.cfg.canaryDwellS) {
      const left = Math.ceil(this.cfg.canaryDwellS - inCanary);
      throw new ServiceError(409, "dwell_not_met", `Not approved. The rule has been in canary for ${Math.floor(inCanary)} s; the minimum is ${this.cfg.canaryDwellS} s. Ask again in ${left} s.`, left);
    }
    const reason = (await this.reasonOf(body.reason, true))!;
    const t = checkTicket(body.ticket, this.cfg.ticketPattern);
    if (!t.ok) throw new ServiceError(400, body.ticket ? "rejected" : "ticket_required", t.message);
    await this.scanFreeText(t.value, "change ticket");
    const cur = this.recheck(r);
    const cert = this.requireIntact(cur, "approved");
    const def = r.canary_group ? (JSON.parse(r.canary_group) as CanaryDefinition) : null;
    const exposure = this.canaryExposure(cur, def);
    if (this.cfg.canaryMinEvents > 0) {
      if (exposure.events < this.cfg.canaryMinEvents) {
        throw new ServiceError(409, "canary_traffic_not_met", `Not approved. Only ${exposure.events} event${exposure.events === 1 ? "" : "s"} from the canary hosts ${exposure.events === 1 ? "has" : "have"} been evaluated since the rule entered canary, counting only sensors registered for those hosts (${exposure.sensors} sensor${exposure.sensors === 1 ? "" : "s"}, ${exposure.hosts} host${exposure.hosts === 1 ? "" : "s"}); an approval needs at least ${this.cfg.canaryMinEvents} (MITHRIDATE_CANARY_MIN_EVENTS). A quiet canary has not been exercised. Register sensors for hosts with \`keys create --role sensor --hosts a,b\` or \`keys bind\`.`, 60);
      }
      if (exposure.sensors < this.cfg.canaryMinSensors) {
        throw new ServiceError(409, "canary_traffic_not_met", `Not approved. The canary events come from ${exposure.sensors} distinct registered sensor${exposure.sensors === 1 ? "" : "s"}; an approval needs at least ${this.cfg.canaryMinSensors} (MITHRIDATE_CANARY_MIN_SENSORS), each registered for canary hosts of its own. One sensor key is one witness, however many events it sends.`, 60);
      }
      if (exposure.silent.length) {
        throw new ServiceError(409, "canary_sensor_silent", `Not approved. ${exposure.silent.length} canary sensor${exposure.silent.length === 1 ? " has" : "s have"} sent no heartbeat in the last ${this.cfg.canarySensorSilenceS} s, or none during the dwell (${exposure.silent.slice(0, 5).join(", ")}). A canary that went quiet is not evidence (MITHRIDATE_CANARY_SENSOR_SILENCE_S).`, 60);
      }
    }
    const canaryHits = this.canaryHitCount(r.id);
    const issuedAt = new Date();
    const expiresAt = new Date(issuedAt.getTime() + this.cfg.approvalTtlS * 1000);
    const nonce = randomBytes(16).toString("hex");
    const unsigned: Record<string, unknown> = {
      approver: p.label, approverRef: p.ref, approverPerson: personOf(p), ticket: t.value, reason, ruleId: r.id, ruleSha256: sha256(r.yaml),
      certificateSha256: cert.bodySha256, ring: "enforce", fromRing: "canary", nonce,
      canaryGroupSha256: def?.sha256 ?? null, canaryHits, issuedAt: issuedAt.toISOString(), expiresAt: expiresAt.toISOString(),
    };
    const token = this.engine!.issueApproval(this.keys!.approvalSeed, unsigned);
    this.store.tx(() => {
      this.db.prepare(
        "INSERT INTO approvals (nonce, rule_id, rule_sha256, certificate_sha256, approver, approver_ref, ticket, reason, issued_at, expires_at, status, token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
      ).run(nonce, r.id, token.ruleSha256, cert.bodySha256, p.label, p.ref, t.value, reason, token.issuedAt, token.expiresAt, "issued", JSON.stringify(token));
      this.ledger!.append(actorOf(p), "approval.issued", r.id, {
        approver: p.label, approver_ref: p.ref, approver_person: personOf(p), ticket: t.value, reason, nonce, expires_at: token.expiresAt, token_signature_sha256: sha256(String(token.signature)),
        canary_exposure: { events: exposure.events, sensors: exposure.sensors, registered_sensors: exposure.registered, hosts: exposure.hosts, since: r.canary_at, min_events: this.cfg.canaryMinEvents, min_sensors: this.cfg.canaryMinSensors, silence_s: this.cfg.canarySensorSilenceS },
        rule_sha256: token.ruleSha256, certificate_sha256: cert.bodySha256, canary_hits: canaryHits, canary_group_sha256: def?.sha256 ?? null,
        approver_key_id: keyIdOf(this.keys!.approvalPublic), request_id: requestId,
      });
      this.webhooks.enqueue("approval.issued", { rule_id: r.id, approver: p.label, ticket: t.value, expires_at: token.expiresAt });
    });
    return { approval: token, expires_at: token.expiresAt, single_use: true };
  }

  /**
   * What the canary hosts actually saw since the rule entered canary (round 5, tightened in pass 5 F4 and F5).
   * Evidence comes from registered sensors only: an active sensor key counts for a host when the key was
   * registered for that host (`keys create --hosts`, `keys bind`) and the host is in the recorded canary
   * group, and only events that key sent naming that host count. A sensor is silent when it was registered
   * for a canary host and sent no heartbeat during the dwell and within the silence window, whether or not it
   * sent events. The query is bounded by the registered hosts, not by what senders write: no LIMIT, so a key
   * flooding other names cannot push the count out (F5).
   */
  canaryExposure(r: RuleRow, def: CanaryDefinition | null): { events: number; hosts: number; sensors: number; registered: number; silent: string[] } {
    if (!def || !r.canary_at || !this.canary) return { events: 0, hosts: 0, sensors: 0, registered: 0, silent: [] };
    const now = Date.now();
    const keys = this.db.prepare("SELECT ref, hosts FROM api_keys WHERE role='sensor' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)").all(new Date(now).toISOString()) as { ref: string; hosts: string | null }[];
    let events = 0;
    const hosts = new Set<string>();
    const sensors = new Set<string>();
    const registered = new Set<string>();
    for (const k of keys) {
      const mine = hostsOf(k).filter((h) => isComparableHost(h) && this.canary!.contains(def, h));
      if (!mine.length) continue;
      registered.add(k.ref);
      const rows = this.db.prepare(
        `SELECT mth_normhost(json_extract(json, '$.Computer')) c, COUNT(*) n FROM events
         WHERE key_id=? AND received_at > ? AND disposition IN ('self','known','novel') AND mth_normhost(json_extract(json, '$.Computer')) IN (${mine.map(() => "?").join(",")})
         GROUP BY c`,
      ).all(k.ref, r.canary_at, ...mine) as { c: string; n: number }[];
      for (const x of rows) {
        events += Number(x.n);
        hosts.add(x.c);
        sensors.add(k.ref);
      }
    }
    const sinceMinute = r.canary_at.slice(0, 16);
    const freshMinute = new Date(now - this.cfg.canarySensorSilenceS * 1000).toISOString().slice(0, 16);
    const silent: string[] = [];
    for (const k of registered) {
      const last = (this.db.prepare("SELECT MAX(minute) m FROM sensor_beats WHERE key_ref=? AND minute >= ?").get(k, sinceMinute) as { m: string | null }).m;
      if (!last || last < freshMinute) silent.push(k);
    }
    return { events, hosts: hosts.size, sensors: sensors.size, registered: registered.size, silent };
  }

  private beats = new Map<string, number>();

  /** A heartbeat: an authenticated request by a sensor key, recorded at most once a minute per key. */
  noteBeat(ref: string): void {
    const now = Date.now();
    const minute = new Date(now).toISOString().slice(0, 16);
    if (this.beats.get(ref) === now - (now % 60_000)) return;
    if (this.beats.size > 10_000) this.beats.clear();
    this.beats.set(ref, now - (now % 60_000));
    try {
      this.db.prepare("INSERT OR IGNORE INTO sensor_beats (key_ref, minute) VALUES (?,?)").run(ref, minute);
    } catch {
      /* best effort: a busy database never fails a request over a heartbeat */
    }
  }

  listApprovals(filter: { ruleId?: string; status?: string; limit: number }): Record<string, unknown>[] {
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (filter.ruleId) { where.push("rule_id=?"); args.push(filter.ruleId); }
    if (filter.status) { where.push("status=?"); args.push(filter.status); }
    const rows = this.db.prepare(`SELECT nonce, rule_id, approver, ticket, reason, issued_at, expires_at, status, used_at, used_by, revoked_at, revoked_reason FROM approvals ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY issued_at DESC LIMIT ?`).all(...args, filter.limit) as Record<string, unknown>[];
    const now = Date.now();
    return rows.map((x) => ({ ...x, status: x.status === "issued" && Date.parse(String(x.expires_at)) <= now ? "expired" : x.status }));
  }

  /** Who may reduce protection: approver for enforce, a stated reason for canary and enforce. */
  private async reductionReason(r: RuleRow, p: Principal, raw: unknown, verb: string): Promise<string | null> {
    if (r.ring === "enforce" && !roleAtLeast(p.role, "approver")) {
      throw new ServiceError(403, "approval_required", `Not ${verb}. The rule is in enforce; reducing its protection needs an approver.`);
    }
    return this.reasonOf(raw, r.ring !== "shadow");
  }

  async setFlag(id: string, flag: "pinned" | "paused", value: boolean, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("changed");
    const r = this.getRule(id);
    this.heldGuard(r, "changed");
    const current = flag === "pinned" ? !!r.pinned : !!r.paused;
    const action = flag === "pinned" ? (value ? "pin" : "unpin") : value ? "pause" : "resume";
    if (current === value) throw new ServiceError(409, "conflict", `Not changed. The rule is already ${flag === "pinned" ? (value ? "pinned" : "unpinned") : value ? "paused" : "running"}.`);
    if (r.retired) throw new ServiceError(409, "conflict", "Not changed. The rule is retired.");
    const reason = action === "pause" ? await this.reductionReason(r, p, rawReason, "paused") : await this.reasonOf(rawReason, false);
    const actor = actorOf(p);
    const cur = this.recheck(r);
    // Round 5: every transition verifies its predecessor. The emergency pause is the one exception in
    // effect: on a rule that does not verify it quarantines (and records why) instead of refusing.
    if (action === "pause") {
      const v = this.verifyRule(cur);
      if (!v.ok) return this.quarantine(cur, p, reason, v.reason, requestId);
    } else {
      this.requireIntact(cur, action === "pin" ? "pinned" : action === "unpin" ? "unpinned" : "resumed");
    }
    this.store.tx(() => {
      this.cas(r, `${flag}=?`, [value ? 1 : 0]);
      this.history(id, action, r.ring, r.ring, actor, reason, null, requestId);
      const revoked = action === "pause" || action === "pin" ? this.revokeApprovals(id, `rule ${action === "pause" ? "paused" : "pinned"}`) : 0;
      this.ledger!.append(actor, `rule.${action}`, id, { ring: r.ring, role: p.role, key_ref: p.ref, reason, approvals_revoked: revoked, request_id: requestId });
      this.webhooks.enqueue(`rule.${action === "pin" ? "pinned" : action === "unpin" ? "unpinned" : action === "pause" ? "paused" : "resumed"}`, { rule_id: id, ring: r.ring, actor, reason });
      if (flag === "paused") this.store.onCommit(() => this.refreshRules());
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }

  /**
   * Emergency pause of a rule whose row does not verify (round 5). It sets the paused flag and holds the rule
   * (integrity mismatch: it no longer runs, promotes or exports), withdraws its open approvals and records the
   * pause and the integrity failure in the ledger. It never signs: the tampered state is not re-sealed. The hold is
   * kept in `quarantined_at` and `quarantine_reason`, which are not part of the signed state, so it is lifted only by a
   * signed two-person re-attestation (`reattest`), whatever happened to the row.
   */
  private quarantine(cur: RuleRow, p: Principal, reason: string | null, why: string, requestId: string): Record<string, unknown> {
    const actor = actorOf(p);
    this.store.tx(() => {
      // F6: held in its own columns, outside the signed state tuple, so reverting the cause makes the rule verify again,
      // and a two-person re-attestation (POST /v1/rules/:id/reattest) is the one way out.
      this.db.prepare("UPDATE rules SET quarantined_at=?, quarantine_reason=? WHERE id=?").run(nowIso(), why.slice(0, 300), cur.id);
      this.history(cur.id, "pause", cur.ring, cur.ring, actor, reason, null, requestId);
      const revoked = this.revokeApprovals(cur.id, "rule paused (quarantined: integrity failure)");
      this.ledger!.append(actor, "rule.pause", cur.id, {
        ring: cur.ring, role: p.role, key_ref: p.ref, reason, approvals_revoked: revoked, request_id: requestId,
        quarantined: true, integrity_failure: why, state_signed: false,
      });
      this.markIntegrity(cur, false, why);
      this.webhooks.enqueue("rule.paused", { rule_id: cur.id, ring: cur.ring, actor, reason, quarantined: true });
      this.store.onCommit(() => this.refreshRules());
    });
    return this.ruleView(this.getRule(cur.id), { history: true, role: p.role });
  }

  async rollback(id: string, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("rolled back");
    const r = this.getRule(id);
    this.heldGuard(r, "rolled back");
    if (r.retired) throw new ServiceError(409, "conflict", "Not rolled back. The rule is already retired.");
    const reason = await this.reductionReason(r, p, rawReason, "rolled back");
    this.requireIntact(this.recheck(r), "rolled back");
    const prev = RINGS[RINGS.indexOf(r.ring) - 1];
    const actor = actorOf(p);
    this.store.tx(() => {
      // Any entry into canary restarts the dwell (N7); the person who first promoted it stays on record.
      if (prev === "canary") this.cas(r, "ring=?, canary_at=?", [prev, nowIso()]);
      else if (prev) this.cas(r, "ring=?", [prev]);
      else this.cas(r, "retired=1", []);
      const to = prev ?? "retired";
      this.history(id, prev ? "rollback" : "retire", r.ring, to, actor, reason, null, requestId);
      const revoked = this.revokeApprovals(id, "rule rolled back");
      this.ledger!.append(actor, prev ? "rule.rollback" : "rule.retire", id, { from: r.ring, to, role: p.role, key_ref: p.ref, reason, approvals_revoked: revoked, request_id: requestId });
      this.webhooks.enqueue(prev ? "rule.rolled_back" : "rule.retired", { rule_id: id, from: r.ring, to, actor, reason });
      this.publish("rule.ring_changed", { rule_id: id, from: r.ring, to, actor, action: prev ? "rollback" : "retire" });
      this.store.onCommit(() => this.refreshRules());
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }

  /** Retire is reversible: an approver can bring a retired rule back to shadow with a reason. */
  async restore(id: string, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("restored");
    const r = this.getRule(id);
    this.heldGuard(r, "restored");
    if (!r.retired) throw new ServiceError(409, "conflict", "Not restored. The rule is not retired.");
    const reason = await this.reasonOf(rawReason, true);
    this.requireIntact(this.recheck(r), "restored");
    const actor = actorOf(p);
    this.store.tx(() => {
      this.cas(r, "retired=0, ring='shadow', paused=0", []);
      this.history(id, "restore", "retired", "shadow", actor, reason, null, requestId);
      this.ledger!.append(actor, "rule.restore", id, { from: "retired", to: "shadow", role: p.role, key_ref: p.ref, reason, request_id: requestId });
      this.webhooks.enqueue("rule.restored", { rule_id: id, to: "shadow", actor, reason });
      this.publish("rule.ring_changed", { rule_id: id, from: "retired", to: "shadow", actor, action: "restore" });
      this.store.onCommit(() => this.refreshRules());
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }


  // ---- re-attestation, retirement and re-certification (security pass 5: F6, F7) ----------------------------------------

  /**
   * Two-person re-attestation of a rule that is quarantined, or whose state no longer verifies (F6). A sticky hold
   * with only hand-written SQL as the way out is not an answer; this is. Each approver, a different person each,
   * states why in a signed ledger entry (`rule.reattest`, valid 24 h for that hold). When a second person has
   * attested, the service restores the rule inside the same transaction and records why in `rule.reattested`:
   *   - if the rule's signed state still verifies (the cause was reverted), the ring is kept and the rule is left
   *     paused: resume and promotion then go through the normal gates;
   *   - if it does not (the row was edited or an older row restored), the row is not trusted at all: the rule goes
   *     back to a paused shadow, with its canary record cleared, sealed as a new state version above anything the
   *     ledger or this process has seen. Its certificate and identity must still verify.
   * Both attestations and the restoration are in the signed ledger; nothing here reads the quarantine columns as proof.
   */
  async reattest(id: string, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("re-attested");
    const r = this.getRule(id);
    const stateBad = !this.verifyState(r).ok;
    if (!r.quarantined_at && !stateBad) throw new ServiceError(409, "conflict", "Nothing to re-attest. The rule is not quarantined and its state verifies.");
    const reason = (await this.reasonOf(rawReason, true))!;
    const cur = this.getRule(id);
    if (cur.state_version !== r.state_version || cur.quarantined_at !== r.quarantined_at) throw new ServiceError(409, "conflict", "Not re-attested. The rule changed while this request ran. Read it again.");
    const epoch = r.quarantined_at ?? `state-${r.state_version}-${sha256(r.state_sig ?? "").slice(0, 8)}`;
    const person = personOf(p);
    const horizon = Date.now() - 24 * 3_600_000;
    const prior = this.ledger!.entriesOfKind(["rule.reattest"]).filter((e) => {
      const d = e.data as { target?: unknown; epoch?: unknown };
      return d.target === id && d.epoch === epoch && Date.parse(e.time) > horizon;
    });
    const persons = new Set(prior.map((e) => String((e.data as { person?: unknown }).person)));
    if (persons.has(person)) throw new ServiceError(409, "conflict", "Not re-attested. You already attested to this hold. A second approver, a different person, attests next.");
    const binding = this.verifyBinding(cur.yaml, this.certificateOf(cur));
    const ownerOk = (this.db.prepare("SELECT rule_id FROM certificates WHERE id=?").get(cur.certificate_id) as { rule_id: string | null } | undefined)?.rule_id === cur.id && cur.id === "mth-" + sha256(cur.yaml).slice(0, 12);
    if (!binding.ok || !ownerOk) throw new ServiceError(409, "certificate_invalid", `Not re-attested. ${binding.ok ? "The certificate on record belongs to a different rule" : binding.reason[0]!.toUpperCase() + binding.reason.slice(1)}. A rule whose certificate or identity fails cannot be restored; retire it.`);
    const actor = actorOf(p);
    const why = r.quarantine_reason ?? this.verifyState(r).reason;
    const snapshot = { ring: cur.ring, paused: !!cur.paused, pinned: !!cur.pinned, retired: !!cur.retired, state_version: cur.state_version, quarantined_at: cur.quarantined_at };
    const restored = this.store.tx(() => {
      this.ledger!.append(actor, "rule.reattest", id, { epoch, person, key_ref: p.ref, reason, why, row: snapshot, request_id: requestId });
      persons.add(person);
      if (persons.size < 2) return false;
      const floor = this.ledgerStates?.get(id)?.version ?? -1;
      const rec = this.ledgerRecordOf(id)?.version ?? -1;
      const version = Math.max(cur.state_version, floor, rec) + 1;
      const intact = !stateBad;
      if (intact) this.db.prepare("UPDATE rules SET paused=1, quarantined_at=NULL, quarantine_reason=NULL, state_version=? WHERE id=?").run(version, id);
      else this.db.prepare("UPDATE rules SET ring='shadow', paused=1, pinned=0, canary_at=NULL, canary_by=NULL, canary_group=NULL, quarantined_at=NULL, quarantine_reason=NULL, state_version=?, integrity='unchecked' WHERE id=?").run(version, id);
      this.sealState(id);
      this.history(id, "reattest", cur.ring, intact ? cur.ring : "shadow", actor, reason, null, requestId);
      const revoked = this.revokeApprovals(id, "rule re-attested after a hold");
      this.ledger!.append(actor, "rule.reattested", id, {
        epoch, persons: [...persons], why, from: snapshot, to: intact ? { ring: cur.ring, paused: true } : { ring: "shadow", paused: true },
        state_trusted: intact, new_state_version: version, approvals_revoked: revoked, reason, request_id: requestId,
      });
      this.webhooks.enqueue("rule.reattested", { rule_id: id, persons: [...persons], state_trusted: intact, actor });
      this.store.onCommit(() => this.integrityScan());
      return true;
    });
    return { ...this.ruleView(this.getRule(id), { history: true, role: p.role }), reattestation: { attested_by: [...persons], restored, needs: restored ? 0 : 2 - persons.size } };
  }

  /**
   * Approver-run retirement from any ring (F7). It works on a rule whose certificate was signed by the legacy key
   * after that key's window ended (the signature is still checked; the window is not), so the rules a window's end
   * holds can be taken out of service and out of the held list, with a reason in the ledger. It reduces protection
   * only: a retired rule never runs, and bringing it back (`restore`) needs a certificate that verifies today.
   */
  async retire(id: string, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("retired");
    const r = this.getRule(id);
    this.heldGuard(r, "retired");
    if (r.retired) throw new ServiceError(409, "conflict", "Not retired. The rule is already retired.");
    const reason = (await this.reasonOf(rawReason, true))!;
    const cur = this.recheck(r);
    const v = this.verifyRule(cur, { expiredLegacyOk: true });
    if (!v.ok) {
      this.store.onRollback(() => this.markIntegrity(cur, false, v.reason));
      throw new ServiceError(409, "certificate_invalid", `Not retired. ${v.reason[0]!.toUpperCase()}${v.reason.slice(1)}. A rule whose state does not verify is quarantined by an emergency pause and restored by two approvers (POST /v1/rules/${id}/reattest).`);
    }
    const actor = actorOf(p);
    const expired = !!v.cert && !!this.keys?.isExpiredLegacy(String(v.cert.publicKey).toLowerCase());
    this.store.tx(() => {
      this.cas(cur, "retired=1", [], { expiredLegacyOk: true });
      this.history(id, "retire", r.ring, "retired", actor, reason, null, requestId);
      const revoked = this.revokeApprovals(id, "rule retired");
      this.ledger!.append(actor, "rule.retire", id, { from: r.ring, to: "retired", role: p.role, key_ref: p.ref, reason, approvals_revoked: revoked, request_id: requestId, legacy_certificate_expired: expired });
      this.webhooks.enqueue("rule.retired", { rule_id: id, from: r.ring, to: "retired", actor, reason });
      this.publish("rule.ring_changed", { rule_id: id, from: r.ring, to: "retired", actor, action: "retire" });
      this.store.onCommit(() => this.refreshRules());
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }

  /**
   * Re-certifies a rule certified under the legacy key (F7), while that key's window is still open. The service
   * verifies the legacy certificate, signs the same body again with the certificate key (`certificate/1`), stores
   * the new signature under the same certificate id and records both key ids in the ledger. The body, the rule
   * text, the id and the signed state do not change, so nothing needs re-sealing. After the window the signature
   * check that this depends on is refused: retire the rule instead.
   */
  async recertify(id: string, p: Principal, rawReason: unknown, requestId: string): Promise<Record<string, unknown>> {
    this.requireReady();
    this.requireChain("re-certified");
    const r = this.getRule(id);
    this.heldGuard(r, "re-certified");
    const reason = (await this.reasonOf(rawReason, true))!;
    const cur = this.recheck(r);
    const cert = this.certificateOf(cur);
    const v = this.verifyRule(cur);
    if (!v.ok || !cert) throw new ServiceError(409, "certificate_invalid", `Not re-certified. ${(v.reason || "The certificate is missing")[0]!.toUpperCase()}${(v.reason || "").slice(1)}.`);
    const pub = String(cert.publicKey).toLowerCase();
    if (pub === this.keys!.certificatePublic) throw new ServiceError(409, "conflict", "Not re-certified. The certificate is already signed by the current certificate key.");
    if (pub !== this.keys!.legacyPublic) throw new ServiceError(409, "conflict", "Not re-certified. The certificate was signed by a trusted key that is not the legacy key; its owner re-certifies it.");
    if (!this.engine!.signCertificate) throw new ServiceError(501, "unsupported", "Not re-certified. This engine cannot sign a certificate body.");
    const fresh = this.engine!.signCertificate(cert.body, this.keys!.certificateSeed);
    const ok = this.verifyBinding(cur.yaml, asCertificate(JSON.parse(JSON.stringify(fresh))));
    if (!ok.ok || fresh.bodySha256 !== cert.bodySha256 || String(fresh.publicKey).toLowerCase() !== this.keys!.certificatePublic) throw new ServiceError(409, "certificate_invalid", `Not re-certified. The new certificate does not verify (${ok.reason}).`);
    const actor = actorOf(p);
    this.store.tx(() => {
      const res = this.db.prepare("UPDATE certificates SET json=? WHERE id=? AND rule_id=?").run(JSON.stringify(fresh), cur.certificate_id, cur.id);
      if (res.changes !== 1) throw new ServiceError(409, "conflict", "Not re-certified. The certificate row changed.");
      this.history(id, "recertify", r.ring, r.ring, actor, reason, null, requestId);
      this.ledger!.append(actor, "rule.recertify", id, {
        certificate_id: cur.certificate_id, body_sha256: cert.bodySha256, from_key_id: keyIdOf(pub), to_key_id: keyIdOf(this.keys!.certificatePublic),
        role: p.role, key_ref: p.ref, reason, request_id: requestId,
      });
      this.webhooks.enqueue("rule.recertified", { rule_id: id, from_key_id: keyIdOf(pub), to_key_id: keyIdOf(this.keys!.certificatePublic), actor });
    });
    return this.ruleView(this.getRule(id), { history: true, role: p.role });
  }

  // ---- the legacy certificate window (F7) -----------------------------------------------------------------------------

  /**
   * Called once at boot, before the service starts. The window's authority is the signed ledger entry written when it
   * was first recorded, not the file on the keys volume: a file edited to a later date is clamped to the ledger's, a
   * missing file does not grant a new window (nor is it recreated) and does not remove the old one, and either is a
   * finding. A file with an earlier date than the ledger wins (an operator may end the window sooner).
   */
  reconcileLegacyWindow(file: { notAfter: string | null } | null): void {
    if (!this.keys || !this.ledger) return;
    const kid = keyIdOf(this.keys.legacyPublic);
    const e = this.ledger.entriesOfKind(["signing_key.legacy_window"]).find((x) => (x.data as { key_id?: unknown }).key_id === kid);
    if (!e) {
      if (file) this.keys.setLegacyWindow(file);
      return;
    }
    const recorded = String((e.data as { not_after?: unknown }).not_after ?? "");
    let effective: string | null = Number.isFinite(Date.parse(recorded)) ? recorded : null;
    const problems: string[] = [];
    if (!file) problems.push(`the legacy certificate window file on the keys volume is missing or unreadable; the ledger records not_after ${recorded}, which stays in force, and the file is not recreated`);
    else if (file.notAfter !== recorded) {
      problems.push(`the legacy certificate window file says not_after ${String(file.notAfter)}, and the signed ledger recorded ${recorded}`);
      if (file.notAfter && effective && Date.parse(file.notAfter) < Date.parse(effective)) effective = file.notAfter;
    }
    this.keys.setLegacyWindow(effective ? { notAfter: effective } : null);
    for (const detail of problems) this.legacyProblems.push(detail);
  }
  private legacyProblems: string[] = [];

  /** Findings about the legacy window: a mismatch with the ledger, and a warning from 30 days before the end. */
  private checkLegacyWindow(): void {
    if (!this.keys) return;
    for (const d of this.legacyProblems) this.raiseIntegrity("legacy-window-mismatch", d, {});
    const w = this.keys.legacyWindow();
    if (!w?.notAfter) return;
    const left = (Date.parse(w.notAfter) - Date.now()) / 86_400_000;
    const n = (this.db.prepare("SELECT COUNT(*) c FROM rules r JOIN certificates c ON c.id=r.certificate_id WHERE r.retired=0 AND json_extract(c.json,'$.publicKey')=?").get(this.keys.legacyPublic) as { c: number }).c;
    if (left <= 30 && n > 0) {
      this.raiseIntegrity("legacy-window-ending", `${n} rule${n === 1 ? " is" : "s are"} certified under the legacy key, whose trust ends ${w.notAfter}${left <= 0 ? " (it has ended: those rules are held)" : ""}. Re-certify each with POST /v1/rules/:id/recertify before then, or retire it with POST /v1/rules/:id/retire.`, { not_after: w.notAfter, rules: n });
    }
  }

  /** What /v1/status shows about the legacy window. */
  legacyStatus(): { not_after: string | null; ended: boolean; days_left: number | null; rules: number } | null {
    const w = this.keys?.legacyWindow();
    if (!w || !this.keys) return null;
    const n = (this.db.prepare("SELECT COUNT(*) c FROM rules r JOIN certificates c ON c.id=r.certificate_id WHERE r.retired=0 AND json_extract(c.json,'$.publicKey')=?").get(this.keys.legacyPublic) as { c: number }).c;
    const left = w.notAfter ? (Date.parse(w.notAfter) - Date.now()) / 86_400_000 : null;
    return { not_after: w.notAfter, ended: left !== null && left <= 0, days_left: left === null ? null : Math.floor(left), rules: n };
  }

}
