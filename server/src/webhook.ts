import { createHmac, randomUUID } from "node:crypto";
import type { Store } from "./db.ts";

export interface WebhookOpts {
  url: string | null;
  secret: string | null;
  fetchImpl?: typeof fetch;
  concurrency?: number;
  maxAttempts?: number;
  /** First retry delay; doubles per attempt with full jitter, capped at five minutes. */
  backoffBaseMs?: number;
  maxPending?: number;
  breakerThreshold?: number;
  breakerCooldownMs?: number;
  timeoutMs?: number;
  log?: { warn: (o: object, m: string) => void };
}

interface Row { seq: number; delivery_id: string; kind: string; created_at: string; body: string; attempts: number; priority: number }

/**
 * Lanes (security pass 2, N4). Lane 0 carries alerts and the notices the controls rely on: it is
 * delivered first and retried until the receiver takes it (non-retryable 4xx aside). Lane 2 carries
 * informational kinds an attacker can trigger at will from telemetry: they are coalesced into one
 * pending digest per kind, so they cannot fill the outbox, and they go last. Lane 1 is the rest.
 * Rule hits coalesce per rule and ring while undelivered. Nothing is dropped.
 */
export const INFORMATIONAL = new Set(["injection.found", "analysis.held", "ingest.repaired", "events.deferred", "events.requeued"]);
const NORMAL = new Set(["rule.created", "response.failed", "response.reported", "events.backlog"]);
export function laneOf(kind: string): 0 | 1 | 2 {
  if (INFORMATIONAL.has(kind)) return 2;
  if (NORMAL.has(kind)) return 1;
  return 0;
}
/**
 * Service-generated kinds that can repeat (security pass 3, P3-7): each coalesces into one pending
 * digest per key with a count and up to 20 samples, so a condition that persists (storage full, a
 * stream of failed responses, a rule that keeps failing its check) is one row, not one per occurrence.
 */
export const REPEATABLE = new Set(["events.backlog", "storage.full", "storage.warning", "response.failed", "integrity.mismatch", "webhook.shed"]);
export function coalesceKeyOf(kind: string, data: Record<string, unknown>): string | null {
  if (INFORMATIONAL.has(kind)) return kind;
  if (kind === "rule.hit") return `rule.hit|${String(data.rule_id)}|${String(data.ring)}`;
  if (kind === "integrity.mismatch") return `integrity.mismatch|${String(data.rule_id ?? (data.ledger ? "ledger" : data.response_id ? "create" : "other"))}`;
  if (REPEATABLE.has(kind)) return kind;
  return null;
}
const SAMPLE = 20;
/** Merges a new notification into an undelivered one of the same key: counts add up, samples are capped. */
function merge(old: Record<string, unknown>, add: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...old };
  for (const [k, v] of Object.entries(add)) {
    if (typeof v === "number" && typeof old[k] === "number" && (k === "count" || k === "dropped")) out[k] = (old[k] as number) + v;
    else if (Array.isArray(v) && Array.isArray(old[k])) out[k] = [...(old[k] as unknown[]), ...v].slice(0, SAMPLE);
    else if (k === "request_id") {
      const ids = Array.isArray(old.request_ids) ? (old.request_ids as unknown[]) : [old.request_id];
      out.request_ids = [...ids, v].filter((x) => x !== undefined).slice(0, SAMPLE);
    } else if (!(k in old)) out[k] = v;
  }
  out.coalesced = (typeof old.coalesced === "number" ? old.coalesced : 1) + 1;
  return out;
}

/**
 * Generic outbound webhook through a durable outbox. A notification is written to `webhook_outbox` in
 * the same transaction as the state change it reports, so a commit and its notification cannot part
 * (a crash after commit delivers on restart). The dispatcher is bounded: a fixed number of deliveries
 * in flight, retries only on 5xx, 408, 429, timeouts and network errors (never on other 4xx), full
 * jitter backoff, and a circuit breaker that pauses deliveries while the receiver keeps failing.
 * Rule hits are aggregated per ingest request before they get here, so one request never fans out.
 *
 * Body: {id, kind, ts, data}. Signature: HMAC-SHA256 over "<timestamp>.<body>" with the deployment
 * secret, sent as `X-Mithridate-Signature: v1=<hex>`. No vendor-specific payloads.
 */
export class Webhooks {
  private readonly store: Store;
  private readonly o: Required<Omit<WebhookOpts, "url" | "secret" | "fetchImpl" | "log">> & WebhookOpts;
  private inflight = 0;
  private timer: NodeJS.Timeout | null = null;
  private consecutiveFailures = 0;
  private openUntil = 0;
  private stopped = false;
  dropped = 0;
  coalesced = 0;
  private warnedAt = 0;

  constructor(store: Store, o: WebhookOpts) {
    this.store = store;
    this.o = {
      concurrency: 2, maxAttempts: 5, backoffBaseMs: 1000, maxPending: 10_000, breakerThreshold: 5, breakerCooldownMs: 60_000, timeoutMs: 5000,
      ...o,
    } as Webhooks["o"];
    if (this.enabled) {
      // Deliveries interrupted by a restart go out again.
      store.db.prepare("UPDATE webhook_outbox SET status='pending' WHERE status='sending'").run();
    }
  }

  get enabled(): boolean {
    return !!(this.o.url && this.o.secret);
  }

  static sign(secret: string, timestamp: string, body: string): string {
    return "v1=" + createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex");
  }

  /** Queues a notification inside the caller's transaction. Delivery starts after commit. */
  enqueue(kind: string, data: Record<string, unknown>): string | null {
    if (!this.enabled) return null;
    const db = this.store.db;
    const lane = laneOf(kind);
    const ckey = coalesceKeyOf(kind, data);
    if (ckey && REPEATABLE.has(kind)) {
      const { samples: _s, count: c, ...rest } = data as { samples?: unknown; count?: unknown };
      data = { ...data, count: typeof c === "number" ? c : 1, samples: [rest], last: rest };
    }
    if (ckey) {
      // Coalesce into an undelivered notification of the same key (not one in flight). If a delivery of
      // it was already tried, the merged body gets a new delivery id, so a receiver that saw the old
      // body and deduplicates by id still takes the new one.
      const prior = db.prepare("SELECT seq, body, attempts FROM webhook_outbox WHERE coalesce_key=? AND status='pending' ORDER BY seq DESC LIMIT 1").get(ckey) as { seq: number; body: string; attempts: number } | undefined;
      if (prior) {
        const b = JSON.parse(prior.body) as { id: string; kind: string; ts: string; data: Record<string, unknown> };
        b.data = merge(b.data, data);
        if (REPEATABLE.has(kind) && data.last) b.data.last = data.last;
        if (prior.attempts > 0) b.id = randomUUID();
        db.prepare("UPDATE webhook_outbox SET body=?, delivery_id=? WHERE seq=?").run(JSON.stringify(b), b.id, prior.seq);
        this.coalesced++;
        return b.id;
      }
    }
    const id = randomUUID();
    const ts = new Date().toISOString();
    const body = JSON.stringify({ id, kind, ts, data });
    // Nothing is dropped: informational kinds cannot grow (one pending digest per kind), rule hits
    // coalesce per rule and ring, and the rest are state changes made by people or the service. Above
    // the bound the backlog is an alarm in the log and in /v1/status, never a reason to lose an alert.
    const pending = (db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE status IN ('pending','sending')").get() as { c: number }).c;
    if (pending >= this.o.maxPending && Date.now() - this.warnedAt > 60_000) {
      this.warnedAt = Date.now();
      this.o.log?.warn({ kind, pending, bound: this.o.maxPending }, "Webhook backlog above its bound. Nothing is dropped; check the receiver.");
    }
    db.prepare("INSERT INTO webhook_outbox (delivery_id, kind, created_at, body, status, attempts, next_attempt_at, priority, coalesce_key) VALUES (?,?,?,?,?,?,?,?,?)")
      .run(id, kind, ts, body, "pending", 0, Date.now(), lane, ckey);
    this.store.onCommit(() => this.kick());
    return id;
  }

  start(): void {
    if (this.enabled) this.kick();
  }

  stop(): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
  }

  kick(): void {
    if (!this.enabled || this.stopped) return;
    setImmediate(() => this.pump());
  }

  /** Test hook: resolves when nothing is pending or in flight (or after `timeoutMs`). */
  async idle(timeoutMs = 10_000): Promise<void> {
    if (!this.enabled) return;
    const until = Date.now() + timeoutMs;
    while (Date.now() < until) {
      const c = (this.store.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE status IN ('pending','sending')").get() as { c: number }).c;
      if (c === 0 && this.inflight === 0) return;
      this.kick();
      await new Promise((r) => setTimeout(r, 5));
    }
  }

  get backlog(): { pending: number; pending_alerts: number; failed: number; dropped: number; coalesced: number; over_bound: boolean; breaker: "closed" | "open" } {
    const q = (s: string) => (this.store.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE status=?").get(s) as { c: number }).c;
    const alerts = (this.store.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE status IN ('pending','sending') AND priority=0").get() as { c: number }).c;
    const pending = q("pending") + q("sending");
    return { pending, pending_alerts: alerts, failed: q("failed"), dropped: q("dropped"), coalesced: this.coalesced, over_bound: pending >= this.o.maxPending, breaker: Date.now() < this.openUntil ? "open" : "closed" };
  }

  private schedule(at: number): void {
    if (this.stopped) return;
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => this.pump(), Math.max(5, at - Date.now()));
    this.timer.unref();
  }

  private pump(): void {
    if (this.stopped) return;
    const db = this.store.db;
    const now = Date.now();
    if (now < this.openUntil) return this.schedule(this.openUntil);
    // Half-open after the cooldown: one probe delivery at a time until one succeeds.
    const limit = this.consecutiveFailures >= this.o.breakerThreshold ? 1 : this.o.concurrency;
    while (this.inflight < limit) {
      const row = db.prepare(
        "UPDATE webhook_outbox SET status='sending' WHERE seq = (SELECT seq FROM webhook_outbox WHERE status='pending' AND next_attempt_at <= ? ORDER BY priority, seq LIMIT 1) RETURNING seq, delivery_id, kind, created_at, body, attempts, priority",
      ).get(now) as Row | undefined;
      if (!row) break;
      this.inflight++;
      void this.deliver(row).finally(() => {
        this.inflight--;
        this.kick();
      });
    }
    const next = db.prepare("SELECT MIN(next_attempt_at) t FROM webhook_outbox WHERE status='pending'").get() as { t: number | null };
    if (next.t !== null && next.t > now) this.schedule(next.t);
  }

  private async deliver(row: Row): Promise<void> {
    const f = this.o.fetchImpl ?? fetch;
    const ts = new Date().toISOString();
    let http: number | null = null;
    let error: string | null = null;
    let retry = false;
    try {
      const res = await f(this.o.url!, {
        method: "POST",
        redirect: "manual",
        signal: AbortSignal.timeout(this.o.timeoutMs),
        headers: {
          "content-type": "application/json",
          "x-mithridate-delivery": row.delivery_id,
          "x-mithridate-timestamp": ts,
          "x-mithridate-signature": Webhooks.sign(this.o.secret!, ts, row.body),
        },
        body: row.body,
      });
      http = res.status;
      await res.arrayBuffer().catch(() => undefined);
      if (res.status >= 200 && res.status < 300) {
        this.consecutiveFailures = 0;
        this.store.db.prepare("UPDATE webhook_outbox SET status='delivered', attempts=attempts+1, http_status=?, finished_at=? WHERE seq=?").run(http, ts, row.seq);
        return;
      }
      retry = res.status >= 500 || res.status === 408 || res.status === 429;
      error = `receiver answered ${res.status}`;
    } catch (err) {
      retry = true;
      error = (err as Error).name === "TimeoutError" ? "timed out" : `network error: ${(err as Error).message.slice(0, 120)}`;
    }
    this.consecutiveFailures++;
    if (this.consecutiveFailures >= this.o.breakerThreshold) {
      this.openUntil = Date.now() + this.o.breakerCooldownMs;
      this.o.log?.warn({ failures: this.consecutiveFailures }, "Webhook receiver keeps failing. Deliveries paused.");
    }
    const attempts = row.attempts + 1;
    // Lane 0 (alerts, state changes, integrity, checkpoints) keeps retrying while the error can clear.
    if (retry && (attempts < this.o.maxAttempts || row.priority === 0)) {
      const cap = Math.min(300_000, this.o.backoffBaseMs * 2 ** (attempts - 1));
      const wait = Math.round(cap / 2 + Math.random() * (cap / 2));
      this.store.db.prepare("UPDATE webhook_outbox SET status='pending', attempts=?, http_status=?, last_error=?, next_attempt_at=? WHERE seq=?")
        .run(attempts, http, error, Date.now() + wait, row.seq);
    } else {
      this.store.db.prepare("UPDATE webhook_outbox SET status='failed', attempts=?, http_status=?, last_error=?, finished_at=? WHERE seq=?").run(attempts, http, error, ts, row.seq);
      this.o.log?.warn({ kind: row.kind, http, error }, "Webhook not delivered. Marked failed.");
    }
  }
}
