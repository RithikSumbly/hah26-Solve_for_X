/**
 * Health of sensors and rules. Collected from the seam bus (ingest, rejects, rule errors) and from core tables read only;
 * the feature's own state lives in `health_*` tables. A 60 s job evaluates the stated rules and, on a transition into a bad
 * state, opens one health alert per episode: a `health.degraded` ledger entry, a `health.degraded` notification through the
 * facade, and a `health.degraded` bus event (the alert queue subscribes later). Recovery closes it with `health.recovered`.
 *
 * Durability: rejects, evaluation gaps (from a cursor on events.seq, caught up after a restart) and the counters behind the
 * "failed" state are in this feature's tables. Evaluations, errors and timeouts are the core's own per-rule counters
 * (`rule_eval_counters`, written in the same transaction that stores the events; the core also emits `rule_eval_error` on the bus).
 * Honest limit: a reject the bus did not deliver (the process ended between the commit and the delivery) is not recoverable, because
 * the core stores no reject.
 */
import { ServiceError, defineFeature, type FeatureContext } from "../runtime.ts";
import { THRESHOLD_LIMITS, arrivalGaps, defaultThresholds, median, percentile, ruleState, sensorState, utcMs, type Thresholds } from "./logic.ts";
import { randomBytes } from "node:crypto";

const KINDS = ["sensor_silent", "sensor_failed", "rule_erroring", "rule_quarantined", "evaluation_gap", "canary_sensors_silent"] as const;
const DAY = 86_400_000;
const PARSE = /json|parse|malformed|ndjson|unexpected token|line \d/i;
const id = (p: string) => `${p}_${randomBytes(6).toString("hex")}`;

interface Q { ref: string; label: string; created_at: string }
interface SensorRow {
  key_ref: string; label: string; state: string; since: string; reason: string | null; who_acts: string | null;
  last_seen_at: string | null; heartbeat_at: string | null; idle_s: number | null; events_5m: number; events_1h: number; rate_5m: number; rate_1h: number;
  median_gap_s: number | null; lag_p50_s: number | null; lag_p95_s: number | null; rejects_24h: number; parse_errors_24h: number; reject_pct: number | null;
}
interface RuleRow {
  rule_id: string; title: string | null; ring: string; paused: boolean; state: string; since: string; reason: string | null; who_acts: string | null;
  evals_24h: number; errors_24h: number; timeouts_24h: number; quarantined: boolean; hits_24h: number; hit_rate: number | null; last_hit_at: string | null;
  open_gaps: number; gap_events: number;
}
interface Desired { kind: string; subject: string; reason: string }

const nullable = (t: string) => ({ type: [t, "null"] });
const sensorItem = {
  type: "object", additionalProperties: false,
  required: ["key_ref", "label", "state", "since", "reason", "who_acts", "last_seen_at", "heartbeat_at", "idle_s", "events_5m", "events_1h", "rate_5m", "rate_1h", "median_gap_s", "lag_p50_s", "lag_p95_s", "rejects_24h", "parse_errors_24h", "reject_pct"],
  properties: {
    key_ref: { type: "string" }, label: { type: "string" }, state: { type: "string", enum: ["healthy", "degraded", "silent", "failed", "new"] }, since: { type: "string" },
    reason: nullable("string"), who_acts: nullable("string"), last_seen_at: nullable("string"), heartbeat_at: nullable("string"), idle_s: nullable("number"),
    events_5m: { type: "integer" }, events_1h: { type: "integer" }, rate_5m: { type: "number" }, rate_1h: { type: "number" },
    median_gap_s: nullable("number"), lag_p50_s: nullable("number"), lag_p95_s: nullable("number"),
    rejects_24h: { type: "integer" }, parse_errors_24h: { type: "integer" }, reject_pct: nullable("number"),
  },
} as const;
const ruleItem = {
  type: "object", additionalProperties: false,
  required: ["rule_id", "title", "ring", "paused", "state", "since", "reason", "who_acts", "evals_24h", "errors_24h", "timeouts_24h", "quarantined", "hits_24h", "hit_rate", "last_hit_at", "open_gaps", "gap_events"],
  properties: {
    rule_id: { type: "string" }, title: nullable("string"), ring: { type: "string" }, paused: { type: "boolean" }, state: { type: "string", enum: ["healthy", "degraded", "failed"] }, since: { type: "string" },
    reason: nullable("string"), who_acts: nullable("string"), evals_24h: { type: "integer" }, errors_24h: { type: "integer" }, timeouts_24h: { type: "integer" },
    quarantined: { type: "boolean" }, hits_24h: { type: "integer" }, hit_rate: nullable("number"), last_hit_at: nullable("string"), open_gaps: { type: "integer" }, gap_events: { type: "integer" },
  },
} as const;
const gapItem = {
  type: "object", additionalProperties: false, required: ["id", "from_seq", "to_seq", "events", "reason", "opened_at", "closed", "rerun_hits", "rerun_at"],
  properties: { id: { type: "string" }, from_seq: { type: "integer" }, to_seq: { type: "integer" }, events: { type: "integer" }, reason: { type: "string" }, opened_at: { type: "string" }, closed: { type: "boolean" }, rerun_hits: nullable("integer"), rerun_at: nullable("string") },
} as const;
const alertItem = {
  type: "object", additionalProperties: false, required: ["id", "kind", "subject", "status", "reason", "opened_at", "closed_at", "acked_by", "acked_at"],
  properties: { id: { type: "string" }, kind: { type: "string" }, subject: { type: "string" }, status: { type: "string", enum: ["open", "closed"] }, reason: { type: "string" }, opened_at: { type: "string" }, closed_at: nullable("string"), acked_by: nullable("string"), acked_at: nullable("string") },
} as const;
const thresholdProps = Object.fromEntries(Object.entries(THRESHOLD_LIMITS).map(([k, v]) => [k, { type: "integer", minimum: v.min, maximum: v.max }]));
const cursorQ = { limit: { type: "integer", minimum: 1, maximum: 200, default: 100 }, cursor: { type: "string", maxLength: 20 } } as const;

function page<T>(rows: T[], limit: number, cursor: string | undefined): { items: T[]; next_cursor: string | null } {
  let off = 0;
  if (cursor) {
    const raw = Buffer.from(cursor, "base64url").toString("utf8");
    off = /^\d{1,9}$/.test(raw) ? Number(raw) : -1;
    if (off < 0) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
  }
  const items = rows.slice(off, off + limit);
  return { items, next_cursor: off + limit < rows.length ? Buffer.from(String(off + limit)).toString("base64url") : null };
}

export default defineFeature({
  name: "health",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["health.degraded", "health.recovered", "health.acked", "health.thresholds_changed", "health.gap_rerun"],
  securityKinds: ["health.thresholds_changed"],
  migrations: "migrations",
  config: { intervalS: { type: "int", default: 60, min: 1, max: 3600 } },
  register(ctx: FeatureContext<{ intervalS: number }>) {
    const TENANT = ctx.tenantId;
    const iso = (ms: number) => new Date(ms).toISOString();

    // ---- Overview tiles: sensors that are not healthy, and rule evaluation errors in the last 24 hours (the core's own counters)
    ctx.overview.tile({
      id: "sensors_unhealthy", title: "Sensor health", role: "viewer",
      read(tenant) {
        const rows = ctx.db.prepare("SELECT state, COUNT(*) c FROM health_state WHERE tenant_id=? AND scope='sensor' GROUP BY state").all(tenant) as { state: string; c: number }[];
        const n = (s: string) => Number(rows.find((r) => r.state === s)?.c ?? 0);
        const bad = n("degraded") + n("silent") + n("failed");
        const all = rows.reduce((a, r) => a + Number(r.c), 0);
        return { value: `${all - bad} of ${all}`, unit: "healthy", state: bad > 0 ? "attention" : "ok", detail: `${n("failed")} failed, ${n("silent")} silent, ${n("degraded")} degraded, of ${all} judged at the last health check.`, href: "#/health" };
      },
    });
    ctx.overview.tile({
      id: "evaluation_errors", title: "Evaluation errors, 24 h", role: "viewer",
      read() {
        const h = new Date(Date.now() - 86_400_000).toISOString().slice(0, 13);
        const r = ctx.db.prepare("SELECT COALESCE(SUM(errors),0) e, COALESCE(SUM(timeouts),0) t, COUNT(DISTINCT CASE WHEN errors+timeouts>0 THEN rule_id END) rules FROM rule_eval_counters WHERE hour>=?").get(h) as { e: number; t: number; rules: number };
        const n = Number(r.e) + Number(r.t);
        return { value: n, unit: "errors", state: n > 0 ? "attention" : "ok", detail: n ? `${r.e} errors and ${r.t} timeouts across ${r.rules} ${Number(r.rules) === 1 ? "rule" : "rules"}.` : "No rule had an evaluation error or timeout.", href: "#/health" };
      },
    });

    // ---- thresholds
    const defaults = defaultThresholds(ctx.coreConfig.canarySensorSilenceS);
    const thresholds = (tenant: string): Thresholds => {
      const t = { ...defaults };
      for (const r of ctx.db.prepare("SELECT key, value FROM health_threshold WHERE tenant_id=?").all(tenant) as { key: string; value: number }[]) {
        if (r.key in t) (t as unknown as Record<string, number>)[r.key] = r.value;
      }
      return t;
    };

    // ---- collection from the bus, kept durable in this feature's own tables
    /** Per interval counters for the "failed" state (requests accepted and rejected since the last evaluation) and the streak they build. */
    const bump = (ref: string, f: "ok" | "rej", n: number) => {
      if (ctx.db.prepare(`UPDATE health_interval SET ${f} = ${f} + ? WHERE tenant_id=? AND key_ref=?`).run(n, TENANT, ref).changes) return;
      ctx.db.prepare("INSERT INTO health_interval (tenant_id, key_ref, ok, rej) VALUES (?,?,?,?)").run(TENANT, ref, f === "ok" ? n : 0, f === "rej" ? n : 0);
    };
    const streak = { get: (ref: string) => (ctx.db.prepare("SELECT n FROM health_streak WHERE tenant_id=? AND key_ref=?").get(TENANT, ref) as { n: number } | undefined)?.n ?? 0 };

    ctx.bus.on("ingest.rejected", (e) => {
      const d = e.data as { key_ref: string; reason: string; count: number };
      const reason = String(d.reason).slice(0, 120);
      const minute = e.ts.slice(0, 16);
      ctx.store.tx(() => {
        bump(d.key_ref, "rej", d.count);
        if (!ctx.db.prepare("UPDATE health_reject SET n = n + ? WHERE tenant_id=? AND key_ref=? AND minute=? AND reason=?").run(d.count, TENANT, d.key_ref, minute, reason).changes) {
          ctx.db.prepare("INSERT INTO health_reject (tenant_id, key_ref, minute, reason, parse, n) VALUES (?,?,?,?,?,?)").run(TENANT, d.key_ref, minute, reason, PARSE.test(reason) ? 1 : 0, d.count);
        }
      });
    });

    /**
     * Evaluation gaps: events that arrived while a live-ring rule was paused or quarantined. Accounted from a cursor on `events.seq`
     * (stored here), so events ingested while the process was down, or committed but not yet delivered on the bus, are counted
     * by the next catch-up instead of lost. A catch-up judges by the rule's state now (the best that can be known afterwards).
     * Evaluations, errors and timeouts are the core's own durable per-rule counters (`rule_eval_counters`), read where shown.
     */
    const cursor = (): number | null => (ctx.db.prepare("SELECT value FROM health_cursor WHERE tenant_id=? AND name='gap_seq'").get(TENANT) as { value: number } | undefined)?.value ?? null;
    const setCursor = (v: number) => {
      if (!ctx.db.prepare("UPDATE health_cursor SET value=? WHERE tenant_id=? AND name='gap_seq'").run(v, TENANT).changes) ctx.db.prepare("INSERT INTO health_cursor (tenant_id, name, value) VALUES (?,?,?)").run(TENANT, "gap_seq", v);
    };
    const maxSeq = () => (ctx.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
    function advance(toSeq: number, ts: string): void {
      ctx.store.tx(() => {
        const cur = cursor();
        if (cur === null) { setCursor(toSeq); return; } // first run on this database: history before the feature is not judged
        if (toSeq <= cur) return;
        const from = cur + 1;
        const count = toSeq - cur;
        const rules = ctx.db.prepare("SELECT id, paused, integrity FROM rules WHERE retired=0 LIMIT 5000").all() as { id: string; paused: number; integrity: string }[];
        for (const r of rules) {
          const quarantined = r.integrity === "mismatch";
          if (!r.paused && !quarantined) {
            ctx.db.prepare("UPDATE health_gap SET closed=1 WHERE tenant_id=? AND rule_id=? AND closed=0").run(TENANT, r.id);
            continue;
          }
          const reason = quarantined ? "quarantined" : "paused";
          const open = ctx.db.prepare("SELECT id, reason FROM health_gap WHERE tenant_id=? AND rule_id=? AND closed=0 ORDER BY opened_at DESC LIMIT 1").get(TENANT, r.id) as { id: string; reason: string } | undefined;
          if (open && open.reason === reason) {
            ctx.db.prepare("UPDATE health_gap SET to_seq=MAX(to_seq, ?), events=events+? WHERE tenant_id=? AND id=?").run(toSeq, count, TENANT, open.id);
          } else {
            if (open) ctx.db.prepare("UPDATE health_gap SET closed=1 WHERE tenant_id=? AND id=?").run(TENANT, open.id);
            ctx.db.prepare("INSERT INTO health_gap (tenant_id, id, rule_id, from_seq, to_seq, events, reason, opened_at, closed) VALUES (?,?,?,?,?,?,?,?,0)").run(TENANT, id("gap"), r.id, from, toSeq, count, reason, ts);
          }
        }
        setCursor(toSeq);
      });
    }
    if (cursor() === null) setCursor(maxSeq());
    else advance(maxSeq(), iso(Date.now()));

    const seen = new Set<string>();
    ctx.bus.on("events.ingested", (e) => {
      if (seen.has(e.id)) return;
      seen.add(e.id);
      if (seen.size > 5000) seen.clear();
      const d = e.data as { key_ref: string; count: number; max_seq: number };
      ctx.store.tx(() => {
        bump(d.key_ref, "ok", d.count);
        advance(d.max_seq, e.ts);
      });
    });

    // ---- computation
    const sinceMap = (tenant: string, scope: string) => new Map((ctx.db.prepare("SELECT subject, state, since FROM health_state WHERE tenant_id=? AND scope=?").all(tenant, scope) as { subject: string; state: string; since: string }[]).map((r) => [r.subject, r]));
    const seqFloor = () => Math.max(0, (ctx.db.prepare("SELECT MAX(seq) m FROM events").get() as { m: number | null }).m ?? 0) - 200_000;

    function sensors(tenant: string, nowMs: number, t: Thresholds): SensorRow[] {
      const keys = ctx.db.prepare("SELECT ref, label, created_at FROM api_keys WHERE role='sensor' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) ORDER BY created_at, rowid LIMIT 500").all(iso(nowMs)) as unknown as Q[];
      const since = sinceMap(tenant, "sensor");
      const floor = seqFloor();
      const c5 = iso(nowMs - 300_000), c1h = iso(nowMs - 3_600_000), c24 = iso(nowMs - DAY), m24 = iso(nowMs - DAY).slice(0, 16);
      return keys.map((k) => {
        const recent = ctx.db.prepare("SELECT received_at r, json_extract(json, '$.UtcTime') u FROM events WHERE key_id=? ORDER BY seq DESC LIMIT 500").all(k.ref) as { r: string; u: unknown }[];
        const lastSeen = recent[0]?.r ?? null;
        const gaps = arrivalGaps(recent.slice(0, 200).map((x) => x.r));
        const med = median(gaps);
        const lags: number[] = [];
        for (const x of recent) {
          if (x.r < c1h) break;
          const u = utcMs(x.u);
          if (u !== null) lags.push(Math.max(0, (Date.parse(x.r) - u) / 1000));
        }
        const count = (cut: string) => (ctx.db.prepare("SELECT COUNT(*) c FROM events WHERE key_id=? AND seq>? AND received_at>?").get(k.ref, floor, cut) as { c: number }).c;
        const e5 = count(c5), e1 = count(c1h), e24 = count(c24);
        const rej = ctx.db.prepare("SELECT COALESCE(SUM(n),0) n, COALESCE(SUM(CASE WHEN parse=1 THEN n ELSE 0 END),0) p FROM health_reject WHERE tenant_id=? AND key_ref=? AND minute>=?").get(tenant, k.ref, m24) as { n: number; p: number };
        const rejectPct = rej.n + e24 > 0 && rej.n > 0 ? (100 * rej.n) / (rej.n + e24) : rej.n + e24 > 0 ? 0 : null;
        const beat = (ctx.db.prepare("SELECT MAX(minute) m FROM sensor_beats WHERE key_ref=?").get(k.ref) as { m: string | null }).m;
        const verdict = sensorState({ nowMs, createdMs: Date.parse(k.created_at), lastSeenMs: lastSeen ? Date.parse(lastSeen) : null, medianGapS: med, lagP95S: percentile(lags, 95), rejectPct, failedStreak: streak.get(k.ref) ?? 0 }, t);
        const prev = since.get(k.ref);
        return {
          key_ref: k.ref, label: k.label, state: verdict.state, since: prev && prev.state === verdict.state ? prev.since : iso(nowMs), reason: verdict.reason,
          who_acts: verdict.state === "failed" ? "admin" : verdict.state === "silent" || verdict.state === "degraded" ? "sensor owner" : null,
          last_seen_at: lastSeen, heartbeat_at: beat ? `${beat}:00.000Z` : null, idle_s: lastSeen ? Math.max(0, Math.round((nowMs - Date.parse(lastSeen)) / 1000)) : null,
          events_5m: e5, events_1h: e1, rate_5m: e5 / 5, rate_1h: e1 / 60, median_gap_s: med, lag_p50_s: percentile(lags, 50), lag_p95_s: percentile(lags, 95),
          rejects_24h: rej.n, parse_errors_24h: rej.p, reject_pct: rejectPct,
        };
      });
    }

    function rules(tenant: string, nowMs: number, t: Thresholds): { rows: RuleRow[]; desired: Desired[] } {
      const rs = ctx.db.prepare("SELECT id, title, ring, paused, integrity FROM rules WHERE retired=0 ORDER BY created_at, rowid LIMIT 5000").all() as { id: string; title: string | null; ring: string; paused: number; integrity: string }[];
      const since = sinceMap(tenant, "rule");
      const h24 = iso(nowMs - DAY).slice(0, 13), hw = iso(nowMs - t.rule_error_window_s * 1000).slice(0, 13), c24 = iso(nowMs - DAY);
      const desired: Desired[] = [];
      const rows = rs.map((r): RuleRow => {
        const b = ctx.db.prepare("SELECT COALESCE(SUM(evals),0) e, COALESCE(SUM(errors),0) er, COALESCE(SUM(timeouts),0) t FROM rule_eval_counters WHERE rule_id=? AND hour>=?").get(r.id, h24) as { e: number; er: number; t: number };
        const w = ctx.db.prepare("SELECT COALESCE(SUM(errors+timeouts),0) n FROM rule_eval_counters WHERE rule_id=? AND hour>=?").get(r.id, hw) as { n: number };
        const hits = ctx.db.prepare("SELECT COUNT(*) c, MAX(ts) t FROM rule_hits WHERE rule_id=? AND ts>=?").get(r.id, c24) as { c: number; t: string | null };
        const last = (ctx.db.prepare("SELECT MAX(ts) t FROM rule_hits WHERE rule_id=?").get(r.id) as { t: string | null }).t;
        const g = ctx.db.prepare("SELECT COUNT(*) c, COALESCE(SUM(events),0) e FROM health_gap WHERE tenant_id=? AND rule_id=? AND closed=0").get(tenant, r.id) as { c: number; e: number };
        const v = ruleState({ quarantined: r.integrity === "mismatch", gapEvents: g.e, errorsInWindow: w.n }, t);
        if (v.kind) desired.push({ kind: v.kind, subject: r.id, reason: v.reason! });
        const prev = since.get(r.id);
        return {
          rule_id: r.id, title: r.title, ring: r.ring, paused: !!r.paused, state: v.state, since: prev && prev.state === v.state ? prev.since : iso(nowMs), reason: v.reason,
          who_acts: v.state === "failed" ? "admin" : v.state === "degraded" ? "detection engineer" : null,
          evals_24h: b.e, errors_24h: b.er, timeouts_24h: b.t, quarantined: r.integrity === "mismatch", hits_24h: hits.c, hit_rate: b.e > 0 ? hits.c / b.e : null, last_hit_at: last,
          open_gaps: g.c, gap_events: g.e,
        };
      });
      return { rows, desired };
    }

    /** Canary rules whose sensors (those that sent events since the canary began) have gone quiet. Judged like the core does: by heartbeat minute. */
    function canary(nowMs: number, t: Thresholds): Desired[] {
      const out: Desired[] = [];
      const fresh = iso(nowMs - t.canary_silent_s * 1000).slice(0, 16);
      const floor = seqFloor();
      const cs = ctx.db.prepare("SELECT id, canary_at FROM rules WHERE retired=0 AND ring='canary' AND canary_at IS NOT NULL LIMIT 500").all() as { id: string; canary_at: string }[];
      for (const r of cs) {
        const keys = ctx.db.prepare("SELECT DISTINCT key_id k FROM events WHERE seq>? AND received_at>? LIMIT 200").all(floor, r.canary_at) as { k: string }[];
        const quiet: string[] = [];
        for (const { k } of keys) {
          const beat = (ctx.db.prepare("SELECT MAX(minute) m FROM sensor_beats WHERE key_ref=?").get(k) as { m: string | null }).m;
          const ev = (ctx.db.prepare("SELECT MAX(received_at) m FROM events WHERE key_id=? AND seq>?").get(k, floor) as { m: string | null }).m;
          const last = [beat, ev?.slice(0, 16) ?? null].filter(Boolean).sort().pop() ?? null;
          if (!last || last < fresh) quiet.push(k);
        }
        if (quiet.length) out.push({ kind: "canary_sensors_silent", subject: r.id, reason: `${quiet.length} of ${keys.length} sensor${keys.length === 1 ? "" : "s"} that fed this canary ${quiet.length === 1 ? "has" : "have"} sent nothing for ${t.canary_silent_s} s.` });
      }
      return out;
    }

    // ---- evaluation and alerts
    function evaluate(nowMs = Date.now(), tenant = TENANT): { opened: number; closed: number } {
      const t = thresholds(tenant);
      advance(maxSeq(), iso(nowMs)); // catch-up: anything the bus did not deliver
      ctx.store.tx(() => {
        const snap = new Map((ctx.db.prepare("SELECT key_ref, ok, rej FROM health_interval WHERE tenant_id=?").all(tenant) as { key_ref: string; ok: number; rej: number }[]).map((r) => [r.key_ref, r]));
        const had = (ctx.db.prepare("SELECT key_ref FROM health_streak WHERE tenant_id=?").all(tenant) as { key_ref: string }[]).map((r) => r.key_ref);
        ctx.db.prepare("DELETE FROM health_interval WHERE tenant_id=?").run(tenant);
        for (const k of new Set([...snap.keys(), ...had])) {
          const c = snap.get(k);
          if (c && c.rej > 0 && c.ok === 0) {
            if (!ctx.db.prepare("UPDATE health_streak SET n = n + 1 WHERE tenant_id=? AND key_ref=?").run(tenant, k).changes) ctx.db.prepare("INSERT INTO health_streak (tenant_id, key_ref, n) VALUES (?,?,1)").run(tenant, k);
          } else ctx.db.prepare("DELETE FROM health_streak WHERE tenant_id=? AND key_ref=?").run(tenant, k);
        }
      });
      const ss = sensors(tenant, nowMs, t);
      const rr = rules(tenant, nowMs, t);
      const want: Desired[] = [...rr.desired, ...canary(nowMs, t)];
      for (const s of ss) {
        if (s.state === "silent") want.push({ kind: "sensor_silent", subject: s.key_ref, reason: s.reason ?? "silent" });
        if (s.state === "failed") want.push({ kind: "sensor_failed", subject: s.key_ref, reason: s.reason ?? "failed" });
      }
      let opened = 0, closed = 0;
      ctx.store.tx(() => {
        const put = (scope: string, subject: string, state: string, since: string) => {
          if (ctx.db.prepare("UPDATE health_state SET state=?, since=? WHERE tenant_id=? AND scope=? AND subject=?").run(state, since, tenant, scope, subject).changes) return;
          ctx.db.prepare("INSERT INTO health_state (tenant_id, scope, subject, state, since) VALUES (?,?,?,?,?)").run(tenant, scope, subject, state, since);
        };
        for (const s of ss) put("sensor", s.key_ref, s.state, s.since);
        for (const r of rr.rows) put("rule", r.rule_id, r.state, r.since);
        const open = ctx.db.prepare("SELECT id, kind, subject FROM health_alert WHERE tenant_id=? AND status='open'").all(tenant) as { id: string; kind: string; subject: string }[];
        const have = new Set(open.map((a) => `${a.kind}|${a.subject}`));
        const wanted = new Set(want.map((w) => `${w.kind}|${w.subject}`));
        for (const w of want) {
          if (have.has(`${w.kind}|${w.subject}`)) continue;
          const aid = id("hal");
          const at = iso(nowMs);
          ctx.db.prepare("INSERT INTO health_alert (tenant_id, id, kind, subject, status, detail, opened_at) VALUES (?,?,?,?,?,?,?)").run(tenant, aid, w.kind, w.subject, "open", w.reason, at);
          ctx.record("health", "health.degraded", aid, { kind: w.kind, subject: w.subject, reason: w.reason });
          ctx.facade.notify("health", "health.degraded", { alert_id: aid, kind: w.kind, subject: w.subject, reason: w.reason, opened_at: at });
          ctx.bus.emit("health.degraded", { alert_id: aid, kind: w.kind, subject: w.subject, reason: w.reason, opened_at: at });
          opened++;
        }
        for (const a of open) {
          if (wanted.has(`${a.kind}|${a.subject}`)) continue;
          const at = iso(nowMs);
          ctx.db.prepare("UPDATE health_alert SET status='closed', closed_at=? WHERE tenant_id=? AND id=?").run(at, tenant, a.id);
          ctx.record("health", "health.recovered", a.id, { kind: a.kind, subject: a.subject });
          ctx.bus.emit("health.recovered", { alert_id: a.id, kind: a.kind, subject: a.subject, closed_at: at });
          closed++;
        }
      });
      return { opened, closed };
    }

    ctx.jobs.every("evaluate", ctx.cfg.intervalS, () => { evaluate(); });

    // ---- routes
    const counts = (rows: { state: string }[]) => {
      const c = { healthy: 0, degraded: 0, silent: 0, failed: 0, new: 0 };
      for (const r of rows) if (r.state in c) c[r.state as keyof typeof c]++;
      return c;
    };

    ctx.route({
      method: "GET", url: "/v1/health/sources", role: "viewer",
      schema: {
        summary: "Health of sensors: last seen, event rate, ingest lag, rejects, state and who acts (viewer)",
        description: "One row per active sensor key. State rule: healthy unless degraded (ingest lag p95 above `lag_p95_s`, rejects above `reject_pct` of 24 h, or no event for three times its usual gap and at least 60 s), silent (no event for the longer of `silent_after_s` and ten times its usual gap), failed (every request rejected for `failed_intervals` job intervals in a row), or new (no event yet). Lag is receipt time minus the event's `UtcTime`; rejects come from the bus and are counted since this service started the feature.",
        querystring: { type: "object", additionalProperties: false, properties: { state: { type: "string", enum: ["healthy", "degraded", "silent", "failed", "new"] }, q: { type: "string", maxLength: 100 }, ...cursorQ } },
        response: { 200: { type: "object", additionalProperties: false, required: ["generated_at", "counts", "sources", "next_cursor"], properties: {
          generated_at: { type: "string" }, next_cursor: nullable("string"),
          counts: { type: "object", additionalProperties: false, required: ["healthy", "degraded", "silent", "failed", "new"], properties: { healthy: { type: "integer" }, degraded: { type: "integer" }, silent: { type: "integer" }, failed: { type: "integer" }, new: { type: "integer" } } },
          sources: { type: "array", items: sensorItem },
        } } },
      },
      handler(req) {
        const q = req.query as { state?: string; q?: string; limit?: number; cursor?: string };
        const tenant = ctx.tenant(req);
        const all = sensors(tenant, Date.now(), thresholds(tenant));
        const needle = q.q?.toLowerCase();
        const rows = all.filter((s) => (!q.state || s.state === q.state) && (!needle || s.label.toLowerCase().includes(needle) || s.key_ref.includes(needle)));
        const p = page(rows, q.limit ?? 100, q.cursor);
        return { generated_at: iso(Date.now()), counts: counts(all), sources: p.items, next_cursor: p.next_cursor };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/health/sources/:key_ref", role: "viewer",
      schema: {
        summary: "One sensor's health and its 24 h series (viewer)",
        params: { type: "object", additionalProperties: false, required: ["key_ref"], properties: { key_ref: { type: "string", minLength: 1, maxLength: 64, pattern: "^[A-Za-z0-9_.-]+$" } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["source", "series"], properties: {
          source: sensorItem,
          series: { type: "array", items: { type: "object", additionalProperties: false, required: ["hour", "events", "rejected"], properties: { hour: { type: "string" }, events: { type: "integer" }, rejected: { type: "integer" } } } },
        } } },
      },
      handler(req) {
        const { key_ref } = req.params as { key_ref: string };
        const tenant = ctx.tenant(req);
        const now = Date.now();
        const s = sensors(tenant, now, thresholds(tenant)).find((x) => x.key_ref === key_ref);
        if (!s) throw new ServiceError(404, "not_found", `No active sensor ${key_ref}. Check the ref on the Sensors page.`);
        const ev = new Map((ctx.db.prepare("SELECT substr(received_at,1,13) h, COUNT(*) c FROM events WHERE key_id=? AND seq>? AND received_at>=? GROUP BY h").all(key_ref, seqFloor(), iso(now - DAY)) as { h: string; c: number }[]).map((r) => [r.h, r.c]));
        const rj = new Map((ctx.db.prepare("SELECT substr(minute,1,13) h, SUM(n) c FROM health_reject WHERE tenant_id=? AND key_ref=? AND minute>=? GROUP BY h").all(tenant, key_ref, iso(now - DAY).slice(0, 16)) as { h: string; c: number }[]).map((r) => [r.h, r.c]));
        const series: { hour: string; events: number; rejected: number }[] = [];
        const top = now - (now % 3_600_000);
        for (let i = 23; i >= 0; i--) { const h = iso(top - i * 3_600_000).slice(0, 13); series.push({ hour: `${h}:00:00.000Z`, events: ev.get(h) ?? 0, rejected: rj.get(h) ?? 0 }); }
        return { source: s, series };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/health/rules", role: "viewer",
      schema: {
        summary: "Health of rules: evaluations, errors, timeouts, quarantine, hit rate, last hit and evaluation gaps (viewer)",
        description: "Evaluations are ingested events that arrived while the rule was live (not paused, not quarantined); the core keeps no per-rule counter. Errors and timeouts are `rule_eval_error` bus events. A gap is a run of events that arrived while a live-ring rule was paused or quarantined.",
        querystring: { type: "object", additionalProperties: false, properties: { state: { type: "string", enum: ["healthy", "degraded", "failed"] }, ring: { type: "string", enum: ["shadow", "canary", "enforce"] }, q: { type: "string", maxLength: 100 }, ...cursorQ } },
        response: { 200: { type: "object", additionalProperties: false, required: ["generated_at", "counts", "rules", "next_cursor"], properties: {
          generated_at: { type: "string" }, next_cursor: nullable("string"),
          counts: { type: "object", additionalProperties: false, required: ["healthy", "degraded", "failed"], properties: { healthy: { type: "integer" }, degraded: { type: "integer" }, failed: { type: "integer" } } },
          rules: { type: "array", items: ruleItem },
        } } },
      },
      handler(req) {
        const q = req.query as { state?: string; ring?: string; q?: string; limit?: number; cursor?: string };
        const tenant = ctx.tenant(req);
        const all = rules(tenant, Date.now(), thresholds(tenant)).rows;
        const needle = q.q?.toLowerCase();
        const rows = all.filter((r) => (!q.state || r.state === q.state) && (!q.ring || r.ring === q.ring) && (!needle || r.rule_id.includes(needle) || (r.title ?? "").toLowerCase().includes(needle)));
        const p = page(rows, q.limit ?? 100, q.cursor);
        const c = counts(all);
        return { generated_at: iso(Date.now()), counts: { healthy: c.healthy, degraded: c.degraded, failed: c.failed }, rules: p.items, next_cursor: p.next_cursor };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/health/rules/:id", role: "viewer",
      schema: {
        summary: "One rule's health: hourly evaluations and errors, and its evaluation gaps (viewer)",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", minLength: 1, maxLength: 64, pattern: "^[A-Za-z0-9_.-]+$" } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["rule", "hourly", "gaps"], properties: {
          rule: ruleItem,
          hourly: { type: "array", items: { type: "object", additionalProperties: false, required: ["hour", "evals", "errors", "timeouts"], properties: { hour: { type: "string" }, evals: { type: "integer" }, errors: { type: "integer" }, timeouts: { type: "integer" } } } },
          gaps: { type: "array", items: gapItem },
        } } },
      },
      handler(req) {
        const { id: rid } = req.params as { id: string };
        const tenant = ctx.tenant(req);
        const now = Date.now();
        const r = rules(tenant, now, thresholds(tenant)).rows.find((x) => x.rule_id === rid);
        if (!r) throw new ServiceError(404, "not_found", `No live rule ${rid}. Retired rules are not monitored. Check the id on the Detections page.`);
        const hourly = (ctx.db.prepare("SELECT hour, evals, errors, timeouts FROM rule_eval_counters WHERE rule_id=? AND hour>=? ORDER BY hour").all(rid, iso(now - DAY).slice(0, 13)) as { hour: string; evals: number; errors: number; timeouts: number }[]).map((h) => ({ ...h, hour: `${h.hour}:00:00.000Z` }));
        const gaps = (ctx.db.prepare("SELECT id, from_seq, to_seq, events, reason, opened_at, closed, rerun_hits, rerun_at FROM health_gap WHERE tenant_id=? AND rule_id=? ORDER BY opened_at DESC LIMIT 100").all(tenant, rid) as { id: string; from_seq: number; to_seq: number; events: number; reason: string; opened_at: string; closed: number; rerun_hits: number | null; rerun_at: string | null }[]).map((g) => ({ ...g, closed: !!g.closed }));
        return { rule: r, hourly, gaps };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/health/rules/:id/rerun-gap", role: "analyst",
      schema: {
        summary: "Re-run a rule over one of its evaluation gaps (analyst)",
        description: "Scans the stored events of the given `events.seq` range with the rule, exactly as a retrohunt does, and records the hit count on the gap. Nothing is persisted as a hit and no alert is raised. The range must lie inside a gap this feature recorded for the rule.",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", minLength: 1, maxLength: 64, pattern: "^[A-Za-z0-9_.-]+$" } } },
        body: { type: "object", additionalProperties: false, required: ["from_seq", "to_seq"], properties: { from_seq: { type: "integer", minimum: 1 }, to_seq: { type: "integer", minimum: 1 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["rule_id", "from_seq", "to_seq", "events_scanned", "hits"], properties: { rule_id: { type: "string" }, from_seq: { type: "integer" }, to_seq: { type: "integer" }, events_scanned: { type: "integer" }, hits: { type: "integer" } } } },
      },
      async handler(req) {
        const { id: rid } = req.params as { id: string };
        const b = req.body as { from_seq: number; to_seq: number };
        const tenant = ctx.tenant(req);
        const p = ctx.principal(req);
        if (b.to_seq < b.from_seq) throw new ServiceError(400, "rejected", "Rejected. to_seq is before from_seq.");
        const cover = ctx.db.prepare("SELECT id FROM health_gap WHERE tenant_id=? AND rule_id=? AND from_seq<=? AND to_seq>=?").all(tenant, rid, b.from_seq, b.to_seq) as { id: string }[];
        if (!cover.length) throw new ServiceError(400, "not_a_gap", `Rejected. ${b.from_seq} to ${b.to_seq} is not inside a recorded evaluation gap of ${rid}. Read the gaps at GET /v1/health/rules/${rid}.`);
        const r = await ctx.facade.scanRule(rid, { fromSeq: b.from_seq, toSeq: b.to_seq });
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE health_gap SET rerun_hits=?, rerun_at=? WHERE tenant_id=? AND id=?").run(r.hits, iso(Date.now()), tenant, cover[0]!.id);
          ctx.record(p, "health.gap_rerun", rid, { from_seq: b.from_seq, to_seq: b.to_seq, events_scanned: r.events_scanned, hits: r.hits, gap: cover[0]!.id });
        });
        return { rule_id: rid, from_seq: b.from_seq, to_seq: b.to_seq, events_scanned: r.events_scanned, hits: r.hits };
      },
    });

    const thresholdBody = { type: "object", additionalProperties: false, required: ["thresholds", "defaults", "limits"], properties: {
      thresholds: { type: "object", additionalProperties: false, properties: thresholdProps },
      defaults: { type: "object", additionalProperties: false, properties: thresholdProps },
      limits: { type: "object", additionalProperties: false, properties: Object.fromEntries(Object.keys(THRESHOLD_LIMITS).map((k) => [k, { type: "object", additionalProperties: false, properties: { min: { type: "integer" }, max: { type: "integer" }, unit: { type: "string" }, says: { type: "string" } } }])) },
    } } as const;
    const limits = () => Object.fromEntries(Object.entries(THRESHOLD_LIMITS));

    ctx.route({
      method: "GET", url: "/v1/health/thresholds", role: "viewer",
      schema: { summary: "The limits that decide when health degrades, with their defaults (viewer)", response: { 200: thresholdBody } },
      handler(req) { return { thresholds: thresholds(ctx.tenant(req)), defaults, limits: limits() }; },
    });

    ctx.route({
      method: "PUT", url: "/v1/health/thresholds", role: "admin",
      schema: {
        summary: "Change one or more thresholds (admin)",
        description: "Each key is an integer inside its stated limits; an unknown key or an out-of-range value is refused and nothing changes. The change is recorded in the ledger.",
        body: { type: "object", additionalProperties: false, minProperties: 1, properties: thresholdProps },
        response: { 200: thresholdBody },
      },
      handler(req) {
        const body = req.body as Partial<Thresholds>;
        const tenant = ctx.tenant(req);
        const p = ctx.principal(req);
        const before = thresholds(tenant);
        const changed: Record<string, { from: number; to: number }> = {};
        for (const [k, v] of Object.entries(body)) if (before[k as keyof Thresholds] !== v) changed[k] = { from: before[k as keyof Thresholds], to: v as number };
        if (!Object.keys(changed).length) return { thresholds: before, defaults, limits: limits() };
        ctx.store.tx(() => {
          for (const [k, c] of Object.entries(changed)) {
            if (!ctx.db.prepare("UPDATE health_threshold SET value=? WHERE tenant_id=? AND key=?").run(c.to, tenant, k).changes) ctx.db.prepare("INSERT INTO health_threshold (tenant_id, key, value) VALUES (?,?,?)").run(tenant, k, c.to);
          }
          ctx.record(p, "health.thresholds_changed", "health", { changed });
        });
        return { thresholds: thresholds(tenant), defaults, limits: limits() };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/health/alerts", role: "viewer",
      schema: {
        summary: "Health alerts, newest first (viewer)",
        description: "One alert per episode: opened when a sensor goes silent or fails, a rule is erroring, quarantined or has an evaluation gap, or a canary's sensors go quiet; closed when the condition clears. These are not security alerts.",
        querystring: { type: "object", additionalProperties: false, properties: { status: { type: "string", enum: ["open", "closed", "all"], default: "open" }, kind: { type: "string", enum: [...KINDS] }, ...cursorQ } },
        response: { 200: { type: "object", additionalProperties: false, required: ["open", "alerts", "next_cursor"], properties: { open: { type: "integer" }, alerts: { type: "array", items: alertItem }, next_cursor: nullable("string") } } },
      },
      handler(req) {
        const q = req.query as { status?: string; kind?: string; limit?: number; cursor?: string };
        const tenant = ctx.tenant(req);
        const st = q.status ?? "open";
        const where = ["tenant_id=?"], args: string[] = [tenant];
        if (st !== "all") { where.push("status=?"); args.push(st); }
        if (q.kind) { where.push("kind=?"); args.push(q.kind); }
        const rows = (ctx.db.prepare(`SELECT id, kind, subject, status, detail reason, opened_at, closed_at, acked_by, acked_at FROM health_alert WHERE ${where.join(" AND ")} ORDER BY opened_at DESC, rowid DESC LIMIT 2000`).all(...args)) as unknown as Record<string, unknown>[];
        const p = page(rows, q.limit ?? 100, q.cursor);
        const open = (ctx.db.prepare("SELECT COUNT(*) c FROM health_alert WHERE tenant_id=? AND status='open'").get(tenant) as { c: number }).c;
        return { open, alerts: p.items, next_cursor: p.next_cursor };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/health/alerts/:id/ack", role: "analyst",
      schema: {
        summary: "Acknowledge a health alert (analyst)",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", minLength: 1, maxLength: 40, pattern: "^[A-Za-z0-9_.-]+$" } } },
        response: { 200: alertItem },
      },
      handler(req) {
        const { id: aid } = req.params as { id: string };
        const tenant = ctx.tenant(req);
        const p = ctx.principal(req);
        const a = ctx.db.prepare("SELECT acked_by FROM health_alert WHERE tenant_id=? AND id=?").get(tenant, aid) as { acked_by: string | null } | undefined;
        if (!a) throw new ServiceError(404, "not_found", `No health alert ${aid}. List them at GET /v1/health/alerts.`);
        if (a.acked_by) throw new ServiceError(409, "already_acked", `Not changed. ${aid} was already acknowledged by ${a.acked_by}.`);
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE health_alert SET acked_by=?, acked_at=? WHERE tenant_id=? AND id=?").run(p.label, iso(Date.now()), tenant, aid);
          ctx.record(p, "health.acked", aid, {});
        });
        return ctx.db.prepare("SELECT id, kind, subject, status, detail reason, opened_at, closed_at, acked_by, acked_at FROM health_alert WHERE tenant_id=? AND id=?").get(tenant, aid) as never;
      },
    });

    evaluators.set(ctx, evaluate);
  },
  api(ctx) {
    return { evaluate: (nowMs?: number) => evaluators.get(ctx)?.(nowMs) ?? { opened: 0, closed: 0 } };
  },
});

const evaluators = new WeakMap<object, (nowMs?: number, tenant?: string) => { opened: number; closed: number }>();
