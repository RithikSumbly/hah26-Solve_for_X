import type { FastifyInstance } from "fastify";
import type { Config } from "./config.ts";
import type { Db } from "./db.ts";
import { roleAtLeast, type Role } from "./auth.ts";
import { describeDefinition } from "./canary.ts";
import { ServiceError, type Service } from "./service.ts";

/**
 * Read-only endpoints for the enterprise console. Viewer and above. Every number is computed from the
 * database at request time. Nothing here returns key ids, hashes, salts, tokens, signatures or secrets:
 * keys are named only by their label and opaque `ref` (the same name audit data uses).
 *
 * Bounds: counts run on indexed columns (GROUP BY over an index, no row reads); anything that has to
 * read rows (timings, hosts) reads at most a fixed number of the newest rows and says how many it read.
 */

const obj = { type: "object", additionalProperties: true } as const;
const okObj = { 200: { description: "OK", ...obj } } as const;

/** Rules read for the incident-to-shadow timings (newest first). */
export const TIMING_SAMPLE = 1000;
/** Sensor keys listed, newest events read per key for hosts, and hosts listed per key. */
export const SENSOR_LIMIT = 500;
export const HOST_WINDOW = 5000;
export const HOSTS_LISTED = 200;
/** Time-series window sizes in buckets. */
export const TS = { minute: { def: 60, max: 1440 }, hour: { def: 24, max: 720 } } as const;

/** Nearest-rank percentile over a sorted array. */
export function percentile(sorted: number[], p: number): number | null {
  if (!sorted.length) return null;
  const rank = Math.max(1, Math.ceil((p / 100) * sorted.length));
  return sorted[Math.min(sorted.length, rank) - 1]!;
}

export interface DashboardDeps { db: Db; svc: Service; cfg: Config }

export function registerDashboard(app: FastifyInstance, d: DashboardDeps): void {
  const { db, svc } = d;
  const viewer = { config: { role: "viewer" as Role } };
  const group = (sql: string, ...args: (string | number)[]) =>
    Object.fromEntries((db.prepare(sql).all(...args) as { k: string | null; c: number }[]).map((r) => [r.k ?? "unknown", r.c]));
  const sum = (o: Record<string, number>) => Object.values(o).reduce((a, b) => a + b, 0);

  app.get("/v1/stats/summary", {
    ...viewer,
    schema: {
      tags: ["dashboard"], summary: "Counts for the overview dashboard, computed from the database (viewer)",
      description: `Events by disposition, responses by status, rules by ring, pending approvals, held rules, findings by kind, ledger size and chain status, and the median and p90 seconds from incident (response opened) to shadow rule (rule created), over the newest ${TIMING_SAMPLE} rules.`,
      response: okObj,
    },
  }, async () => {
    const now = new Date().toISOString();
    const events = group("SELECT disposition k, COUNT(*) c FROM events GROUP BY disposition");
    const responses = group("SELECT status k, COUNT(*) c FROM responses GROUP BY status");
    const live = group("SELECT ring k, COUNT(*) c FROM rules WHERE retired=0 GROUP BY ring");
    const ruleFlags = db.prepare("SELECT COUNT(*) total, COALESCE(SUM(retired),0) retired, COALESCE(SUM(CASE WHEN retired=0 AND paused=1 THEN 1 ELSE 0 END),0) paused, COALESCE(SUM(CASE WHEN retired=0 AND pinned=1 THEN 1 ELSE 0 END),0) pinned FROM rules").get() as { total: number; retired: number; paused: number; pinned: number };
    // Held: a live rule whose stored state is not trusted (integrity not ok), or every live rule while the migration record is not trusted.
    const migrationProblem = svc.ledger?.migrationProblem ?? null;
    const heldIntegrity = migrationProblem
      ? sum(live)
      : (db.prepare("SELECT COUNT(*) c FROM rules WHERE retired=0 AND integrity<>'ok'").get() as { c: number }).c;
    const pending = (db.prepare("SELECT COUNT(*) c FROM approvals WHERE status='issued' AND expires_at>?").get(now) as { c: number }).c;
    const findings = group("SELECT kind k, COUNT(*) c FROM findings GROUP BY kind");

    const rows = db.prepare(
      "SELECT r.created_at rule_at, s.created_at incident_at FROM rules r JOIN responses s ON s.id=r.response_id ORDER BY r.created_at DESC, r.rowid DESC LIMIT ?",
    ).all(TIMING_SAMPLE) as { rule_at: string; incident_at: string }[];
    const secs = rows
      .map((r) => (Date.parse(r.rule_at) - Date.parse(r.incident_at)) / 1000)
      .filter((x) => Number.isFinite(x) && x >= 0)
      .sort((a, b) => a - b);
    // Incident to enforce: for each rule that ever reached enforce, the first move into enforce minus the incident's open time.
    const enfRows = db.prepare(
      "SELECT MIN(h.ts) enforce_at, s.created_at incident_at FROM ring_history h JOIN rules r ON r.id=h.rule_id JOIN responses s ON s.id=r.response_id WHERE h.to_ring='enforce' AND h.action='promote' GROUP BY h.rule_id ORDER BY MIN(h.ts) DESC LIMIT ?",
    ).all(TIMING_SAMPLE) as { enforce_at: string; incident_at: string }[];
    const enfSecs = enfRows
      .map((r) => (Date.parse(r.enforce_at) - Date.parse(r.incident_at)) / 1000)
      .filter((x) => Number.isFinite(x) && x >= 0)
      .sort((a, b) => a - b);
    const round = (x: number | null) => (x === null ? null : Math.round(x * 1000) / 1000);

    const l = svc.ledger;
    return {
      generated_at: now,
      events: { total: sum(events), by_disposition: events },
      responses: { total: sum(responses), by_status: responses },
      rules: { total: ruleFlags.total, live: sum(live), by_ring: live, retired: ruleFlags.retired, paused: ruleFlags.paused, pinned: ruleFlags.pinned },
      approvals: { pending },
      held: {
        rules: heldIntegrity,
        promotions_held: !!svc.chainProblem,
        reason: svc.chainProblem ? `the audit ledger chain does not verify: ${svc.chainProblem.reason}` : migrationProblem ? `migration record not trusted: ${migrationProblem}` : null,
      },
      findings: { total: sum(findings), by_kind: findings },
      ledger: l
        ? {
          entries: l.size,
          unsigned_entries: svc.ledgerUnsigned.length,
          chain: { ok: !svc.chainProblem, reason: svc.chainProblem?.reason ?? null, first_bad: svc.chainProblem?.first_bad ?? null, checked_at: svc.chainCheckedAt },
        }
        : null,
      incident_to_enforce_s: { median: round(percentile(enfSecs, 50)), p90: round(percentile(enfSecs, 90)), n: enfSecs.length, sample_limit: TIMING_SAMPLE },
      incident_to_shadow_s: { median: round(percentile(secs, 50)), p90: round(percentile(secs, 90)), n: secs.length, sample_limit: TIMING_SAMPLE },
    };
  });

  app.get("/v1/people", {
    ...viewer,
    schema: {
      tags: ["dashboard"], summary: "People with their role, key count, created and last-used times (viewer; no key material)",
      description: "One entry per person identity (sensor keys are machines and are listed at /v1/sensors). `role` is the role of the person's active key, or of their newest key when none is active. Keys are named only by label and opaque ref. `last_used_at` is recorded at most once a minute per key.",
      response: okObj,
    },
  }, async () => {
    const now = new Date().toISOString();
    const keys = db.prepare(
      "SELECT person, role, label, ref, created_at, revoked_at, expires_at, last_used_at FROM api_keys WHERE role<>'sensor' AND person IS NOT NULL ORDER BY person, created_at, rowid LIMIT 5000",
    ).all() as { person: string; role: string; label: string; ref: string; created_at: string; revoked_at: string | null; expires_at: string | null; last_used_at: string | null }[];
    const people = new Map<string, { person: string; role: string; active: boolean; active_key: { label: string; ref: string; expires_at: string | null } | null; key_count: number; active_key_count: number; created_at: string; last_used_at: string | null }>();
    for (const k of keys) {
      const isActive = !k.revoked_at && !(k.expires_at && k.expires_at <= now);
      let p = people.get(k.person);
      if (!p) {
        p = { person: k.person, role: k.role, active: false, active_key: null, key_count: 0, active_key_count: 0, created_at: k.created_at, last_used_at: null };
        people.set(k.person, p);
      }
      p.key_count++;
      if (!p.active) p.role = k.role; // newest key's role until an active key is seen
      if (isActive) {
        p.active = true;
        p.active_key_count++;
        p.role = k.role;
        p.active_key = { label: k.label, ref: k.ref, expires_at: k.expires_at };
      }
      if (k.created_at < p.created_at) p.created_at = k.created_at;
      if (k.last_used_at && (!p.last_used_at || k.last_used_at > p.last_used_at)) p.last_used_at = k.last_used_at;
    }
    const list = [...people.values()].sort((a, b) => a.person.localeCompare(b.person));
    const byRole: Record<string, number> = {};
    for (const p of list) if (p.active) byRole[p.role] = (byRole[p.role] ?? 0) + 1;
    return { generated_at: now, total: list.length, active: list.filter((p) => p.active).length, by_role: byRole, people: list };
  });

  app.get("/v1/sensors", {
    ...viewer,
    schema: {
      tags: ["dashboard"], summary: "Sensor keys with label, hosts seen, events ingested and last seen (viewer; no key material)",
      description: `One entry per sensor key, newest first (at most ${SENSOR_LIMIT}). \`events_ingested\` counts every stored event from the key (index-only). \`hosts\` groups the key's newest ${HOST_WINDOW} events by their Computer field (\`hosts_window_events\` says how many were read). \`last_seen_at\` is the newest event's receipt time; \`last_used_at\` is the last authenticated request (recorded at most once a minute).`,
      response: okObj,
    },
  }, async () => {
    const now = new Date().toISOString();
    const keys = db.prepare("SELECT ref, label, created_at, revoked_at, expires_at, last_used_at FROM api_keys WHERE role='sensor' ORDER BY created_at DESC, rowid DESC LIMIT ?").all(SENSOR_LIMIT) as { ref: string; label: string; created_at: string; revoked_at: string | null; expires_at: string | null; last_used_at: string | null }[];
    const countQ = db.prepare("SELECT COUNT(*) c FROM events WHERE key_id=?");
    const lastQ = db.prepare("SELECT received_at t FROM events WHERE key_id=? ORDER BY seq DESC LIMIT 1");
    const hostsQ = db.prepare(
      `SELECT lower(trim(COALESCE(json_extract(json, '$.Computer'), ''))) h, COUNT(*) c, MAX(received_at) t FROM (SELECT json, received_at FROM events WHERE key_id=? ORDER BY seq DESC LIMIT ?) GROUP BY h ORDER BY c DESC, h LIMIT ?`,
    );
    const sensors = keys.map((k) => {
      // events.key_id holds the key's opaque ref (never the key id).
      const hosts = (hostsQ.all(k.ref, HOST_WINDOW, HOSTS_LISTED) as { h: string; c: number; t: string }[]).map((r) => ({ host: r.h || null, events: r.c, last_seen_at: r.t }));
      const ingested = (countQ.get(k.ref) as { c: number }).c;
      return {
        label: k.label, ref: k.ref, active: !k.revoked_at && !(k.expires_at && k.expires_at <= now),
        created_at: k.created_at, revoked_at: k.revoked_at, expires_at: k.expires_at,
        events_ingested: ingested,
        last_seen_at: (lastQ.get(k.ref) as { t: string } | undefined)?.t ?? null,
        last_used_at: k.last_used_at,
        hosts_seen: hosts.length, hosts, hosts_window_events: Math.min(ingested, HOST_WINDOW),
      };
    });
    return { generated_at: now, total: sensors.length, active: sensors.filter((s) => s.active).length, sensors };
  });

  app.get("/v1/stats/timeseries", {
    ...viewer,
    schema: {
      tags: ["dashboard"], summary: "Events by disposition per minute or hour over a window ending now (viewer)",
      description: `\`bucket\` is minute or hour (UTC). \`buckets\` is how many, ending with the current one: minute default ${TS.minute.def} (max ${TS.minute.max}), hour default ${TS.hour.def} (max ${TS.hour.max}). Empty buckets are returned with zero counts. Reads the covering index on (received_at, disposition) for the window only.`,
      querystring: { type: "object", additionalProperties: false, properties: { bucket: { type: "string", enum: ["minute", "hour"], default: "minute" }, buckets: { type: "integer", minimum: 1, maximum: Math.max(TS.hour.max, TS.minute.max) } } },
      response: okObj,
    },
  }, async (req) => {
    const q = req.query as { bucket?: "minute" | "hour"; buckets?: number };
    const bucket = q.bucket ?? "minute";
    const spec = TS[bucket];
    if (q.buckets !== undefined && q.buckets > spec.max) throw new ServiceError(400, "rejected", `Rejected. At most ${spec.max} ${bucket} buckets.`);
    const n = q.buckets ?? spec.def;
    const step = bucket === "minute" ? 60_000 : 3_600_000;
    const nowMs = Date.now();
    const last = Math.floor(nowMs / step) * step;
    const first = last - (n - 1) * step;
    const fromIso = new Date(first).toISOString();
    const len = bucket === "minute" ? 16 : 13; // "YYYY-MM-DDTHH:MM" or "YYYY-MM-DDTHH"
    const rows = db.prepare(
      `SELECT substr(received_at, 1, ${len}) b, disposition d, COUNT(*) c FROM events WHERE received_at >= ? GROUP BY b, d`,
    ).all(fromIso) as { b: string; d: string; c: number }[];
    const at = new Map<string, Record<string, number>>();
    const dispositions = new Set<string>();
    const totals: Record<string, number> = {};
    for (const r of rows) {
      const m = at.get(r.b) ?? {};
      m[r.d] = (m[r.d] ?? 0) + r.c;
      at.set(r.b, m);
      dispositions.add(r.d);
      totals[r.d] = (totals[r.d] ?? 0) + r.c;
    }
    const out = [];
    for (let t = first; t <= last; t += step) {
      const iso = new Date(t).toISOString();
      const by = at.get(iso.slice(0, len)) ?? {};
      out.push({ start: iso, total: sum(by), by_disposition: by });
    }
    return {
      generated_at: new Date(nowMs).toISOString(), bucket, from: fromIso, to: new Date(last + step).toISOString(),
      dispositions: [...dispositions].sort(), totals: { total: sum(totals), by_disposition: totals }, buckets: out,
    };
  });

  app.get("/v1/settings", {
    ...viewer,
    schema: {
      tags: ["dashboard"], summary: "Effective non-secret configuration: gate thresholds, shadow evidence, canary, approvals, budgets, limits (viewer)",
      description: "Read from the running configuration and the loaded engine. Never includes secrets, key files, the database path, the webhook URL or secret. Canary host names are shown to admin keys only (others get the count), as in GET /v1/status.",
      response: okObj,
    },
  }, async (req) => {
    const admin = roleAtLeast((req as { principal?: { role: Role } }).principal!.role, "admin");
    const c = d.cfg;
    const gate = (svc.engine as unknown as Record<string, unknown> | null)?.DEFAULT_GATE;
    const def = svc.deploymentCanary;
    return {
      generated_at: new Date().toISOString(),
      gate: gate && typeof gate === "object" ? { source: "engine DEFAULT_GATE", ...(gate as Record<string, unknown>) } : null,
      shadow_evidence: { enabled: c.shadowMinEvents > 0, min_events: c.shadowMinEvents, max_false_positive_hits: c.shadowMaxHits, min_span_s: c.shadowMinSpanS, min_hosts: c.shadowMinHosts },
      canary: {
        dwell_s: c.canaryDwellS, percent: c.canaryPercent,
        ...(admin ? { hosts: [...c.canaryHosts] } : { hosts_count: c.canaryHosts.length }),
        group: def ? { sha256: def.sha256, description: describeDefinition(def) } : null,
      },
      approvals: { ttl_s: c.approvalTtlS, ticket_pattern: c.ticketPattern, min_reason_chars: c.minReasonChars },
      budgets: { event_ms: c.eventBudgetMs, request_ms: c.requestBudgetMs, response_ms: c.responseBudgetMs, response_attempts: c.maxResponseAttempts, analysis_reserve_ms_per_event: c.analysisReserveMsPerEvent },
      dedup: { window_s: c.dedupWindowS, reject_window_s: c.dedupRejectWindowS },
      ingest: { body_limit_bytes: c.bodyLimit, max_events_per_request: c.maxEventsPerRequest, max_incident_events: c.maxIncidentEvents, max_field_chars: c.maxFieldChars },
      limits: {
        requests_per_minute_per_key: c.rateLimitPerMinute, public_requests_per_minute: c.publicRateLimitPerMinute, events_per_minute_per_key: c.eventsPerMinutePerKey,
        analysis_ms_per_minute_per_key: c.analysisMsPerMinutePerKey, bytes_per_minute_per_key: c.bytesPerMinutePerKey, max_inflight_per_key: c.maxInflightPerKey,
        max_pending_events: c.maxPendingEvents, max_pending_events_per_key: c.maxPendingEventsPerKey, max_queued_responses: c.maxQueuedResponses,
        max_queued_responses_per_key: c.maxQueuedResponsesPerKey, max_requeued_per_key: c.maxRequeuedPerKey, deferred_alarm_s: c.deferredAlarmS,
        auth_fails_per_minute_per_ip: c.authFailPerMinutePerIp, auth_fails_per_minute_per_key: c.authFailPerMinutePerKey,
      },
      workers: { analysis: c.analysisWorkers, analysis_spare: c.analysisSpare, responses: c.maxConcurrentResponses },
      streams: { per_key: c.maxStreamsPerKey, total: c.maxStreamsTotal, max_seconds: c.streamMaxSeconds },
      storage: { max_bytes: c.maxDbBytes || null, retention_days: c.retentionDays || null },
      ledger: { verify_every_s: c.ledgerVerifyS, checkpoint_every: c.checkpointEvery, signed_head: !!c.ledgerHeadFile, migration_override: c.migrationOverride, break_accepted_at: c.ledgerBreakAccept >= 0 ? c.ledgerBreakAccept : null },
      webhook: { enabled: !!c.webhookUrl, concurrency: c.webhookConcurrency, max_attempts: c.webhookMaxAttempts, max_pending: c.webhookMaxPending },
      tls: { enabled: !!(c.tlsCertFile && c.tlsKeyFile), trust_proxy_entries: c.trustProxy.length },
    };
  });
}

/**
 * Records when a key was last used, at most once a minute per key (no write per request).
 * Keyed by the opaque ref; the key id never leaves auth.
 */
export class LastUsed {
  private seen = new Map<string, number>();
  private readonly db: Db;
  private readonly everyMs: number;
  constructor(db: Db, everyMs = 60_000) {
    this.db = db;
    this.everyMs = everyMs;
  }
  touch(ref: string): void {
    const now = Date.now();
    const last = this.seen.get(ref);
    if (last !== undefined && now - last < this.everyMs) return;
    if (this.seen.size > 10_000) this.seen.clear();
    this.seen.set(ref, now);
    try {
      this.db.prepare("UPDATE api_keys SET last_used_at=? WHERE ref=?").run(new Date(now).toISOString(), ref);
    } catch {
      /* best effort: a busy database never fails a request over a timestamp */
    }
  }
}
