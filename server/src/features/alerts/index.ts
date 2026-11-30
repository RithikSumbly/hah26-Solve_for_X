/**
 * F2, the alert queue. Rule hits (read from the core's `rule_hits` by a cursor of our own, so none is lost when the process dies
 * between a commit and a bus delivery) become alerts, grouped and deduplicated by rule, host and a time window. Severity comes
 * is the rule's own Sigma level (or a library override), urgency is severity moved by the host's criticality, evidence comes from the
 * rule's certificate; priority is the documented sum in lib.ts. Every state change is a
 * ledger entry in the same transaction. Suppressions are saved only after an impact preview computed through the facade.
 */
import { ServiceError, defineFeature, type FeatureContext, type Principal } from "../runtime.ts";
import {
  ALLOWED_NEXT, BAND_VALUE, CERT_CAP, DEFAULT_SLA, GLOB_RE, LEGACY_BASIS, MAX_SAMPLE, MODEL_CHANGE_DATE, NO_CERTIFICATE_CONFIDENCE, OPEN_STATUSES, SEVERITIES, STATUSES, VERDICTS, WEIGHTS, RING_WEIGHT,
  canonScope, conditionsMatch, confidenceOf, criticalityOf, eventField, globMatch, levelOfYaml, likeOf, newId, priorityOf, scopeMatchesKey, severityFromRule, sha256, slaState, urgencyOf,
  type Condition, type Confidence, type Scope, type Severity, type SeverityOverride, type Status,
} from "./lib.ts";
import { alertItem, countsSchema, idParams, nstr, obj, previewResult, scopeSchema, slaConfig, suppressionItem } from "./schemas.ts";

const PREVIEW_TTL_MS = 10 * 60_000;
const MAX_SCOPE_ALERTS = 5000;
const iso = (ms: number) => new Date(ms).toISOString();
const nowIso = () => new Date().toISOString();

interface AlertRow {
  tenant_id: string; id: string; kind: "alert" | "signal"; dedup_key: string; rule_id: string; host: string; ring: string; source: string; status: Status;
  verdict: string | null; assignee: string | null; severity: Severity; urgency: Severity; severity_basis: string; urgency_basis: string; priority: number; confidence: number; criticality: number; hit_count: number;
  first_seen: string; last_seen: string; created_at: string; updated_at: string; first_touch_at: string | null; first_touch_due: string; resolve_due: string;
  resolved_at: string | null; sla_breached_at: string | null; response_id: string | null; recurrence_of: string | null; suppression_id: string | null;
  rule_title?: string | null; rule_ring?: string | null;
}
interface SuppRow { id: string; name: string; scope: string; reason: string; expires_at: string; created_by: string; created_at: string; deleted_at: string | null; expired_at: string | null }
/** What the alert model needs to know about a rule, read once per batch. */
interface RuleInfo { conf: Confidence; severity: Severity; severity_basis: string }
interface HitGroup { rule_id: string; ring: string; host: string; ids: string[]; count: number; firstTs: string; lastTs: string; source: string }
type Ctx = FeatureContext<{ windowMinutes: number; shadowAsSignals: boolean }>;

const actorName = (p: Principal) => p.person ?? p.label;
const refuse = (status: number, code: string, message: string) => new ServiceError(status, code, message);

function make(ctx: Ctx) {
  const db = ctx.db;
  const T = ctx.tenantId; // jobs and the hit cursor use the instance's tenant, the one the routes read
  const getState = (k: string): string | null => (db.prepare("SELECT v FROM alerts_state WHERE tenant_id=? AND k=?").get(T, k) as { v: string } | undefined)?.v ?? null;
  const setState = (k: string, v: string) => { db.prepare("INSERT OR REPLACE INTO alerts_state (tenant_id, k, v) VALUES (?,?,?)").run(T, k, v); };

  const slaTable = (tenant: string): Record<Severity, { first_touch_min: number; resolve_min: number }> => {
    const out = structuredClone(DEFAULT_SLA);
    for (const r of db.prepare("SELECT severity, first_touch_min, resolve_min FROM alerts_sla WHERE tenant_id=?").all(tenant) as { severity: Severity; first_touch_min: number; resolve_min: number }[]) {
      if (out[r.severity]) out[r.severity] = { first_touch_min: r.first_touch_min, resolve_min: r.resolve_min };
    }
    return out;
  };
  const assetTable = (tenant: string) => db.prepare("SELECT glob, level FROM alerts_asset WHERE tenant_id=? ORDER BY glob").all(tenant) as { glob: string; level: number }[];

  const history = (tenant: string, alertId: string, actor: string, field: string, from: string | null, to: string | null, ts = nowIso()) => {
    db.prepare("INSERT INTO alerts_history (tenant_id, id, alert_id, ts, actor, field, from_value, to_value) VALUES (?,?,?,?,?,?,?,?)").run(tenant, newId("ah"), alertId, ts, actor, field, from, to);
  };

  /** The library's per-rule severity override, read softly: without the library feature the rule's own level applies. */
  function overrideOf(tenant: string, ruleId: string): SeverityOverride | null {
    try { return ctx.features.get<{ severityOverride(t: string, id: string): SeverityOverride | null }>("library")?.severityOverride(tenant, ruleId) ?? null; } catch { return null; }
  }
  function ruleInfo(tenant: string, ruleId: string, cache: Map<string, RuleInfo>): RuleInfo {
    const hit = cache.get(ruleId);
    if (hit) return hit;
    let conf: Confidence;
    let level: string | null = null;
    try {
      const v = ctx.facade.ruleView(ruleId) as { certificate?: unknown; certificate_verified?: boolean };
      conf = confidenceOf(v.certificate, v.certificate_verified === true);
      level = levelOfYaml((db.prepare("SELECT yaml FROM rules WHERE id=?").get(ruleId) as { yaml: string } | undefined)?.yaml);
    } catch { conf = { ...confidenceOf(null, false), basis: "the rule could not be read" }; }
    const sv = severityFromRule(level, overrideOf(tenant, ruleId));
    const info: RuleInfo = { conf, severity: sv.severity, severity_basis: sv.basis };
    cache.set(ruleId, info);
    return info;
  }

  /** The people an alert may be assigned to: active, not automation, analyst or above. */
  function assignable(tenant: string): { person: string; display: string; role: string }[] | null {
    try {
      return db.prepare("SELECT person, display, role FROM identity_people WHERE tenant_id=? AND status='active' AND automation=0 AND role IN ('analyst','approver','admin') ORDER BY person").all(tenant) as { person: string; display: string; role: string }[];
    } catch { return null; }
  }
  function checkAssignee(tenant: string, who: string, p: Principal | null): void {
    const list = assignable(tenant);
    if (list && list.some((x) => x.person === who)) return;
    if (!list && p && who === actorName(p)) return; // no identity feature: only yourself
    throw refuse(400, "rejected", list ? `Rejected. ${who} is not an active analyst, approver or admin, so the alert was not assigned. Ask an admin to add them.` : `Rejected. The people list is not available (the identity feature is off), so an alert can be assigned only to yourself.`);
  }

  // ---- hits to alerts -------------------------------------------------------------------------------------------------

  function activeSuppressions(tenant: string, at: string): (SuppRow & { s: Scope })[] {
    const rows = db.prepare("SELECT * FROM alerts_suppression WHERE tenant_id=? AND deleted_at IS NULL AND expires_at > ?").all(tenant, at) as unknown as SuppRow[];
    return rows.map((r) => ({ ...r, s: JSON.parse(r.scope) as Scope }));
  }

  function upsertAlert(tenant: string, g: HitGroup, kind: "alert" | "signal", suppressionId: string | null, ids: string[], count: number, cache: Map<string, RuleInfo>): { id: string; created: boolean } {
    const at = nowIso();
    const windowMs = ctx.cfg.windowMinutes * 60_000;
    const open = suppressionId ? ["suppressed"] : OPEN_STATUSES;
    const threshold = iso(Date.parse(g.firstTs) - windowMs);
    const cand = db.prepare(
      `SELECT * FROM alerts_alert WHERE tenant_id=? AND rule_id=? AND host=? AND kind=? AND status IN (${open.map(() => "?").join(",")}) AND last_seen >= ? ${suppressionId ? "AND suppression_id=?" : ""} ORDER BY last_seen DESC LIMIT 1`,
    ).get(tenant, g.rule_id, g.host, kind, ...open, threshold, ...(suppressionId ? [suppressionId] : [])) as unknown as AlertRow | undefined;
    const addHits = (alertId: string) => {
      const have = (db.prepare("SELECT COUNT(*) c FROM alerts_hit WHERE tenant_id=? AND alert_id=?").get(tenant, alertId) as { c: number }).c;
      let room = MAX_SAMPLE - have;
      for (const e of ids) { if (room <= 0) break; if (db.prepare("INSERT OR IGNORE INTO alerts_hit (tenant_id, alert_id, event_id, ts) VALUES (?,?,?,?)").run(tenant, alertId, e, g.lastTs).changes) room--; }
    };
    if (cand) {
      const ringUp = (RING_WEIGHT[g.ring] ?? 0) > (RING_WEIGHT[cand.ring] ?? 0);
      const ring = ringUp ? g.ring : cand.ring;
      const pr = priorityOf(cand.urgency, cand.confidence, cand.criticality, ring, !!cand.recurrence_of).priority;
      db.prepare("UPDATE alerts_alert SET hit_count=hit_count+?, last_seen=CASE WHEN last_seen < ? THEN ? ELSE last_seen END, ring=?, priority=?, updated_at=? WHERE tenant_id=? AND id=?").run(count, g.lastTs, g.lastTs, ring, pr, at, tenant, cand.id);
      addHits(cand.id);
      return { id: cand.id, created: false };
    }
    const info = ruleInfo(tenant, g.rule_id, cache);
    const crit = criticalityOf(g.host || null, assetTable(tenant));
    const urg = urgencyOf(info.severity, crit, info.conf.cert_state, info.severity_basis);
    const prev = db.prepare("SELECT id FROM alerts_alert WHERE tenant_id=? AND rule_id=? AND host=? AND kind=? AND status='resolved' ORDER BY resolved_at DESC LIMIT 1").get(tenant, g.rule_id, g.host, kind) as { id: string } | undefined;
    const pr = priorityOf(urg.urgency, info.conf.value, crit, g.ring, !!prev).priority;
    const sla = slaTable(tenant)[urg.urgency];
    const bucket = Math.floor(Date.parse(g.firstTs) / windowMs) * windowMs;
    const id = newId("al");
    db.prepare(
      "INSERT INTO alerts_alert (tenant_id,id,kind,dedup_key,rule_id,host,ring,source,status,verdict,assignee,severity,urgency,severity_basis,urgency_basis,priority,confidence,criticality,hit_count,first_seen,last_seen,created_at,updated_at,first_touch_at,first_touch_due,resolve_due,resolved_at,sla_breached_at,response_id,recurrence_of,suppression_id) VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,?,?,?,?,?,?,?,?,?,?,?,?,NULL,?,?,NULL,NULL,NULL,?,?)",
    ).run(tenant, id, kind, sha256(`${tenant}|${g.rule_id}|${g.host}|${iso(bucket)}`), g.rule_id, g.host, g.ring, g.source, suppressionId ? "suppressed" : "new", info.severity, urg.urgency, info.severity_basis, urg.basis, pr, info.conf.value, crit, count, g.firstTs, g.lastTs, at, at,
      iso(Date.parse(at) + sla.first_touch_min * 60_000), iso(Date.parse(at) + sla.resolve_min * 60_000), prev?.id ?? null, suppressionId);
    addHits(id);
    history(tenant, id, "alerts", "status", null, suppressionId ? "suppressed" : "new", at);
    return { id, created: true };
  }

  /** One group of hits becomes one or more alerts: events a suppression covers go to a suppressed alert, the rest to the queue. */
  function applyGroup(tenant: string, g: HitGroup, events: Map<string, Record<string, unknown>>, supps: (SuppRow & { s: Scope })[], cache: Map<string, RuleInfo>, created: string[]): void {
    const kind: "alert" | "signal" = g.ring === "shadow" ? "signal" : "alert";
    if (kind === "signal" && !ctx.cfg.shadowAsSignals) return;
    const live = kind === "alert" ? supps.filter((s) => scopeMatchesKey(s.s, g.rule_id, g.host || null)) : [];
    const parts = new Map<string | null, string[]>();
    for (const id of g.ids) {
      const ev = events.get(id);
      const hit = live.find((s) => !s.s.conditions?.length || (ev ? conditionsMatch(s.s.conditions, ev) : false));
      const k = hit?.id ?? null;
      parts.set(k, [...(parts.get(k) ?? []), id]);
    }
    if (!g.ids.length) parts.set(null, []);
    const suppressedCount = [...parts.entries()].filter(([k]) => k).reduce((n, [, v]) => n + v.length, 0);
    for (const [sid, ids] of parts) {
      const count = sid ? ids.length : Math.max(ids.length, g.count - suppressedCount);
      const r = upsertAlert(tenant, g, kind, sid, ids, count, cache);
      if (r.created) created.push(r.id);
    }
  }

  const hostOf = (e: Record<string, unknown> | undefined) => (typeof e?.Computer === "string" ? e.Computer.trim().toLowerCase() : "");

  /** Reads `rule_hits` after our cursor, a batch at a time, until none is left. Idempotent: the cursor advances with the alerts in one transaction. */
  function drain(): number {
    let total = 0;
    for (;;) {
      const cursor = Number(getState("rule_hits_cursor") ?? 0);
      const rows = db.prepare("SELECT seq, rule_id, event_id, ring, ts FROM rule_hits WHERE seq > ? ORDER BY seq LIMIT 500").all(cursor) as { seq: number; rule_id: string; event_id: string; ring: string; ts: string }[];
      if (!rows.length) return total;
      ctx.store.tx(() => {
        const evs = new Map<string, Record<string, unknown>>();
        for (const e of ctx.facade.eventsByIds(rows.map((r) => r.event_id))) evs.set(e.id, e.event as unknown as Record<string, unknown>);
        // Rows in seq order; a row more than one window after its group's last hit starts a new group.
        const windowMs = ctx.cfg.windowMinutes * 60_000;
        const groups: HitGroup[] = [];
        const current = new Map<string, HitGroup>();
        for (const r of rows) {
          const host = hostOf(evs.get(r.event_id));
          const k = `${r.rule_id}|${r.ring}|${host}`;
          const ts = new Date(r.ts).toISOString();
          let g = current.get(k);
          if (!g || Date.parse(ts) - Date.parse(g.lastTs) > windowMs) {
            g = { rule_id: r.rule_id, ring: r.ring, host, ids: [], count: 0, firstTs: ts, lastTs: ts, source: "rule" };
            current.set(k, g); groups.push(g);
          }
          g.ids.push(r.event_id); g.count++;
          if (ts < g.firstTs) g.firstTs = ts;
          if (ts > g.lastTs) g.lastTs = ts;
        }
        const supps = activeSuppressions(T, nowIso());
        const cache = new Map<string, RuleInfo>();
        const created: string[] = [];
        for (const g of groups) applyGroup(T, g, evs, supps, cache, created);
        setState("rule_hits_cursor", String(rows[rows.length - 1]!.seq));
        if (created.length) ctx.record("alerts", "alerts.created", null, { count: created.length, alert_ids: created.slice(0, 100), through_hit_seq: rows[rows.length - 1]!.seq });
      });
      total += rows.length;
    }
  }

  /** Hunt findings and correlation hits arrive only on the bus; one bus event id is handled once. */
  function onBusHit(e: { id: string; data: unknown }): void {
    const d = e.data as { rule_id: string; event_ids: string[]; count: number; host: string | null; ring: string; ts: string; source: string };
    if (!d || d.source === "rule") { drain(); return; }
    if (!["hunt", "correlation"].includes(d.source)) return;
    ctx.store.tx(() => {
      if (getState(`seen:${e.id}`)) return;
      setState(`seen:${e.id}`, "1");
      const ids = (d.event_ids ?? []).slice(0, 200);
      const evs = new Map<string, Record<string, unknown>>();
      for (const x of ctx.facade.eventsByIds(ids)) evs.set(x.id, x.event as unknown as Record<string, unknown>);
      const ts = new Date(d.ts || Date.now()).toISOString();
      const g: HitGroup = { rule_id: d.rule_id, ring: d.ring === "shadow" ? "canary" : d.ring, host: (d.host ?? "").toLowerCase(), ids, count: Math.max(1, d.count ?? ids.length), firstTs: ts, lastTs: ts, source: d.source };
      const created: string[] = [];
      applyGroup(T, g, evs, activeSuppressions(T, nowIso()), new Map(), created);
      if (created.length) ctx.record("alerts", "alerts.created", null, { count: created.length, alert_ids: created, source: d.source });
    });
  }

  // ---- state changes --------------------------------------------------------------------------------------------------

  interface Change { status?: Status; assignee?: string | null; verdict?: string; note?: string }
  interface Plan { sets: Record<string, string | number | null>; hist: [string, string | null, string | null][]; feedback: string | null; touched: boolean }

  function plan(row: AlertRow, ch: Change, p: Principal | null, tenant: string, at: string): Plan {
    const sets: Plan["sets"] = {}; const hist: Plan["hist"] = [];
    let feedback: string | null = null; let touched = false;
    if (ch.verdict !== undefined && ch.status !== "resolved") throw refuse(400, "rejected", "Rejected. A verdict goes with resolving: set the status to resolved and give true_positive or false_positive.");
    if (ch.status !== undefined && ch.status !== row.status) {
      if (!ALLOWED_NEXT[row.status].includes(ch.status)) throw refuse(409, "bad_transition", `Not changed. ${row.id} is ${row.status}; it can move to ${ALLOWED_NEXT[row.status].join(", ") || "nothing (a resolved alert is closed; new hits open a new alert linked to it)"}.`);
      if (ch.status === "resolved") {
        if (!ch.verdict || !(VERDICTS as readonly string[]).includes(ch.verdict)) throw refuse(400, "rejected", "Rejected. Resolving needs a verdict: true_positive or false_positive.");
        sets.verdict = ch.verdict; sets.resolved_at = at; hist.push(["verdict", row.verdict, ch.verdict]); feedback = ch.verdict;
      }
      sets.status = ch.status; hist.push(["status", row.status, ch.status]);
      if (ch.status === "new") sets.suppression_id = null;
      if (row.status === "new") touched = true;
    } else if (ch.status === "resolved" && row.status === "resolved") throw refuse(409, "bad_transition", `Not changed. ${row.id} is already resolved.`);
    if (ch.assignee !== undefined && ch.assignee !== row.assignee) {
      if (row.status === "resolved") throw refuse(409, "bad_transition", `Not changed. ${row.id} is resolved and cannot be assigned.`);
      if (ch.assignee !== null) checkAssignee(tenant, ch.assignee, p);
      sets.assignee = ch.assignee; hist.push(["assignee", row.assignee, ch.assignee]); touched = true;
    }
    if (ch.note) touched = true;
    if (touched && !row.first_touch_at) sets.first_touch_at = at;
    return { sets, hist, feedback, touched };
  }

  function commit(row: AlertRow, ch: Change, pl: Plan, actor: string, tenant: string, at: string): void {
    const keys = Object.keys(pl.sets);
    if (keys.length) db.prepare(`UPDATE alerts_alert SET ${keys.map((k) => `${k}=?`).join(", ")}, updated_at=? WHERE tenant_id=? AND id=?`).run(...keys.map((k) => pl.sets[k]!), at, tenant, row.id);
    for (const [f, a, b] of pl.hist) history(tenant, row.id, actor, f, a, b, at);
    if (ch.note) {
      db.prepare("INSERT INTO alerts_note (tenant_id, id, alert_id, author, body, created_at) VALUES (?,?,?,?,?,?)").run(tenant, newId("an"), row.id, actor, ch.note, at);
      history(tenant, row.id, actor, "note", null, "added", at);
    }
    if (pl.feedback) db.prepare("INSERT INTO alerts_feedback (tenant_id, id, rule_id, alert_id, verdict, actor, ts) VALUES (?,?,?,?,?,?,?)").run(tenant, newId("af"), row.rule_id, row.id, pl.feedback, actor, at);
  }

  const loadAlert = (tenant: string, id: string): AlertRow => {
    const r = db.prepare("SELECT * FROM alerts_alert WHERE tenant_id=? AND id=?").get(tenant, id) as unknown as AlertRow | undefined;
    if (!r) throw refuse(404, "not_found", "No such alert.");
    return r;
  };

  /** Re-derives criticality, urgency, priority and SLA due times of every unresolved alert (after the asset or SLA table changes).
   * Severity stays as it was given when the alert was made. Rows from the earlier model keep their urgency and only get new due times. */
  function reprice(tenant: string, actor: string): number {
    const assets = assetTable(tenant); const sla = slaTable(tenant); let n = 0;
    const cache = new Map<string, RuleInfo>();
    const rows = db.prepare("SELECT * FROM alerts_alert WHERE tenant_id=? AND status != 'resolved' LIMIT 20000").all(tenant) as unknown as AlertRow[];
    for (const r of rows) {
      const crit = criticalityOf(r.host || null, assets);
      const legacy = r.urgency_basis === LEGACY_BASIS;
      const urg = legacy ? { urgency: r.urgency, basis: r.urgency_basis } : urgencyOf(r.severity, crit, ruleInfo(tenant, r.rule_id, cache).conf.cert_state, r.severity_basis);
      const pr = priorityOf(urg.urgency, r.confidence, crit, r.ring, !!r.recurrence_of).priority;
      const ft = iso(Date.parse(r.created_at) + sla[urg.urgency].first_touch_min * 60_000), rs = iso(Date.parse(r.created_at) + sla[urg.urgency].resolve_min * 60_000);
      if (crit === r.criticality && urg.urgency === r.urgency && urg.basis === r.urgency_basis && pr === r.priority && ft === r.first_touch_due && rs === r.resolve_due) continue;
      db.prepare("UPDATE alerts_alert SET criticality=?, urgency=?, urgency_basis=?, priority=?, first_touch_due=?, resolve_due=? WHERE tenant_id=? AND id=?").run(crit, urg.urgency, urg.basis, pr, ft, rs, tenant, r.id);
      if (urg.urgency !== r.urgency) history(tenant, r.id, actor, "urgency", r.urgency, urg.urgency);
      n++;
    }
    return n;
  }

  /** Rows made by the earlier model get urgency = the severity they were given and a basis that says so. History is not rewritten. */
  function adoptEarlierRows(): number {
    const r = db.prepare("UPDATE alerts_alert SET urgency=severity, severity_basis=?, urgency_basis=? WHERE urgency IS NULL").run(LEGACY_BASIS, LEGACY_BASIS);
    return Number(r.changes);
  }

  // ---- views ------------------------------------------------------------------------------------------------------------

  function view(r: AlertRow, nowMs = Date.now(), cache?: Map<string, RuleInfo>) {
    const f = priorityOf(r.urgency, r.confidence, r.criticality, r.ring, !!r.recurrence_of).factors;
    return {
      id: r.id, kind: r.kind, rule_id: r.rule_id, rule_title: r.rule_title ?? null, rule_ring: r.rule_ring ?? null, host: r.host || null, ring: r.ring, source: r.source,
      status: r.status, verdict: r.verdict, assignee: r.assignee, severity: r.severity, urgency: r.urgency, severity_basis: r.severity_basis, urgency_basis: r.urgency_basis,
      confidence: r.confidence, confidence_basis: cache ? ruleInfo(r.tenant_id, r.rule_id, cache).conf.basis : "stored when the alert was created", priority: r.priority, priority_factors: f, hit_count: r.hit_count,
      first_seen: r.first_seen, last_seen: r.last_seen, updated_at: r.updated_at,
      sla: { first_touch_due: r.first_touch_due, resolve_due: r.resolve_due, state: slaState(r, nowMs), breached_at: r.sla_breached_at },
      response_id: r.response_id === "opening" ? null : r.response_id, recurrence_of: r.recurrence_of, suppression_id: r.suppression_id,
    };
  }

  /** Sweeps run by the 60 s job and by tests: SLA breaches (once each), expired suppressions, a stuck "opening" claim. */
  function sweep(nowMs = Date.now()): { breached: number; expired: number } {
    const at = iso(nowMs);
    let breached = 0, expired = 0;
    ctx.store.tx(() => {
      const rows = db.prepare(`SELECT * FROM alerts_alert WHERE tenant_id=? AND status IN (${OPEN_STATUSES.map(() => "?").join(",")}) AND sla_breached_at IS NULL LIMIT 1000`).all(T, ...OPEN_STATUSES) as unknown as AlertRow[];
      for (const r of rows) {
        if (slaState(r, nowMs) !== "breached") continue;
        db.prepare("UPDATE alerts_alert SET sla_breached_at=? WHERE tenant_id=? AND id=?").run(at, T, r.id);
        ctx.record("alerts", "alerts.sla_breached", r.id, { rule_id: r.rule_id, severity: r.severity, urgency: r.urgency, status: r.status, first_touch_due: r.first_touch_due, resolve_due: r.resolve_due });
        breached++;
      }
      for (const s of db.prepare("SELECT id FROM alerts_suppression WHERE tenant_id=? AND deleted_at IS NULL AND expired_at IS NULL AND expires_at <= ?").all(T, at) as { id: string }[]) {
        const n = release(T, s.id, "alerts", at);
        db.prepare("UPDATE alerts_suppression SET expired_at=? WHERE tenant_id=? AND id=?").run(at, T, s.id);
        ctx.record("alerts", "alerts.suppression_expired", s.id, { released_alerts: n });
        expired++;
      }
      db.prepare("UPDATE alerts_alert SET response_id=NULL WHERE tenant_id=? AND response_id='opening' AND updated_at < ?").run(T, iso(nowMs - 5 * 60_000));
    });
    return { breached, expired };
  }

  /** Alerts a suppression hid go back to the queue as new (it ended or was deleted). */
  function release(tenant: string, suppressionId: string, actor: string, at: string): number {
    const rows = db.prepare("SELECT id FROM alerts_alert WHERE tenant_id=? AND suppression_id=? AND status='suppressed'").all(tenant, suppressionId) as { id: string }[];
    for (const r of rows) {
      db.prepare("UPDATE alerts_alert SET status='new', updated_at=? WHERE tenant_id=? AND id=?").run(at, tenant, r.id);
      history(tenant, r.id, actor, "status", "suppressed", "new", at);
    }
    return rows.length;
  }

  const loadEventIds = (tenant: string, alertId: string) => (db.prepare("SELECT event_id FROM alerts_hit WHERE tenant_id=? AND alert_id=? ORDER BY ts, event_id LIMIT ?").all(tenant, alertId, MAX_SAMPLE) as { event_id: string }[]).map((r) => r.event_id);
  // ---- suppression impact ---------------------------------------------------------------------------------------------

  const sampleEvents = (tenant: string, alertId: string) => ctx.facade.eventsByIds(loadEventIds(tenant, alertId));
  /** Open alerts a scope would hide: rule and host as columns; field conditions on every stored sample event (all must match). */
  function pastMatches(tenant: string, s: Scope): { hidden: AlertRow[]; total: number } {
    const rows = db.prepare(`SELECT * FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status IN (${OPEN_STATUSES.map(() => "?").join(",")}) ${s.rule_id ? "AND rule_id=?" : ""} LIMIT ?`)
      .all(tenant, ...OPEN_STATUSES, ...(s.rule_id ? [s.rule_id] : []), MAX_SCOPE_ALERTS + 1) as unknown as AlertRow[];
    if (rows.length > MAX_SCOPE_ALERTS) throw refuse(409, "scope_too_broad", `Not computed. More than ${MAX_SCOPE_ALERTS} open alerts fall in this scope, so the count cannot be exact. Name a rule or a host.`);
    const total = (db.prepare(`SELECT COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status IN (${OPEN_STATUSES.map(() => "?").join(",")})`).get(tenant, ...OPEN_STATUSES) as { c: number }).c;
    const hidden = rows.filter((r) => {
      if (!scopeMatchesKey(s, r.rule_id, r.host || null)) return false;
      if (!s.conditions?.length) return true;
      const evs = sampleEvents(tenant, r.id);
      return evs.length > 0 && evs.every((e) => conditionsMatch(s.conditions, e.event as unknown as Record<string, unknown>));
    });
    return { hidden, total };
  }

  async function preview(tenant: string, s: Scope) {
    const past = pastMatches(tenant, s);
    const ruleIds = s.rule_id ? [s.rule_id] : (db.prepare("SELECT id FROM rules WHERE retired=0 ORDER BY created_at LIMIT 51").all() as { id: string }[]).map((r) => r.id);
    if (ruleIds.length > 50) throw refuse(409, "scope_too_broad", "Not computed. More than 50 rules are live, so history cannot be scanned for all of them. Name a rule.");
    const needEvents = !!s.host_glob || !!s.conditions?.length;
    const byRule = new Map<string, { events: number; alerts: number }>(); const byHost = new Map<string, { events: number; alerts: number }>();
    const samples: { event_id: string; host: string | null; commandline: string }[] = [];
    let matched = 0, through = 0;
    for (const id of ruleIds) {
      const scan = await ctx.facade.scanRule(id, { limit: 5000 }); // throws 409 scan_incomplete: fail closed, never a smaller number
      through = Math.max(through, scan.through_seq);
      if (scan.truncated) throw refuse(409, "scope_too_broad", `Not computed. Rule ${id} hit more than 5,000 stored events, so they cannot all be checked against the scope. Narrow the scope.`);
      let ids = scan.hit_event_ids;
      let evs: ReturnType<typeof ctx.facade.eventsByIds> = [];
      if (needEvents || samples.length < 5) for (let i = 0; i < ids.length; i += 500) evs = evs.concat(ctx.facade.eventsByIds(ids.slice(i, i + 500)));
      if (needEvents) {
        const ok = new Set(evs.filter((e) => {
          const ev = e.event as unknown as Record<string, unknown>;
          return (!s.host_glob || (hostOf(ev) !== "" && globMatch(s.host_glob, hostOf(ev)))) && conditionsMatch(s.conditions, ev);
        }).map((e) => e.id));
        ids = ids.filter((x) => ok.has(x)); evs = evs.filter((e) => ok.has(e.id));
      }
      if (!ids.length) continue;
      matched += ids.length;
      byRule.set(id, { events: ids.length, alerts: past.hidden.filter((a) => a.rule_id === id).length });
      for (const e of evs) {
        const h = hostOf(e.event as unknown as Record<string, unknown>) || "(no host)";
        const c = byHost.get(h) ?? { events: 0, alerts: 0 }; c.events++; byHost.set(h, c);
        if (samples.length < 5) samples.push({ event_id: e.id, host: h === "(no host)" ? null : h, commandline: eventField(e.event as unknown as Record<string, unknown>, "commandline").slice(0, 160) });
      }
    }
    for (const a of past.hidden) { const h = a.host || "(no host)"; const c = byHost.get(h) ?? { events: 0, alerts: 0 }; c.alerts++; byHost.set(h, c); }
    return {
      past_alerts_hidden: past.hidden.length, past_alerts_total: past.total, events_matched: matched, scanned_through_seq: through,
      by_rule: [...byRule].map(([rule_id, v]) => ({ rule_id, ...v })).sort((a, b) => b.events - a.events).slice(0, 20),
      by_host: [...byHost].map(([host, v]) => ({ host, ...v })).sort((a, b) => b.events + b.alerts - (a.events + a.alerts)).slice(0, 20),
      samples, coverage: { skipped: 0 },
    };
  }

  const loadEvents = (tenant: string, alertId: string) => ctx.facade.eventsByIds(loadEventIds(tenant, alertId));
  return { overrideOf, adoptEarlierRows, loadEventIds, loadEvents, getState, setState, slaTable, assetTable, history, assignable, checkAssignee, drain, onBusHit, plan, commit, loadAlert, reprice, view, sweep, release, pastMatches, preview };
}

const impls = new WeakMap<object, ReturnType<typeof make>>();
const oneOrMany = (values: readonly string[]) => ({ anyOf: [{ type: "string", enum: [...values] }, { type: "array", maxItems: 8, items: { type: "string", enum: [...values] } }] }) as const;
const idList = { type: "array", minItems: 1, maxItems: 200, uniqueItems: true, items: { type: "string", pattern: "^[a-z]{2,6}_[0-9a-f]{12}$" } } as const;

export default defineFeature({
  name: "alerts",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    "alerts.created", "alerts.updated", "alerts.bulk", "alerts.incident_opened", "alerts.suppression_previewed", "alerts.suppression_created",
    "alerts.suppression_expired", "alerts.suppression_deleted", "alerts.sla_breached", "alerts.sla_changed", "alerts.assets_changed", "alerts.model_changed",
  ],
  securityKinds: ["alerts.suppression_created", "alerts.suppression_expired", "alerts.suppression_deleted"],
  migrations: "migrations",
  config: { windowMinutes: { type: "int", default: 15, min: 1, max: 240 }, shadowAsSignals: { type: "bool", default: false } },
  register(ctx) {
    const A = make(ctx as Ctx);
    impls.set(ctx, A);
    const db = ctx.db;
    const adopted = A.adoptEarlierRows();
    // ---- Overview tile: open alerts that are critical or high urgency (signals and suppressed alerts are not counted)
    ctx.overview.tile({
      id: "open_urgent", title: "Urgent open alerts", role: "viewer",
      read(tenant) {
        const rows = db.prepare(`SELECT urgency, COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status IN (${OPEN_STATUSES.map(() => "?").join(",")}) GROUP BY urgency`).all(tenant, ...OPEN_STATUSES) as { urgency: string; c: number }[];
        const n = (u: string) => Number(rows.find((r) => r.urgency === u)?.c ?? 0);
        const total = rows.reduce((a, r) => a + Number(r.c), 0);
        const crit = n("critical"), high = n("high");
        return {
          value: crit + high, unit: "alerts", state: crit + high > 0 ? "attention" : "ok",
          detail: `${crit} critical and ${high} high urgency, of ${total} open. Urgency is severity moved by the host's criticality.`,
          href: crit > 0 || high === 0 ? "#/alerts?urgency=critical" : "#/alerts?urgency=high",
        };
      },
    });
    if (adopted) {
      try { ctx.record("alerts", "alerts.model_changed", null, { rows: adopted, date: MODEL_CHANGE_DATE, note: "rows from the earlier model got urgency equal to their severity; nothing else was rewritten" }); }
      catch (err) { ctx.log.warn({ err: String(err) }, "alerts: the model change could not be written to the ledger"); }
    }
    const T_ = (req: Parameters<typeof ctx.tenant>[0]) => ctx.tenant(req);

    ctx.bus.on("detection.hit", (e) => A.onBusHit(e as never));
    ctx.jobs.every("drain", 30, () => { A.drain(); });
    ctx.jobs.every("sweep", 60, () => { A.sweep(); });

    // ---- list ----
    ctx.route({
      method: "GET", url: "/v1/alerts", role: "viewer",
      schema: {
        summary: "The alert queue, by priority then age (filter by urgency or severity)",
        description: "Deduplicated alerts. Default: open alerts of kind alert; suppressed ones are hidden unless status asks for them, and are counted. Shadow-ring hits are evidence for the rule, not alerts (signals appear only when the feature setting shadowAsSignals is on).",
        querystring: obj({
          status: oneOrMany(STATUSES), severity: oneOrMany(SEVERITIES), urgency: oneOrMany(SEVERITIES),
          assignee: { type: "string", maxLength: 120 }, rule: { type: "string", maxLength: 80 }, host: { type: "string", maxLength: 120 },
          ring: { type: "string", enum: ["shadow", "canary", "enforce"] }, kind: { type: "string", enum: ["alert", "signal"] },
          min_age_minutes: { type: "integer", minimum: 0, maximum: 525600 }, q: { type: "string", maxLength: 100 },
          sort: { type: "string", enum: ["priority", "age", "last_seen"] }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 },
        }, []),
        response: { 200: obj({ alerts: { type: "array", items: alertItem }, next_cursor: nstr, counts: countsSchema }) },
      },
      handler(req) {
        const t = T_(req);
        const q0 = req.query as { status?: string | string[]; severity?: string | string[]; urgency?: string | string[] };
        const q = { ...(req.query as object), status: q0.status === undefined ? undefined : [q0.status].flat(), severity: q0.severity === undefined ? undefined : [q0.severity].flat(), urgency: q0.urgency === undefined ? undefined : [q0.urgency].flat() } as { status?: string[]; severity?: string[]; urgency?: string[]; assignee?: string; rule?: string; host?: string; ring?: string; kind?: string; min_age_minutes?: number; q?: string; sort?: string; limit?: number; cursor?: string };
        const where = ["a.tenant_id = ?", "a.kind = ?"]; const params: (string | number)[] = [t, q.kind ?? "alert"];
        const statuses = q.status?.length ? q.status : OPEN_STATUSES;
        where.push(`a.status IN (${statuses.map(() => "?").join(",")})`); params.push(...statuses);
        if (q.severity?.length) { where.push(`a.severity IN (${q.severity.map(() => "?").join(",")})`); params.push(...q.severity); }
        if (q.urgency?.length) { where.push(`a.urgency IN (${q.urgency.map(() => "?").join(",")})`); params.push(...q.urgency); }
        if (q.assignee) { if (q.assignee === "unassigned") where.push("a.assignee IS NULL"); else { where.push("a.assignee = ?"); params.push(q.assignee); } }
        if (q.rule) { where.push("a.rule_id = ?"); params.push(q.rule); }
        if (q.host) { where.push("a.host = ?"); params.push(q.host.toLowerCase()); }
        if (q.ring) { where.push("a.ring = ?"); params.push(q.ring); }
        if (q.min_age_minutes) { where.push("a.first_seen <= ?"); params.push(iso(Date.now() - q.min_age_minutes * 60_000)); }
        if (q.q?.trim()) { const l = likeOf(q.q.trim().toLowerCase()); where.push("(lower(a.rule_id) LIKE ? ESCAPE '\\' OR lower(a.host) LIKE ? ESCAPE '\\' OR lower(COALESCE(r.title,'')) LIKE ? ESCAPE '\\' OR lower(COALESCE(a.assignee,'')) LIKE ? ESCAPE '\\' OR a.id LIKE ? ESCAPE '\\')"); params.push(l, l, l, l, l); }
        const order = q.sort === "age" ? "a.first_seen ASC, a.id" : q.sort === "last_seen" ? "a.last_seen DESC, a.id" : "a.priority DESC, a.first_seen ASC, a.id";
        let offset = 0;
        if (q.cursor) { const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8")); if (!Number.isInteger(n) || n < 0) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued."); offset = n; }
        const limit = q.limit ?? 50;
        const rows = db.prepare(`SELECT a.*, r.title AS rule_title, r.ring AS rule_ring FROM alerts_alert a LEFT JOIN rules r ON r.id = a.rule_id WHERE ${where.join(" AND ")} ORDER BY ${order} LIMIT ? OFFSET ?`).all(...params, limit + 1, offset) as unknown as AlertRow[];
        const one = (sql: string, ...p: string[]) => db.prepare(sql).get(...p) as unknown as { c: number; m?: string | null };
        const open = OPEN_STATUSES.map(() => "?").join(",");
        const hi = one(`SELECT COUNT(*) c, MIN(first_seen) m FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status='new' AND urgency IN ('high','critical')`, t);
        const now = Date.now();
        const openRows = db.prepare(`SELECT status, created_at, first_touch_at, first_touch_due, resolve_due, resolved_at FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status IN (${open})`).all(t, ...OPEN_STATUSES) as unknown as AlertRow[];
        const page = rows.slice(0, limit);
        const ruleCache = new Map<string, RuleInfo>();
        return {
          alerts: page.map((r) => A.view(r, now, ruleCache)),
          next_cursor: rows.length > limit ? Buffer.from(String(offset + limit)).toString("base64url") : null,
          counts: {
            open: openRows.length, untriaged: openRows.filter((r) => r.status === "new").length, untriaged_high: hi.c, oldest_untriaged_high: hi.m ?? null,
            suppressed: one(`SELECT COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND status='suppressed'`, t).c,
            breached: openRows.filter((r) => ["breached"].includes(slaState(r, now))).length,
            signals: one(`SELECT COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND kind='signal'`, t).c,
          },
        };
      },
    });

    // ---- detail ----
    const eventItem = obj({ id: { type: "string" }, seq: { type: "integer" }, received_at: { type: "string" }, disposition: { type: "string" }, utc_time: { type: "string" }, host: nstr, image: { type: "string" }, commandline: { type: "string" }, parentimage: { type: "string" }, user: { type: "string" } });
    ctx.route({
      method: "GET", url: "/v1/alerts/:id", role: "viewer",
      schema: {
        summary: "One alert with its rule, sample events, similar open alerts, notes and history",
        params: idParams,
        response: {
          200: obj({
            alert: alertItem,
            rule: obj({ id: { type: "string" }, title: nstr, ring: nstr, certificate_verified: { type: ["boolean", "null"] }, certificate_check: nstr, confidence: { type: "number" }, confidence_basis: { type: "string" }, gate_pass: { type: ["boolean", "null"] }, holdout_upper95: { type: ["number", "null"] }, recall: { type: ["number", "null"] }, level: nstr, severity_override: { type: ["object", "null"], additionalProperties: false, properties: { level: { type: "string" }, reason: { type: "string" }, set_by: { type: "string" } } } }),
            events: { type: "array", items: eventItem },
            similar: { type: "array", items: obj({ id: { type: "string" }, rule_id: { type: "string" }, host: nstr, status: { type: "string" }, priority: { type: "integer" } }) },
            notes: { type: "array", items: obj({ id: { type: "string" }, author: { type: "string" }, body: { type: "string" }, created_at: { type: "string" } }) },
            history: { type: "array", items: obj({ ts: { type: "string" }, actor: { type: "string" }, field: { type: "string" }, from: nstr, to: nstr }) },
          }),
        },
      },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        const row = db.prepare("SELECT a.*, r.title AS rule_title, r.ring AS rule_ring FROM alerts_alert a LEFT JOIN rules r ON r.id = a.rule_id WHERE a.tenant_id=? AND a.id=?").get(t, id) as unknown as AlertRow | undefined;
        if (!row) throw refuse(404, "not_found", "No such alert.");
        let rule = { id: row.rule_id, title: row.rule_title ?? null, ring: row.rule_ring ?? null, certificate_verified: null as boolean | null, certificate_check: null as string | null, level: null as string | null, severity_override: A.overrideOf(t, row.rule_id) as SeverityOverride | null, ...confidenceOfRow(row) };
        try {
          const v = ctx.facade.ruleView(row.rule_id, p.role) as { certificate?: unknown; certificate_verified?: boolean; certificate_check?: string };
          const c = confidenceOf(v.certificate, v.certificate_verified === true);
          rule.level = levelOfYaml((db.prepare("SELECT yaml FROM rules WHERE id=?").get(row.rule_id) as { yaml: string } | undefined)?.yaml);
          rule = { ...rule, certificate_verified: v.certificate_verified === true, certificate_check: v.certificate_check ?? null, confidence: c.value, confidence_basis: c.basis, gate_pass: c.gate_pass, holdout_upper95: c.holdout_upper95, recall: c.recall };
        } catch { /* the rule is gone; the stored confidence stays */ }
        const events = A.loadEvents(t, id).map((e) => {
          const ev = e.event as unknown as Record<string, unknown>;
          return { id: e.id, seq: e.seq, received_at: e.received_at, disposition: e.disposition, utc_time: typeof ev.UtcTime === "string" ? ev.UtcTime : "", host: typeof ev.Computer === "string" ? ev.Computer : null, image: eventField(ev, "image"), commandline: eventField(ev, "commandline"), parentimage: eventField(ev, "parentimage"), user: eventField(ev, "user") };
        });
        const similar = db.prepare(`SELECT id, rule_id, host, status, priority FROM alerts_alert WHERE tenant_id=? AND id != ? AND kind='alert' AND status IN ('new','acknowledged','investigating') AND (rule_id=? OR (host=? AND host != '')) ORDER BY priority DESC LIMIT 10`).all(t, id, row.rule_id, row.host) as { id: string; rule_id: string; host: string; status: string; priority: number }[];
        return {
          alert: A.view(row, Date.now(), new Map()), rule, events, similar: similar.map((s) => ({ ...s, host: s.host || null })),
          notes: db.prepare("SELECT id, author, body, created_at FROM alerts_note WHERE tenant_id=? AND alert_id=? ORDER BY created_at, id").all(t, id),
          history: (db.prepare("SELECT ts, actor, field, from_value, to_value FROM alerts_history WHERE tenant_id=? AND alert_id=? ORDER BY ts, id").all(t, id) as { ts: string; actor: string; field: string; from_value: string | null; to_value: string | null }[]).map((h) => ({ ts: h.ts, actor: h.actor, field: h.field, from: h.from_value, to: h.to_value })),
        };
      },
    });
    function confidenceOfRow(r: AlertRow) { return { confidence: r.confidence, confidence_basis: "stored when the alert was created", gate_pass: null as boolean | null, holdout_upper95: null as number | null, recall: null as number | null }; }

    // ---- change one ----
    ctx.route({
      method: "PATCH", url: "/v1/alerts/:id", role: "analyst",
      schema: {
        summary: "Acknowledge, investigate, resolve (with a verdict), assign or note an alert (analyst)",
        params: idParams,
        body: { type: "object", additionalProperties: false, minProperties: 1, properties: { status: { type: "string", enum: [...STATUSES] }, assignee: { type: ["string", "null"], maxLength: 120 }, verdict: { type: "string", enum: [...VERDICTS] }, note: { type: "string", minLength: 1, maxLength: 2000 } } },
        response: { 200: alertItem },
      },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        const ch = req.body as { status?: Status; assignee?: string | null; verdict?: string; note?: string };
        return ctx.store.tx(() => {
          const row = A.loadAlert(t, id); const at = nowIso();
          const pl = A.plan(row, ch, p, t, at);
          if (!Object.keys(pl.sets).length && !ch.note) throw refuse(409, "no_change", `Not changed. ${id} already has that status and assignee.`);
          A.commit(row, ch, pl, actorName(p), t, at);
          ctx.record(p, "alerts.updated", id, { rule_id: row.rule_id, changes: pl.hist.map(([f, a, b]) => ({ field: f, from: a, to: b })), note_added: !!ch.note });
          return A.view(A.loadAlert(t, id));
        });
      },
    });

    ctx.route({
      method: "POST", url: "/v1/alerts/:id/notes", role: "analyst",
      schema: { summary: "Add a note to an alert (analyst)", params: idParams, body: obj({ body: { type: "string", minLength: 1, maxLength: 2000 } }), response: { 201: obj({ id: { type: "string" }, created_at: { type: "string" } }) } },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        const body = (req.body as { body: string }).body.trim();
        if (!body) throw refuse(400, "rejected", "Rejected. The note is empty.");
        const out = ctx.store.tx(() => {
          const row = A.loadAlert(t, id); const at = nowIso(); const nid = newId("an");
          db.prepare("INSERT INTO alerts_note (tenant_id, id, alert_id, author, body, created_at) VALUES (?,?,?,?,?,?)").run(t, nid, id, actorName(p), body, at);
          if (!row.first_touch_at) db.prepare("UPDATE alerts_alert SET first_touch_at=?, updated_at=? WHERE tenant_id=? AND id=?").run(at, at, t, id);
          A.history(t, id, actorName(p), "note", null, "added", at);
          ctx.record(p, "alerts.updated", id, { rule_id: row.rule_id, note_added: true, changes: [] });
          return { id: nid, created_at: at };
        });
        reply.status(201);
        return out;
      },
    });

    // ---- bulk ----
    ctx.route({
      method: "POST", url: "/v1/alerts/bulk", role: "analyst",
      schema: {
        summary: "Assign, change status, suppress or note up to 200 alerts at once, all or none (analyst)",
        description: "Every alert is checked first; if any refuses, none changes. One ledger entry per alert and one summary. `value` is the person (empty to unassign), the status, the suppression reason or the note. Resolving needs `verdict`.",
        body: { type: "object", additionalProperties: false, required: ["ids", "op"], properties: { ids: idList, op: { type: "string", enum: ["assign", "status", "suppress", "note"] }, value: { type: "string", maxLength: 2000 }, verdict: { type: "string", enum: [...VERDICTS] } } },
        response: { 200: obj({ op: { type: "string" }, changed: { type: "integer" }, ids: { type: "array", items: { type: "string" } } }) },
      },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const b = req.body as { ids: string[]; op: "assign" | "status" | "suppress" | "note"; value?: string; verdict?: string };
        const value = (b.value ?? "").trim();
        const mk = (): { status?: Status; assignee?: string | null; verdict?: string; note?: string } => {
          if (b.op === "assign") return { assignee: value === "" ? null : value };
          if (b.op === "status") { if (!(STATUSES as readonly string[]).includes(value)) throw refuse(400, "rejected", `Rejected. A status is one of ${STATUSES.join(", ")}.`); return { status: value as Status, ...(b.verdict ? { verdict: b.verdict } : {}) }; }
          if (b.op === "suppress") { if (value.length < 3) throw refuse(400, "rejected", "Rejected. Suppressing needs a reason of at least 3 characters in value."); return { status: "suppressed", note: `Suppressed: ${value}` }; }
          if (!value) throw refuse(400, "rejected", "Rejected. The note is empty."); return { note: value };
        };
        const ch = mk();
        return ctx.store.tx(() => {
          const at = nowIso(); const plans: { row: AlertRow; pl: ReturnType<typeof A.plan> }[] = [];
          for (const id of b.ids) {
            const row = A.loadAlert(t, id); // a missing alert refuses the whole batch
            let pl: ReturnType<typeof A.plan>;
            try { pl = A.plan(row, ch, p, t, at); } catch (e) { if (e instanceof ServiceError) throw refuse(e.status, e.code, `Nothing was changed. ${e.message}`); throw e; }
            if (!Object.keys(pl.sets).length && !ch.note) throw refuse(409, "no_change", `Nothing was changed. ${id} already has that value.`);
            plans.push({ row, pl });
          }
          const bulk = newId("ab");
          for (const { row, pl } of plans) {
            A.commit(row, ch, pl, actorName(p), t, at);
            ctx.record(p, "alerts.updated", row.id, { rule_id: row.rule_id, bulk_id: bulk, changes: pl.hist.map(([f, a, c]) => ({ field: f, from: a, to: c })), note_added: !!ch.note });
          }
          ctx.record(p, "alerts.bulk", bulk, { op: b.op, count: plans.length, alert_ids: b.ids, ...(b.op === "status" || b.op === "assign" ? { value } : {}), ...(b.verdict ? { verdict: b.verdict } : {}) });
          return { op: b.op, changed: plans.length, ids: b.ids };
        });
      },
    });

    // ---- from alert to response ----
    ctx.route({
      method: "POST", url: "/v1/alerts/:id/incident", role: "analyst",
      schema: {
        summary: "Start an immune response from this alert's events (analyst)",
        description: "Opens a response through the core with the alert's stored events and links it. The same events cannot open a second response.",
        params: idParams, body: obj({ reason: { type: "string", minLength: 3, maxLength: 500 } }),
        response: { 202: obj({ alert_id: { type: "string" }, response_id: { type: "string" }, events: { type: "integer" } }) },
      },
      async handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        const reason = (req.body as { reason: string }).reason.trim();
        const ids = A.loadEventIds(t, id);
        const row = A.loadAlert(t, id);
        if (!ids.length) throw refuse(409, "no_events", "Not opened. This alert has no stored events to build a response from.");
        ctx.store.tx(() => {
          const cur = A.loadAlert(t, id);
          if (cur.response_id && cur.response_id !== "opening") throw refuse(409, "already_opened", `Not opened. This alert already started response ${cur.response_id}.`);
          if (cur.response_id === "opening") throw refuse(409, "already_opening", "Not opened. A response is being started from this alert.");
          const other = db.prepare(`SELECT a.id, a.response_id FROM alerts_hit h JOIN alerts_alert a ON a.tenant_id=h.tenant_id AND a.id=h.alert_id WHERE h.tenant_id=? AND h.event_id IN (${ids.map(() => "?").join(",")}) AND a.response_id IS NOT NULL AND a.id != ? LIMIT 1`).get(t, ...ids, id) as { id: string; response_id: string } | undefined;
          if (other) throw refuse(409, "already_opened", `Not opened. Some of these events already started response ${other.response_id} (alert ${other.id}).`);
          db.prepare("UPDATE alerts_alert SET response_id='opening', updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), t, id);
        });
        let rid: string;
        try {
          const res = await ctx.facade.openResponse(ids, p, `From alert ${id}: ${reason}`, req.id) as { response_id?: string };
          if (!res?.response_id) throw refuse(502, "no_response", "Not opened. The core did not return a response id.");
          rid = res.response_id;
        } catch (e) {
          ctx.store.tx(() => { db.prepare("UPDATE alerts_alert SET response_id=NULL WHERE tenant_id=? AND id=? AND response_id='opening'").run(t, id); });
          throw e;
        }
        ctx.store.tx(() => {
          const at = nowIso();
          db.prepare("UPDATE alerts_alert SET response_id=?, updated_at=? WHERE tenant_id=? AND id=?").run(rid, at, t, id);
          A.history(t, id, actorName(p), "response", null, rid, at);
          const cur = A.loadAlert(t, id);
          if (cur.status === "new" || cur.status === "acknowledged") {
            const pl = A.plan(cur, { status: "investigating" }, p, t, at);
            A.commit(cur, { status: "investigating" }, pl, actorName(p), t, at);
          }
          ctx.record(p, "alerts.incident_opened", id, { rule_id: row.rule_id, response_id: rid, events: ids.length, reason });
        });
        reply.status(202);
        return { alert_id: id, response_id: rid, events: ids.length };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/alerts/:id/case", role: "analyst",
      schema: { summary: "Create a case from this alert, when the cases feature is present (analyst)", params: idParams, body: obj({ reason: { type: "string", minLength: 3, maxLength: 500 } }), response: { 201: obj({ alert_id: { type: "string" }, case_id: { type: "string" } }) } },
      async handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        A.loadAlert(t, id);
        const cases = ctx.features.get<{ createFromAlert?: (a: { alert_id: string; reason: string; principal: Principal; request_id: string }) => Promise<{ case_id: string }> }>("cases");
        if (!cases?.createFromAlert) throw refuse(501, "not_available", "Not created. The cases feature is not running on this service.");
        const out = await cases.createFromAlert({ alert_id: id, reason: (req.body as { reason: string }).reason, principal: p, request_id: req.id });
        ctx.store.tx(() => { A.history(t, id, actorName(p), "case", null, out.case_id); ctx.record(p, "alerts.updated", id, { changes: [{ field: "case", from: null, to: out.case_id }], note_added: false }); });
        reply.status(201);
        return { alert_id: id, case_id: out.case_id };
      },
    });

    // ---- people, feedback, model ----
    ctx.route({
      method: "GET", url: "/v1/alerts/people", role: "viewer",
      schema: { summary: "People an alert can be assigned to (from identity)", response: { 200: obj({ people: { type: "array", items: obj({ person: { type: "string" }, display: { type: "string" }, role: { type: "string" } }) }, source: { type: "string" } }) } },
      handler(req) { const l = A.assignable(T_(req)); return { people: l ?? [], source: l ? "identity" : "none" }; },
    });
    ctx.route({
      method: "GET", url: "/v1/alerts/feedback", role: "viewer",
      schema: { summary: "Verdicts given per rule (the false-positive record)", response: { 200: obj({ rules: { type: "array", items: obj({ rule_id: { type: "string" }, true_positive: { type: "integer" }, false_positive: { type: "integer" }, false_positive_rate: { type: ["number", "null"] }, last_at: { type: "string" } }) } }) } },
      handler(req) {
        const rows = db.prepare("SELECT rule_id, SUM(verdict='true_positive') tp, SUM(verdict='false_positive') fp, MAX(ts) last_at FROM alerts_feedback WHERE tenant_id=? GROUP BY rule_id ORDER BY last_at DESC LIMIT 500").all(T_(req)) as { rule_id: string; tp: number; fp: number; last_at: string }[];
        return { rules: rows.map((r) => ({ rule_id: r.rule_id, true_positive: r.tp, false_positive: r.fp, false_positive_rate: r.tp + r.fp ? Math.round((r.fp / (r.tp + r.fp)) * 1000) / 1000 : null, last_at: r.last_at })) };
      },
    });
    const bandsTable = obj({ critical: { type: "number" }, high: { type: "number" }, medium: { type: "number" }, low: { type: "number" } });
    ctx.route({
      method: "GET", url: "/v1/alerts/model", role: "viewer",
      schema: {
        summary: "How severity, urgency, evidence and priority are computed (the one place that documents the table, the weights, the matrix and the caps)",
        response: { 200: obj({
          severity_rule: { type: "string" },
          severity_levels: { type: "array", items: obj({ level: { type: "string" }, severity: { type: "string" } }) },
          urgency_rule: { type: "string" },
          urgency_matrix: { type: "array", items: obj({ severity: { type: "string" }, criticality_1: { type: "string" }, criticality_2: { type: "string" }, criticality_3: { type: "string" }, criticality_4: { type: "string" } }) },
          caps: { type: "array", items: { type: "string" } },
          evidence_rule: { type: "string" },
          band_values: bandsTable,
          weights: obj({ urgency: { type: "number" }, evidence: { type: "number" }, ring: { type: "number" }, recurrence: { type: "number" } }),
          ring_weights: obj({ shadow: { type: "number" }, canary: { type: "number" }, enforce: { type: "number" } }),
          formula: { type: "string" },
          weights_note: { type: "string" },
          sla_rule: { type: "string" },
          model_changed: { type: "string" },
          window_minutes: { type: "integer" },
        }) },
      },
      handler() {
        const matrix = SEVERITIES.slice().reverse().map((sv) => {
          const at = (c: number) => urgencyOf(sv, c, "ok", "").urgency;
          return { severity: sv, criticality_1: at(1), criticality_2: at(2), criticality_3: at(3), criticality_4: at(4) };
        });
        return {
          severity_rule: "Severity is what the rule says: its own Sigma level. Informational counts as low. A rule with no level counts as medium. A per-rule override set in the library wins (it belongs to one rule id and is not carried to a new version). Severity is fixed when the alert is made.",
          severity_levels: [{ level: "critical", severity: "critical" }, { level: "high", severity: "high" }, { level: "medium", severity: "medium" }, { level: "low", severity: "low" }, { level: "informational", severity: "low" }, { level: "(no level)", severity: "medium" }],
          urgency_rule: "Urgency is severity moved by the host's criticality: criticality 4 (critical asset) one band up, capped at critical; criticality 1 (minor asset) one band down, floored at low; 2 and 3 unchanged.",
          urgency_matrix: matrix,
          caps: [
            `Urgency is capped at ${CERT_CAP} when the rule's certificate does not verify or its gate did not pass.`,
            "A rule with no certificate (a correlation rule is authored, not bred) is not capped by this; its evidence reads \"no certificate: authored rule\" and is " + NO_CERTIFICATE_CONFIDENCE + ".",
          ],
          evidence_rule: "Evidence (the API field is confidence) measures how sure we are that the rule is right, not how bad the behaviour is: 0.5 x (1 - holdout upper95 / 1%) + 0.5 x dose recall, capped at 0.3 when the gate did not pass, 0.25 without a verifying certificate.",
          band_values: BAND_VALUE, weights: WEIGHTS, ring_weights: { shadow: RING_WEIGHT.shadow!, canary: RING_WEIGHT.canary!, enforce: RING_WEIGHT.enforce! },
          formula: "priority = round(100 x (0.55 urgency value + 0.25 evidence + 0.10 ring weight + 0.10 recurrence)). Urgency value: critical 1, high 0.75, medium 0.5, low 0.25. Ring weight: shadow 0.2, canary 0.5, enforce 1. Recurrence is 1 when the same rule fired on the same host and an earlier alert was resolved, else 0.",
          weights_note: "The weights are this product's choice. They are not a standard and no study sets them. Change them in the code, not in a setting, so a change shows in review.",
          sla_rule: "SLA timers key on urgency, with the same default minutes per band as before; the SLA table is edited per band.",
          model_changed: `Alerts made before ${MODEL_CHANGE_DATE} keep the severity the earlier model gave them (it mixed evidence with the asset); their urgency equals it and their basis says so.`,
          window_minutes: ctx.cfg.windowMinutes,
        };
      },
    });

    // ---- SLA ----
    const slaOut = (t: string) => A.slaTable(t);
    ctx.route({ method: "GET", url: "/v1/alerts/sla", role: "viewer", schema: { summary: "SLA minutes to first touch and to resolve, per urgency band", response: { 200: obj({ sla: slaConfig }) } }, handler(req) { return { sla: slaOut(T_(req)) }; } });
    ctx.route({
      method: "PUT", url: "/v1/alerts/sla", role: "admin",
      schema: { summary: "Set the SLA table (admin; business hours are off in v1)", body: obj({ sla: slaConfig }), response: { 200: obj({ sla: slaConfig, repriced: { type: "integer" } }) } },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const sla = (req.body as { sla: Record<Severity, { first_touch_min: number; resolve_min: number }> }).sla;
        for (const s of SEVERITIES) if (sla[s].resolve_min < sla[s].first_touch_min) throw refuse(400, "rejected", `Rejected. For ${s}, the time to resolve is shorter than the time to first touch.`);
        return ctx.store.tx(() => {
          const before = slaOut(t);
          for (const s of SEVERITIES) db.prepare("INSERT OR REPLACE INTO alerts_sla (tenant_id, severity, first_touch_min, resolve_min) VALUES (?,?,?,?)").run(t, s, sla[s].first_touch_min, sla[s].resolve_min);
          const n = A.reprice(t, actorName(p));
          ctx.record(p, "alerts.sla_changed", null, { before, after: sla, repriced: n });
          return { sla: slaOut(t), repriced: n };
        });
      },
    });

    // ---- assets ----
    const assetItem = obj({ glob: { type: "string" }, level: { type: "integer" } });
    ctx.route({ method: "GET", url: "/v1/alerts/assets", role: "viewer", schema: { summary: "Host criticality (glob to level 1-4; unlisted hosts are 2)", response: { 200: obj({ assets: { type: "array", items: assetItem }, default_level: { type: "integer" } }) } }, handler(req) { return { assets: A.assetTable(T_(req)), default_level: 2 }; } });
    ctx.route({
      method: "PUT", url: "/v1/alerts/assets", role: "admin",
      schema: { summary: "Replace the host criticality table (admin)", body: obj({ assets: { type: "array", maxItems: 200, items: obj({ glob: { type: "string", pattern: GLOB_RE.source }, level: { type: "integer", minimum: 1, maximum: 4 } }) } }), response: { 200: obj({ assets: { type: "array", items: assetItem }, repriced: { type: "integer" } }) } },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const list = (req.body as { assets: { glob: string; level: number }[] }).assets.map((a) => ({ glob: a.glob.toLowerCase(), level: a.level }));
        if (new Set(list.map((a) => a.glob)).size !== list.length) throw refuse(400, "rejected", "Rejected. A host pattern is listed twice.");
        return ctx.store.tx(() => {
          const before = A.assetTable(t); const at = nowIso();
          db.prepare("DELETE FROM alerts_asset WHERE tenant_id=?").run(t);
          for (const a of list) db.prepare("INSERT INTO alerts_asset (tenant_id, glob, level, updated_by, updated_at) VALUES (?,?,?,?,?)").run(t, a.glob, a.level, actorName(p), at);
          const n = A.reprice(t, actorName(p));
          ctx.record(p, "alerts.assets_changed", null, { before: before.length, after: list.length, repriced: n });
          return { assets: A.assetTable(t), repriced: n };
        });
      },
    });

    // ---- suppressions ----
    const scopeOf = (s: { rule_id?: string; host_glob?: string; conditions?: Condition[] }): Scope => {
      if (!s.rule_id && !s.host_glob && !s.conditions?.length) throw refuse(400, "rejected", "Rejected. A suppression needs a rule, a host pattern or a field condition; one that matches everything is refused.");
      if (s.host_glob && s.host_glob.replace(/\*/g, "") === "") throw refuse(400, "rejected", "Rejected. A host pattern of only wildcards matches every host.");
      return { ...(s.rule_id ? { rule_id: s.rule_id } : {}), ...(s.host_glob ? { host_glob: s.host_glob.toLowerCase() } : {}), ...(s.conditions?.length ? { conditions: s.conditions } : {}) };
    };
    const suppView = (r: SuppRow, t: string, nowMs = Date.now()) => {
      const s = JSON.parse(r.scope) as Scope;
      return { id: r.id, name: r.name, scope: { rule_id: s.rule_id ?? null, host_glob: s.host_glob ?? null, conditions: s.conditions ?? [] }, reason: r.reason, expires_at: r.expires_at, created_by: r.created_by, created_at: r.created_at,
        state: r.deleted_at ? "deleted" : r.expired_at || Date.parse(r.expires_at) <= nowMs ? "expired" : "active",
        hidden_alerts: (db.prepare("SELECT COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND suppression_id=?").get(t, r.id) as { c: number }).c };
    };
    ctx.route({
      method: "GET", url: "/v1/alerts/suppressions", role: "viewer",
      schema: { summary: "Suppression rules, newest first", response: { 200: obj({ suppressions: { type: "array", items: suppressionItem } }) } },
      handler(req) { const t = T_(req); return { suppressions: (db.prepare("SELECT * FROM alerts_suppression WHERE tenant_id=? ORDER BY created_at DESC, id LIMIT 200").all(t) as unknown as SuppRow[]).map((r) => suppView(r, t)) }; },
    });
    ctx.route({
      method: "POST", url: "/v1/alerts/suppressions/preview", role: "analyst",
      schema: { summary: "What a suppression would have hidden (analyst)", description: "Open alerts counted from the queue; events counted by an exact scan of stored history through the core's retrohunt (so hits that predate the queue count). Refused, not reported smaller, if the scan could not check every event.", body: obj({ scope: scopeSchema }), response: { 200: obj({ preview_id: { type: "string" }, expires_in_s: { type: "integer" }, result: previewResult }) } },
      async handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const s = scopeOf((req.body as { scope: Scope }).scope);
        const result = await A.preview(t, s);
        const id = newId("pv");
        ctx.store.tx(() => {
          db.prepare("INSERT INTO alerts_preview (tenant_id, id, spec_sha256, result, created_by, created_at) VALUES (?,?,?,?,?,?)").run(t, id, sha256(canonScope(s)), JSON.stringify(result), actorName(p), nowIso());
          ctx.record(p, "alerts.suppression_previewed", id, { spec_sha256: sha256(canonScope(s)), past_alerts_hidden: result.past_alerts_hidden, events_matched: result.events_matched });
        });
        return { preview_id: id, expires_in_s: PREVIEW_TTL_MS / 1000, result };
      },
    });
    ctx.route({
      method: "POST", url: "/v1/alerts/suppressions", role: "approver",
      schema: {
        summary: "Save a suppression, from a preview made in the last 10 minutes (approver)",
        description: "Hides detections, so it is an approver's act and a security ledger entry. It expires (at most 90 days) and cannot be saved without a preview of the same scope.",
        body: obj({ name: { type: "string", minLength: 3, maxLength: 120 }, scope: scopeSchema, expires_at: { type: "string", format: "date-time" }, reason: { type: "string", minLength: 10, maxLength: 500 }, preview_id: { type: "string", pattern: "^pv_[0-9a-f]{12}$" } }),
        response: { 201: obj({ suppression: suppressionItem, hidden_now: { type: "integer" }, previewed_hidden: { type: "integer" } }) },
      },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req);
        const b = req.body as { name: string; scope: Scope; expires_at: string; reason: string; preview_id: string };
        const s = scopeOf(b.scope);
        const exp = Date.parse(b.expires_at);
        if (!Number.isFinite(exp) || exp <= Date.now()) throw refuse(400, "rejected", "Rejected. The expiry must be a time in the future.");
        if (exp > Date.now() + 90 * 86_400_000) throw refuse(400, "rejected", "Rejected. A suppression lasts at most 90 days. Renew it after reviewing it.");
        const pv = db.prepare("SELECT * FROM alerts_preview WHERE tenant_id=? AND id=?").get(t, b.preview_id) as { spec_sha256: string; result: string; created_at: string } | undefined;
        if (!pv || Date.now() - Date.parse(pv.created_at) > PREVIEW_TTL_MS) throw refuse(409, "preview_required", "Not saved. A suppression is saved only after a preview made in the last 10 minutes. Run the preview again.");
        if (pv.spec_sha256 !== sha256(canonScope(s))) throw refuse(409, "preview_mismatch", "Not saved. The preview was for a different scope. Preview this scope, then save.");
        const previewed = (JSON.parse(pv.result) as { past_alerts_hidden: number }).past_alerts_hidden;
        const out = ctx.store.tx(() => {
          const id = newId("sp"); const at = nowIso();
          db.prepare("INSERT INTO alerts_suppression (tenant_id, id, name, scope, reason, expires_at, created_by, created_at, deleted_at, expired_at) VALUES (?,?,?,?,?,?,?,?,NULL,NULL)").run(t, id, b.name.trim(), JSON.stringify(s), b.reason.trim(), iso(exp), actorName(p), at);
          const past = A.pastMatches(t, s).hidden;
          for (const a of past) {
            db.prepare("UPDATE alerts_alert SET status='suppressed', suppression_id=?, updated_at=? WHERE tenant_id=? AND id=?").run(id, at, t, a.id);
            A.history(t, a.id, actorName(p), "status", a.status, "suppressed", at);
          }
          ctx.record(p, "alerts.suppression_created", id, { name: b.name.trim(), scope: s, expires_at: iso(exp), reason: b.reason.trim(), preview_id: b.preview_id, previewed_hidden: previewed, hidden_now: past.length });
          return { id, hidden: past.length };
        });
        reply.status(201);
        return { suppression: suppView(db.prepare("SELECT * FROM alerts_suppression WHERE tenant_id=? AND id=?").get(t, out.id) as unknown as SuppRow, t), hidden_now: out.hidden, previewed_hidden: previewed };
      },
    });
    ctx.route({
      method: "DELETE", url: "/v1/alerts/suppressions/:id", role: "approver",
      schema: { summary: "Delete a suppression; the alerts it hid return to the queue as new (approver)", params: idParams, response: { 200: obj({ id: { type: "string" }, released_alerts: { type: "integer" } }) } },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req);
        const { id } = req.params as { id: string };
        return ctx.store.tx(() => {
          const r = db.prepare("SELECT * FROM alerts_suppression WHERE tenant_id=? AND id=?").get(t, id) as unknown as SuppRow | undefined;
          if (!r) throw refuse(404, "not_found", "No such suppression.");
          if (r.deleted_at) throw refuse(409, "already_deleted", "Not changed. That suppression is already deleted.");
          const at = nowIso();
          db.prepare("UPDATE alerts_suppression SET deleted_at=? WHERE tenant_id=? AND id=?").run(at, t, id);
          const n = A.release(t, id, actorName(p), at);
          ctx.record(p, "alerts.suppression_deleted", id, { name: r.name, released_alerts: n });
          return { id, released_alerts: n };
        });
      },
    });
  },
  api(ctx) {
    const A = impls.get(ctx)!;
    return { drain: A.drain, sweep: A.sweep, adoptEarlierRows: A.adoptEarlierRows };
  },
});
