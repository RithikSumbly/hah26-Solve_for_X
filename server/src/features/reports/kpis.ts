/**
 * The KPI computations. Pure functions of the database, a period and a clock, so a test can fix all three. A figure is a number with
 * its n; a median over nothing is null, never zero; a case that has not reached a stage is counted as censored, not averaged in.
 * Features whose tables are absent give a table marked unavailable. Reads only; nothing here writes.
 */
import type { FeatureDb, ServiceFacade } from "../runtime.ts";
import { link, SCOPE, val, type Cell, type CellValue, type ReportData, type Table, type Volume } from "./model.ts";

const OPEN = ["new", "acknowledged", "investigating"];
const STATUSES = ["new", "acknowledged", "investigating", "resolved", "suppressed"];
const DAY = 86_400_000;
const MAX_ROWS = 500;
const iso = (ms: number) => new Date(ms).toISOString();

/** Median (mean of the middle pair for an even n) and nearest-rank p90 of a list of numbers; null for an empty list. */
export function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}
export function p90(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length, Math.max(1, Math.ceil(0.9 * s.length))) - 1]!;
}
const round1 = (n: number | null) => (n === null ? null : Math.round(n * 10) / 10);
const secs = (a: string | null, b: string | null): number | null => {
  if (!a || !b) return null;
  const x = Date.parse(a), y = Date.parse(b);
  return Number.isFinite(x) && Number.isFinite(y) ? (y - x) / 1000 : null;
};

export interface Period { from: string; to: string }
export interface Env { db: FeatureDb; tenant: string; now: number; projectBaseRate: ServiceFacade["projectBaseRate"] }

const has = (db: FeatureDb, name: string) => !!db.prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?").get(name);
const gone = (id: string, title: string, source: string, why: string): Table => ({ id, title, method: "", source, columns: [], rows: [], unavailable: why });

/** Parses `from`/`to` (a date or a date-time, UTC). `to` is exclusive. Refuses a bad or over-long period with the reason. */
export function parsePeriod(from: string | undefined, to: string | undefined, now: number): { ok: true; p: Period } | { ok: false; message: string } {
  const parse = (s: string) => (/^\d{4}-\d{2}-\d{2}$/.test(s) ? Date.parse(`${s}T00:00:00.000Z`) : Date.parse(s));
  const t = to ? parse(to) : now;
  const f = from ? parse(from) : t - 7 * DAY;
  if (!Number.isFinite(t) || !Number.isFinite(f)) return { ok: false, message: "Rejected. `from` and `to` must be dates (2026-11-01) or UTC date-times." };
  if (f >= t) return { ok: false, message: "Rejected. `from` must be earlier than `to`." };
  if (t - f > 366 * DAY) return { ok: false, message: "Rejected. A report covers at most 366 days; pick a shorter period." };
  return { ok: true, p: { from: iso(f), to: iso(t) } };
}

// ---- alerts -------------------------------------------------------------------------------------------------------------------

function alertTables(e: Env, p: Period): Table[] {
  if (!has(e.db, "alerts_alert")) return ["alerts_status", "alerts_age", "detection_latency", "feedback"].map((id) => gone(id, id, "alerts", "The alerts feature is not running on this service."));
  const { db, tenant } = e;
  const byStatus = new Map((db.prepare("SELECT status k, COUNT(*) c FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND created_at>=? AND created_at<? GROUP BY status").all(tenant, p.from, p.to) as { k: string; c: number }[]).map((r) => [r.k, r.c]));
  const status: Table = {
    id: "alerts_status", title: "Alerts opened in the period, by status now",
    method: "Alerts (not shadow signals) first created inside the period, counted by the status they have now.", source: "/v1/alerts",
    columns: ["status", "alerts"],
    rows: STATUSES.map((s) => [s, link(byStatus.get(s) ?? 0, `/v1/alerts?status=${s}`)]),
  };
  const open = db.prepare(`SELECT first_seen, COALESCE(urgency, severity) AS urgency FROM alerts_alert WHERE tenant_id=? AND kind='alert' AND created_at>=? AND created_at<? AND status IN (${OPEN.map(() => "?").join(",")}) LIMIT 20000`).all(tenant, p.from, p.to, ...OPEN) as { first_seen: string; urgency: string }[];
  const buckets = [["under 1 hour", 3_600_000], ["under 1 day", DAY], ["under 7 days", 7 * DAY], ["7 days or older", Infinity]] as const;
  const counts = buckets.map(() => ({ n: 0, high: 0 }));
  for (const a of open) {
    const age = e.now - Date.parse(a.first_seen);
    const i = buckets.findIndex(([, lim]) => age < lim);
    const c = counts[i < 0 ? buckets.length - 1 : i]!;
    c.n++;
    if (a.urgency === "high" || a.urgency === "critical") c.high++;
  }
  const age: Table = {
    id: "alerts_age", title: "Open alerts from the period, by age",
    method: "Alerts first created inside the period that are still new, acknowledged or investigating, aged from the first event they cover to the moment the report was made. Open at high urgency is urgency high or critical (the rule's level moved by the host's criticality), not the rule's severity.",
    source: "/v1/alerts", columns: ["age", "open", "open_high_urgency"],
    rows: buckets.map(([name], i) => [name, link(counts[i]!.n, "/v1/alerts?status=new"), counts[i]!.high]),
  };
  // Detection latency: the first covered event's own UtcTime to the moment its alert was opened.
  const lat = db.prepare(
    `SELECT a.created_at, (SELECT MIN(json_extract(ev.json,'$.UtcTime')) FROM alerts_hit h JOIN events ev ON ev.id=h.event_id WHERE h.tenant_id=a.tenant_id AND h.alert_id=a.id) ut
     FROM alerts_alert a WHERE a.tenant_id=? AND a.kind='alert' AND a.created_at>=? AND a.created_at<? LIMIT 20000`).all(tenant, p.from, p.to) as { created_at: string; ut: string | null }[];
  const xs: number[] = [];
  let skipped = 0;
  for (const r of lat) {
    const t = typeof r.ut === "string" ? Date.parse(r.ut.replace(" ", "T") + (/[zZ]|[+-]\d\d:?\d\d$/.test(r.ut) ? "" : "Z")) : NaN;
    const d = Number.isFinite(t) ? (Date.parse(r.created_at) - t) / 1000 : NaN;
    if (Number.isFinite(d) && d >= 0) xs.push(d); else skipped++;
  }
  const detection: Table = {
    id: "detection_latency", title: "Detection latency: event time to alert",
    method: "For each alert opened in the period: seconds from the earliest covered event's own UtcTime to the alert's creation. Alerts whose event is gone, has no readable time, or is dated after the alert are left out and counted.",
    source: "/v1/alerts", columns: ["measure", "seconds", "n", "left_out"],
    rows: [["median", round1(median(xs)), link(xs.length, "/v1/alerts"), skipped], ["p90", round1(p90(xs)), link(xs.length, "/v1/alerts"), skipped]],
  };
  const fb = db.prepare("SELECT rule_id, verdict, COUNT(*) c FROM alerts_feedback WHERE tenant_id=? AND ts>=? AND ts<? GROUP BY rule_id, verdict").all(tenant, p.from, p.to) as { rule_id: string; verdict: string; c: number }[];
  const per = new Map<string, { tp: number; fp: number }>();
  for (const r of fb) {
    const x = per.get(r.rule_id) ?? { tp: 0, fp: 0 };
    if (r.verdict === "false_positive") x.fp += r.c; else x.tp += r.c;
    per.set(r.rule_id, x);
  }
  const certOf = db.prepare("SELECT certificate_id c FROM rules WHERE id=?");
  const feedback: Table = {
    id: "feedback", title: "False-positive feedback per rule",
    method: "Verdicts analysts gave on this rule's alerts inside the period. Rate is false positives over all verdicts; with few verdicts it is a count, not a rate to trust.",
    source: "/v1/alerts/feedback", columns: ["rule", "certificate", "verdicts", "false_positive", "true_positive", "false_positive_rate"],
    rows: [...per.entries()].sort((a, b) => b[1].fp - a[1].fp || b[1].tp - a[1].tp || (a[0] < b[0] ? -1 : 1)).slice(0, MAX_ROWS).map(([rule, x]) => {
      const c = (certOf.get(rule) as { c: string | null } | undefined)?.c ?? null;
      return [link(rule, `/v1/rules/${rule}`), c ? link(c, `/v1/certificates/${c}`) : null, x.fp + x.tp, x.fp, x.tp, Math.round((x.fp / (x.fp + x.tp)) * 1000) / 1000];
    }),
  };
  return [status, age, detection, feedback];
}

// ---- incident to shadow and to enforce ------------------------------------------------------------------------------------------

function timingTables(e: Env, p: Period): Table[] {
  const { db } = e;
  const rows = db.prepare(
    `SELECT r.id rule_id, r.response_id, r.certificate_id, rs.created_at opened,
       (SELECT MIN(h.ts) FROM ring_history h WHERE h.rule_id=r.id AND h.action='created') shadow_at,
       (SELECT MIN(h.ts) FROM ring_history h WHERE h.rule_id=r.id AND h.action='promote' AND h.to_ring='enforce') enforce_at
     FROM rules r JOIN responses rs ON rs.id=r.response_id WHERE rs.created_at>=? AND rs.created_at<? ORDER BY rs.created_at, r.id LIMIT 5000`).all(p.from, p.to) as { rule_id: string; response_id: string; certificate_id: string | null; opened: string; shadow_at: string | null; enforce_at: string | null }[];
  // One row per incident: the earliest shadow and the earliest enforce among the rules it produced.
  const inc = new Map<string, { opened: string; rule: string; cert: string | null; shadow: string | null; enforce: string | null }>();
  for (const r of rows) {
    const cur = inc.get(r.response_id);
    if (!cur) { inc.set(r.response_id, { opened: r.opened, rule: r.rule_id, cert: r.certificate_id, shadow: r.shadow_at, enforce: r.enforce_at }); continue; }
    if (r.shadow_at && (!cur.shadow || r.shadow_at < cur.shadow)) { cur.shadow = r.shadow_at; cur.rule = r.rule_id; cur.cert = r.certificate_id; }
    if (r.enforce_at && (!cur.enforce || r.enforce_at < cur.enforce)) cur.enforce = r.enforce_at;
  }
  const list = [...inc.entries()].map(([id, x]) => ({ id, ...x, toShadow: secs(x.opened, x.shadow), toEnforce: secs(x.opened, x.enforce) }));
  const sh = list.map((x) => x.toShadow).filter((x): x is number => x !== null && x >= 0);
  const en = list.map((x) => x.toEnforce).filter((x): x is number => x !== null && x >= 0);
  const notEnforced = list.filter((x) => x.toEnforce === null).length;
  const summary: Table = {
    id: "incident_timing", title: "Time from incident to shadow and to enforce",
    method: "An incident is an immune response that produced a rule, opened inside the period. Shadow is the rule's `created` ring entry; enforce is its promotion to enforce. Incidents not yet enforced are counted as censored and left out of the enforce figures, never averaged in as zero. Median is the middle value (mean of the middle pair when n is even); p90 is nearest-rank.",
    source: "/v1/responses, /v1/rules/:id (ring history)", columns: ["stage", "median_s", "p90_s", "n", "not_yet_reached"],
    rows: [["incident to shadow", round1(median(sh)), round1(p90(sh)), link(sh.length, "/v1/responses"), list.length - sh.length], ["incident to enforce", round1(median(en)), round1(p90(en)), link(en.length, "/v1/responses"), notEnforced]],
  };
  const detail: Table = {
    id: "incident_timing_rows", title: "Incidents behind those figures",
    method: "One row per incident, newest limit applied; seconds are blank where the stage has not been reached.", source: "/v1/responses",
    columns: ["incident", "rule", "certificate", "opened", "shadow_at", "enforce_at", "to_shadow_s", "to_enforce_s"],
    rows: list.slice(0, MAX_ROWS).map((x) => [link(x.id, `/v1/responses/${x.id}`), link(x.rule, `/v1/rules/${x.rule}`), x.cert ? link(x.cert, `/v1/certificates/${x.cert}`) : null, x.opened, x.shadow, x.enforce, x.toShadow, x.toEnforce]),
  };
  const ap = approvalTable(e, p);
  return [summary, detail, ap];
}

function approvalTable(e: Env, p: Period): Table {
  const { db } = e;
  const nowIso = iso(e.now);
  const waiting = db.prepare("SELECT rule_id, approver, issued_at, expires_at FROM approvals WHERE status='issued' AND expires_at>? ORDER BY issued_at LIMIT ?").all(nowIso, MAX_ROWS) as { rule_id: string; approver: string; issued_at: string; expires_at: string }[];
  const used = db.prepare("SELECT issued_at, used_at FROM approvals WHERE status='used' AND used_at>=? AND used_at<? LIMIT 20000").all(p.from, p.to) as { issued_at: string; used_at: string }[];
  const waits = used.map((u) => secs(u.issued_at, u.used_at)).filter((x): x is number => x !== null && x >= 0);
  return {
    id: "approvals", title: "Approvals waiting",
    method: "Signed approvals issued and neither used, withdrawn nor expired at the moment the report was made (one row each), then a final row: approvals presented inside the period and the median seconds between issue and use.",
    source: "/v1/approvals", columns: ["rule", "approver", "issued_at", "expires_at", "waited_median_s", "used_in_period"],
    rows: [
      ...waiting.map((a): Cell[] => [link(a.rule_id, `/v1/rules/${a.rule_id}`), a.approver, a.issued_at, a.expires_at, null, null]),
      [`${waiting.length} waiting now`, null, null, null, round1(median(waits)), waits.length],
    ],
  };
}

// ---- cases -----------------------------------------------------------------------------------------------------------------------

function caseTables(e: Env, p: Period): Table[] {
  if (!has(e.db, "cases_case")) return [gone("cases", "Cases", "cases", "The cases feature is not running on this service.")];
  const { db, tenant } = e;
  const opened = (db.prepare("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND created_at>=? AND created_at<?").get(tenant, p.from, p.to) as { c: number }).c;
  const closed = db.prepare("SELECT id, number, outcome, created_at, closed_at FROM cases_case WHERE tenant_id=? AND closed_at>=? AND closed_at<? ORDER BY closed_at LIMIT 5000").all(tenant, p.from, p.to) as { id: string; number: number; outcome: string | null; created_at: string; closed_at: string }[];
  const still = (db.prepare("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND closed_at IS NULL AND created_at<?").get(tenant, p.to) as { c: number }).c;
  const ttc = closed.map((c) => secs(c.created_at, c.closed_at)).filter((x): x is number => x !== null && x >= 0);
  return [{
    id: "cases", title: "Cases opened and closed",
    method: "Cases created inside the period, cases closed inside the period (whenever they were opened), and the seconds from creation to close for those. Still open counts cases created before the end of the period with no close.",
    source: "/v1/cases", columns: ["measure", "value", "n"],
    rows: [["opened", link(opened, "/v1/cases"), opened], ["closed", link(closed.length, "/v1/cases?status=closed"), closed.length], ["still open", link(still, "/v1/cases"), still], ["time to close, median (s)", round1(median(ttc)), ttc.length], ["time to close, p90 (s)", round1(p90(ttc)), ttc.length]],
  }, {
    id: "cases_closed", title: "Cases closed in the period", method: "One row per case closed inside the period.", source: "/v1/cases",
    columns: ["case", "number", "outcome", "opened", "closed", "time_to_close_s"],
    rows: closed.slice(0, MAX_ROWS).map((c) => [link(c.id, `/v1/cases/${c.id}`), c.number, c.outcome, c.created_at, c.closed_at, secs(c.created_at, c.closed_at)]),
  }];
}

// ---- rule health -----------------------------------------------------------------------------------------------------------------

function healthTable(e: Env, p: Period): Table {
  if (!has(e.db, "health_state")) return gone("rule_health", "Rule health", "health", "The health feature is not running on this service.");
  const { db, tenant } = e;
  const st = db.prepare("SELECT state k, COUNT(*) c FROM health_state WHERE tenant_id=? AND scope='rule' GROUP BY state").all(tenant) as { k: string; c: number }[];
  const ctr = db.prepare("SELECT COALESCE(SUM(evals),0) ev, COALESCE(SUM(errors),0) er, COALESCE(SUM(timeouts),0) t FROM rule_eval_counters WHERE hour>=? AND hour<?").get(p.from.slice(0, 13), p.to.slice(0, 13)) as { ev: number; er: number; t: number };
  return {
    id: "rule_health", title: "Rule health", source: "/v1/health/rules",
    method: "Rules by their health state now, then evaluation counters summed over the hours of the period (events tested against bred rules, rule errors, workers stopped for time).",
    columns: ["measure", "value"],
    rows: [...["healthy", "degraded", "silent", "failed", "new"].map((s): Cell[] => [`rules ${s}`, link(st.find((r) => r.k === s)?.c ?? 0, `/v1/health/rules?state=${s}`)]), ["evaluations in period", ctr.ev], ["rule errors in period", ctr.er], ["rule timeouts in period", ctr.t]],
  };
}

// ---- coverage ------------------------------------------------------------------------------------------------------------------

export function techniquesOfYaml(text: string): string[] {
  const out = new Set<string>();
  let inTags = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^tags\s*:/.test(line)) {
      inTags = true;
      for (const m of line.matchAll(/attack\.t\d{4}(?:\.\d{3})?/gi)) out.add(m[0].slice(7).toUpperCase());
      continue;
    }
    if (!inTags) continue;
    const item = line.match(/^\s*-\s*['"]?([^'"#\s]+)/);
    if (item) { const m = item[1]!.match(/^attack\.(t\d{4}(?:\.\d{3})?)$/i); if (m) out.add(m[1]!.toUpperCase()); continue; }
    if (/^\S/.test(line)) inTags = false;
  }
  return [...out];
}

/** The live bred rules' techniques by ring, now: `{technique, ring, rules}` plus how many rules record none. */
export function currentCoverage(db: FeatureDb): { rows: { technique: string; ring: string; rules: number }[]; live: number; unmapped: number } {
  const rules = db.prepare("SELECT yaml, ring FROM rules WHERE retired=0 ORDER BY created_at, rowid LIMIT 5000").all() as { yaml: string; ring: string }[];
  const count = new Map<string, number>();
  let unmapped = 0;
  for (const r of rules) {
    const ts = techniquesOfYaml(r.yaml);
    if (!ts.length) unmapped++;
    for (const t of ts) count.set(`${t}|${r.ring}`, (count.get(`${t}|${r.ring}`) ?? 0) + 1);
  }
  return { rows: [...count.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, rules]) => { const [technique, ring] = k.split("|") as [string, string]; return { technique, ring, rules }; }), live: rules.length, unmapped };
}

/** Writes the day's coverage rows once. Returns true when it wrote them, false when the day already had its snapshot. */
export function takeSnapshot(db: FeatureDb, tenant: string, now: number, tx: <T>(f: () => T) => T): boolean {
  const day = iso(now).slice(0, 10);
  if (db.prepare("SELECT 1 FROM reports_snapshot_day WHERE tenant_id=? AND day=?").get(tenant, day)) return false;
  const cov = currentCoverage(db);
  const at = iso(now);
  tx(() => {
    for (const r of cov.rows) db.prepare("INSERT OR IGNORE INTO reports_snapshot (tenant_id, day, technique, ring, rules, taken_at) VALUES (?,?,?,?,?,?)").run(tenant, day, r.technique, r.ring, r.rules, at);
    db.prepare("INSERT OR IGNORE INTO reports_snapshot_day (tenant_id, day, taken_at, live_rules, unmapped_rules) VALUES (?,?,?,?,?)").run(tenant, day, at, cov.live, cov.unmapped);
  });
  return true;
}

function coverageTables(e: Env, p: Period): Table[] {
  const { db, tenant } = e;
  const days = db.prepare("SELECT day, live_rules, unmapped_rules FROM reports_snapshot_day WHERE tenant_id=? AND day>=? AND day<=? ORDER BY day LIMIT 400").all(tenant, p.from.slice(0, 10), iso(Date.parse(p.to) - 1).slice(0, 10)) as { day: string; live_rules: number; unmapped_rules: number }[];
  const rows = db.prepare("SELECT day, technique, ring, rules FROM reports_snapshot WHERE tenant_id=? AND day>=? AND day<=? ORDER BY day, technique, ring LIMIT 200000").all(tenant, p.from.slice(0, 10), iso(Date.parse(p.to) - 1).slice(0, 10)) as { day: string; technique: string; ring: string; rules: number }[];
  const byDay = new Map<string, { t: Set<string>; ring: Record<string, Set<string>> }>();
  for (const r of rows) {
    const d = byDay.get(r.day) ?? { t: new Set(), ring: { shadow: new Set(), canary: new Set(), enforce: new Set() } };
    d.t.add(r.technique);
    (d.ring[r.ring] ??= new Set()).add(r.technique);
    byDay.set(r.day, d);
  }
  const trend: Table = {
    id: "coverage_trend", title: "ATT&CK coverage over time (Mithridate's own rules)",
    method: "A snapshot job stores, once a day, how many live bred rules carry each attack.tNNNN tag in each ring. Techniques are only what a rule's own tags record. Days before the first snapshot do not exist and are not filled in; the SigmaHQ ruleset is shown on the Coverage page, not here.",
    source: "/v1/coverage", columns: ["day", "techniques", "in_shadow", "in_canary", "in_enforce", "live_rules", "rules_without_technique"],
    rows: days.map((d) => { const x = byDay.get(d.day); return [d.day, link(x?.t.size ?? 0, "/v1/coverage"), x?.ring["shadow"]?.size ?? 0, x?.ring["canary"]?.size ?? 0, x?.ring["enforce"]?.size ?? 0, d.live_rules, d.unmapped_rules]; }),
  };
  const last = days.length ? days[days.length - 1]!.day : null;
  const latest: Table = {
    id: "coverage_techniques", title: last ? `Techniques at the latest snapshot (${last})` : "Techniques at the latest snapshot",
    method: "Rules per technique and ring on the latest snapshot day inside the period.", source: "/v1/coverage", columns: ["technique", "ring", "rules"],
    rows: rows.filter((r) => r.day === last).map((r) => [r.technique, r.ring, r.rules]),
  };
  return [trend, latest];
}

// ---- volume and base rate -------------------------------------------------------------------------------------------------------

export function measureVolume(db: FeatureDb, p: Period, now: number): Volume {
  const to = Math.min(Date.parse(p.to), now);
  const from = Date.parse(p.from);
  const events = (db.prepare("SELECT COUNT(*) c FROM events WHERE received_at>=? AND received_at<?").get(p.from, iso(to)) as { c: number }).c;
  const perDay = db.prepare("SELECT substr(received_at,1,10) d, COUNT(*) c FROM events WHERE received_at>=? AND received_at<? GROUP BY d ORDER BY c DESC, d LIMIT 400").all(p.from, iso(to)) as { d: string; c: number }[];
  const days = Math.max(0, (to - from) / DAY);
  return { events, days: Math.round(days * 1000) / 1000, mean_per_day: events > 0 && days > 0 ? events / days : null, peak_day: perDay[0]?.d ?? null, peak_per_day: perDay[0]?.c ?? null };
}

function baseRateTable(e: Env, vol: Volume): Table {
  const { db } = e;
  const rules = db.prepare("SELECT id, ring, certificate_id FROM rules WHERE retired=0 AND ring IN ('canary','enforce') ORDER BY ring DESC, created_at, id LIMIT 2000").all() as { id: string; ring: string; certificate_id: string | null }[];
  const certQ = db.prepare("SELECT json FROM certificates WHERE id=?");
  const rows: Cell[][] = rules.map((r) => {
    let hold: { events: number; hits: number } | null = null;
    try {
      const j = r.certificate_id ? (certQ.get(r.certificate_id) as { json: string } | undefined) : undefined;
      const h = j ? (JSON.parse(j.json) as { body?: { metrics?: { holdout?: { events?: unknown; hits?: unknown } } } }).body?.metrics?.holdout : undefined;
      if (h && Number.isInteger(h.events) && Number.isInteger(h.hits) && (h.hits as number) <= (h.events as number)) hold = { events: h.events as number, hits: h.hits as number };
    } catch { /* unreadable certificate: no bound */ }
    const rule = link(r.id, `/v1/rules/${r.id}`);
    const cert = r.certificate_id ? link(r.certificate_id, `/v1/certificates/${r.certificate_id}`) : null;
    const proof = link("proof", `/v1/log/proof/${r.id}`);
    if (!hold) return [rule, r.ring, cert, proof, null, null, null, null, null, null];
    const at = (perDay: number | null) => (perDay === null ? null : e.projectBaseRate(hold!.hits, hold!.events, perDay).falseAlertsPerDayUpper);
    const pr = e.projectBaseRate(hold.hits, hold.events, 0);
    return [rule, r.ring, cert, proof, hold.events, hold.hits, pr.upper95, pr.upper95Method, at(vol.mean_per_day), at(vol.peak_per_day)];
  });
  return {
    id: "base_rate", title: "False alerts per day this rule could cause at this service's real volume (upper bound)",
    method: `Volume is measured from stored events: ${vol.mean_per_day === null ? "no events in the period, so no projection is made" : `${Math.round(vol.mean_per_day)} per day on average${vol.peak_per_day !== null ? `, ${vol.peak_per_day} on the busiest day (${vol.peak_day})` : ""}`}. Each figure is the engine's 95% one-sided upper bound on the per-event false-positive rate (rule of three when the holdout had no hits, Clopper-Pearson otherwise) from the rule's certificate holdout result, multiplied by that volume. It is an upper bound from lab data, not a forecast: the holdout is unique benign events from the lab, it says nothing about software that data never saw, and shadow mode on this service's own events is what measures the real rate.`,
    source: "certificates (metrics.holdout), events", columns: ["rule", "ring", "certificate", "transparency", "holdout_events", "holdout_hits", "upper95_rate_per_event", "bound_method", "false_alerts_per_day_at_mean_volume_upper", "false_alerts_per_day_at_peak_day_upper"],
    rows,
  };
}

// ---- the report ------------------------------------------------------------------------------------------------------------------

export function buildReport(e: Env, p: Period, by: string, head: { seq: number; hash: string } | null): ReportData {
  const vol = measureVolume(e.db, p, e.now);
  return {
    schema: "mithridate.report/1", period: p, generated_at: iso(e.now), generated_by: by, ledger_head: head, scope: SCOPE, volume: vol,
    tables: [...alertTables(e, p), ...timingTables(e, p), ...caseTables(e, p), healthTable(e, p), ...coverageTables(e, p), baseRateTable(e, vol)],
  };
}
export { val };
export type { CellValue };
