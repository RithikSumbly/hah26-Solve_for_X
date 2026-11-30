/** F8 reports: each KPI against fixture data with known answers, the base-rate numbers against the engine's projectBaseRate, the CSV and HTML exports, the snapshot job, roles, the ledger. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { defaultEngineEntry } from "../src/engine-adapter.ts";
import { baseRateOf, projectBaseRate as engineProject } from "../../engine/src/index.ts";
import { median, p90 } from "../src/features/reports/kpis.ts";
import { csvCell, inlineConsoleCss, tableCsv } from "../src/features/reports/render.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async (names = ["alerts", "cases", "health", "reports"]) => { const t = await makeFeatureApp(names, {}, { engineEntry: defaultEngineEntry() }); open.push(t); return t; };
const J = { "content-type": "application/json" };
const req = (t: T, method: string, url: string, who: Record<string, string>, body?: object) => t.app.inject({ method: method as "GET", url, headers: body ? { ...who, ...J } : who, ...(body ? { payload: JSON.stringify(body) } : {}) });
const api = (t: T) => (t.features as unknown as { entries: Map<string, { api: unknown }> }).entries.get("reports")!.api as {
  snapshotNow(now?: number): boolean; build(from: string, to: string, now?: number): { tables: { id: string; columns: string[]; rows: unknown[][]; unavailable?: string }[]; volume: { events: number; days: number; mean_per_day: number | null; peak_per_day: number | null; peak_day: string | null } };
};
const val = (c: unknown) => (c !== null && typeof c === "object" ? (c as { v: unknown }).v : c);
const tbl = (t: T, id: string, from = "2026-03-01", to = "2026-03-08", now = NOW) => {
  const x = api(t).build(from, to, now).tables.find((q) => q.id === id)!;
  return { ...x, rows: x.rows.map((r) => r.map(val)), raw: x.rows };
};
const NOW = Date.parse("2026-03-10T00:00:00.000Z");
const at = (iso: string, plusS = 0) => new Date(Date.parse(iso) + plusS * 1000).toISOString();

let n = 0;
const hex = () => (++n).toString(16).padStart(12, "0");

/** Fixture with known answers (see the expectations in each test). */
function seed(t: T) {
  const db = t.db;
  const run = (sql: string, ...a: (string | number | null)[]) => db.prepare(sql).run(...a);
  const yaml = (title: string, tag: string | null) => `title: ${title}\n${tag ? `tags:\n  - attack.${tag}\n` : ""}detection:\n  contains: ${title}\n`;
  const rules: Record<string, { id: string; ring: string }> = {};
  // Incidents: opened 2026-03-02T00:00:00Z; shadow after 100/200/300/400 s; A and B enforced after 1000 and 3000 s; C and D not.
  const t0 = "2026-03-02T00:00:00.000Z";
  const spec: [string, number, number | null, string, string | null][] = [["A", 100, 1000, "enforce", "t1197"], ["B", 200, 3000, "canary", "t1059.001"], ["C", 300, null, "shadow", "t1197"], ["D", 400, null, "shadow", null]];
  for (const [k, sh, en, ring, tag] of spec) {
    const rid = `resp_${k}`;
    run("INSERT INTO responses (id, created_at, finished_at, status, event_ids) VALUES (?,?,?,?,?)", rid, t0, at(t0, 50), "complete", "[]");
    const id = `mth-${k.toLowerCase().repeat(12)}`;
    run("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at) VALUES (?,?,?,?,?,?,?)", id, rid, yaml(k, tag), k, ring, k === "A" ? "cert_a" : k === "B" ? "cert_b" : null, at(t0, sh));
    run("INSERT INTO ring_history (rule_id, ts, action, from_ring, to_ring, actor) VALUES (?,?,?,?,?,?)", id, at(t0, sh), "created", null, "shadow", "engine");
    if (en !== null) run("INSERT INTO ring_history (rule_id, ts, action, from_ring, to_ring, actor) VALUES (?,?,?,?,?,?)", id, at(t0, en), "promote", "canary", "enforce", "ann");
    rules[k] = { id, ring };
  }
  // An incident outside the period must not count.
  run("INSERT INTO responses (id, created_at, status, event_ids) VALUES (?,?,?,?)", "resp_E", "2026-02-01T00:00:00.000Z", "complete", "[]");
  run("INSERT INTO rules (id, response_id, yaml, title, ring, created_at) VALUES (?,?,?,?,?,?)", "mth-eeeeeeeeeeee", "resp_E", yaml("E", null), "E", "shadow", "2026-02-01T00:00:10.000Z");
  run("INSERT INTO ring_history (rule_id, ts, action, to_ring, actor) VALUES (?,?,?,?,?)", "mth-eeeeeeeeeeee", "2026-02-01T00:00:10.000Z", "created", "shadow", "engine");
  // Certificates: A held out 0 hits of 1000 (rule of three); B 2 hits of 1000 (Clopper-Pearson).
  run("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)", "cert_a", rules["A"]!.id, JSON.stringify({ body: { metrics: { holdout: { events: 1000, hits: 0 } } } }), t0);
  run("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)", "cert_b", rules["B"]!.id, JSON.stringify({ body: { metrics: { holdout: { events: 1000, hits: 2 } } } }), t0);

  // Events: day 03-02 holds 7, day 03-03 holds 3 (the alert events are among them). 10 in all; the period is 7 days.
  const ev = (day: string, utc: string | null, i: number) => {
    const id = `ev_${hex()}`;
    run("INSERT INTO events (id, received_at, key_id, signature, json, disposition) VALUES (?,?,?,?,?,?)", id, `${day}T0${i % 9}:00:00.000Z`, "k", `sig${n}`, JSON.stringify(utc ? { UtcTime: utc, Computer: "h1" } : { Computer: "h1" }), "self");
    return id;
  };
  const e = (utc: string | null, day = "2026-03-02", i = 1) => ev(day, utc, i);
  const alerts: Record<string, string> = {};
  const alert = (k: string, status: string, firstSeen: string, urgency: string, utc: string | null, created: string, kind = "alert", severity = urgency) => {
    const id = `al_${hex()}`;
    alerts[k] = id;
    run("INSERT INTO alerts_alert (id,kind,dedup_key,rule_id,host,ring,source,status,severity,urgency,priority,confidence,criticality,hit_count,first_seen,last_seen,created_at,updated_at,first_touch_due,resolve_due) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
      id, kind, `dk${id}`, rules["A"]!.id, "h1", "canary", "rule", status, severity, urgency, 1, 0.5, 2, 1, firstSeen, firstSeen, created, created, created, created);
    if (utc) run("INSERT INTO alerts_hit (alert_id, event_id, ts) VALUES (?,?,?)", id, e(utc), created);
    return id;
  };
  // Statuses: new 2, acknowledged 1, investigating 1, resolved 2, suppressed 1 (a signal and an old alert are outside).
  alert("a1", "new", "2026-03-09T23:30:00.000Z", "high", "2026-03-02 00:00:00.000", "2026-03-02T00:00:30.000Z", "alert", "medium");       // latency 30, age 30 min; urgency high, severity medium
  alert("a2", "new", "2026-03-09T12:00:00.000Z", "low", "2026-03-02 00:00:00.000", "2026-03-02T00:01:00.000Z", "alert", "critical");        // 60, 12 h; urgency low, severity critical
  alert("a3", "investigating", "2026-03-05T00:00:00.000Z", "critical", "2026-03-02 00:00:00.000", "2026-03-02T00:01:30.000Z"); // 90, 5 d
  alert("a4", "resolved", "2026-03-02T00:00:00.000Z", "low", "2026-03-02 00:00:00.000", "2026-03-02T00:02:00.000Z");   // 120
  alert("a5", "resolved", "2026-03-02T00:00:00.000Z", "low", null, "2026-03-02T00:03:00.000Z");                         // no event: left out
  alert("a6", "suppressed", "2026-03-02T00:00:00.000Z", "low", "2026-03-02 00:10:00.000", "2026-03-02T00:00:00.000Z"); // event after the alert: left out
  alert("a7", "acknowledged", "2026-03-01T00:00:00.000Z", "medium", "2026-03-02 00:00:00.000", "2026-03-02T00:02:30.000Z"); // 150, 9 d
  alert("sig", "new", "2026-03-02T00:00:00.000Z", "high", null, "2026-03-02T00:00:00.000Z", "signal");
  alert("old", "new", "2026-02-01T00:00:00.000Z", "high", null, "2026-02-01T00:00:00.000Z");
  for (let i = 0; i < 2; i++) e(null, "2026-03-03", i);
  // Feedback: rule A three false positives and one true positive; rule B one true positive; one outside the period.
  const fb = (rule: string, v: string, ts: string) => run("INSERT INTO alerts_feedback (id, rule_id, alert_id, verdict, actor, ts) VALUES (?,?,?,?,?,?)", `fb_${hex()}`, rule, alerts["a1"]!, v, "ann", ts);
  for (let i = 0; i < 3; i++) fb(rules["A"]!.id, "false_positive", "2026-03-03T00:00:00.000Z");
  fb(rules["A"]!.id, "true_positive", "2026-03-03T00:00:00.000Z");
  fb(rules["B"]!.id, "true_positive", "2026-03-03T00:00:00.000Z");
  fb(rules["B"]!.id, "false_positive", "2026-02-03T00:00:00.000Z");

  // Cases: opened c1..c4 in the period; closed c1 3600 s, c2 7200 s, c3 10800 s later, c5 (opened before) 86400 s later; c4 open.
  const cs = (num: number, created: string, closed: string | null, outcome: string | null) => {
    const id = `case_${hex()}`;
    run("INSERT INTO cases_case (id, number, title, status, priority, created_by, outcome, created_at, updated_at, closed_at) VALUES (?,?,?,?,?,?,?,?,?,?)", id, num, `c${num}`, closed ? "closed" : "open", "high", "ann", outcome, created, created, closed);
    return id;
  };
  cs(1, "2026-03-02T00:00:00.000Z", "2026-03-02T01:00:00.000Z", "true_positive");
  cs(2, "2026-03-03T00:00:00.000Z", "2026-03-03T02:00:00.000Z", "false_positive");
  cs(3, "2026-03-04T00:00:00.000Z", "2026-03-04T03:00:00.000Z", "benign");
  cs(4, "2026-03-05T00:00:00.000Z", null, null);
  cs(5, "2026-02-28T00:00:00.000Z", "2026-03-01T00:00:00.000Z", "benign");

  // Approvals: two waiting, one expired, two used in the period (600 s and 1200 s after issue).
  const ap = (status: string, issued: string, expires: string, used: string | null) =>
    run("INSERT INTO approvals (nonce, rule_id, rule_sha256, certificate_sha256, approver, approver_ref, ticket, reason, issued_at, expires_at, status, used_at, token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)", `n${hex()}`, rules["A"]!.id, "s", "c", "bob", "ref", "T-1", "r", issued, expires, status, used, "tok");
  ap("issued", "2026-03-09T00:00:00.000Z", "2026-03-11T00:00:00.000Z", null);
  ap("issued", "2026-03-09T01:00:00.000Z", "2026-03-11T00:00:00.000Z", null);
  ap("issued", "2026-03-01T00:00:00.000Z", "2026-03-02T00:00:00.000Z", null);
  ap("used", "2026-03-02T00:00:00.000Z", "2026-03-03T00:00:00.000Z", "2026-03-02T00:10:00.000Z");
  ap("used", "2026-03-03T00:00:00.000Z", "2026-03-04T00:00:00.000Z", "2026-03-03T00:20:00.000Z");

  // Rule health: two healthy, one failed; counters inside and outside the period.
  for (const [s, st] of [["h1", "healthy"], ["h2", "healthy"], ["h3", "failed"]] as const) run("INSERT INTO health_state (scope, subject, state, since) VALUES ('rule',?,?,?)", s, st, "2026-03-01T00:00:00.000Z");
  run("INSERT INTO rule_eval_counters (rule_id, hour, evals, errors, timeouts) VALUES (?,?,?,?,?)", rules["A"]!.id, "2026-03-02T10", 100, 2, 1);
  run("INSERT INTO rule_eval_counters (rule_id, hour, evals, errors, timeouts) VALUES (?,?,?,?,?)", rules["A"]!.id, "2026-03-02T11", 50, 0, 0);
  run("INSERT INTO rule_eval_counters (rule_id, hour, evals, errors, timeouts) VALUES (?,?,?,?,?)", rules["A"]!.id, "2026-02-27T10", 999, 9, 9);
  return { rules, alerts };
}

describe("reports: figures against fixture data with known answers", () => {
  it("median and p90 are the middle value and nearest rank; nothing gives null", () => {
    expect(median([10, 40, 20, 30])).toBe(25);
    expect(median([5, 1, 3])).toBe(3);
    expect(p90([10, 20, 30, 40])).toBe(40);
    expect(p90([1, 2, 3, 4, 5, 6, 7, 8, 9, 10])).toBe(9);
    expect(median([])).toBeNull();
    expect(p90([])).toBeNull();
  });

  it("alerts by status and by age, open at high urgency (not severity), detection latency and the false-positive feedback", async () => {
    const t = await mk(); seed(t);
    expect(tbl(t, "alerts_status").rows).toEqual([["new", 2], ["acknowledged", 1], ["investigating", 1], ["resolved", 2], ["suppressed", 1]]);
    // open: a1 30 min (urgency high), a2 12 h (urgency low, though its severity is critical), a3 5 d (critical), a7 9 d. The count follows urgency.
    expect(tbl(t, "alerts_age").columns).toEqual(["age", "open", "open_high_urgency"]);
    expect(tbl(t, "alerts_age").rows).toEqual([["under 1 hour", 1, 1], ["under 1 day", 1, 0], ["under 7 days", 1, 1], ["7 days or older", 1, 0]]);
    // latencies 30, 60, 90, 120, 150: median 90, p90 150, n 5; two left out.
    expect(tbl(t, "detection_latency").rows).toEqual([["median", 90, 5, 2], ["p90", 150, 5, 2]]);
    const f = tbl(t, "feedback");
    expect(f.columns).toEqual(["rule", "certificate", "verdicts", "false_positive", "true_positive", "false_positive_rate"]);
    expect(f.rows[0]).toEqual([`mth-${"a".repeat(12)}`, "cert_a", 4, 3, 1, 0.75]);
    expect(f.rows[1]).toEqual([`mth-${"b".repeat(12)}`, "cert_b", 1, 0, 1, 0]);
    expect(f.rows).toHaveLength(2);
  });

  it("incident to shadow and to enforce, with the not-yet-enforced cases counted and left out", async () => {
    const t = await mk(); seed(t);
    // shadow 100, 200, 300, 400: median 250, p90 400, n 4. enforce 1000 and 3000: median 2000, p90 3000, n 2; two not yet enforced.
    expect(tbl(t, "incident_timing").rows).toEqual([["incident to shadow", 250, 400, 4, 0], ["incident to enforce", 2000, 3000, 2, 2]]);
    const rows = tbl(t, "incident_timing_rows").rows;
    expect(rows).toHaveLength(4);
    expect(rows.find((r) => r[0] === "resp_C")!.slice(6)).toEqual([300, null]);
  });

  it("approvals waiting and the median wait of those presented", async () => {
    const t = await mk(); seed(t);
    const a = tbl(t, "approvals").rows;
    expect(a).toHaveLength(3);
    expect(a[2]).toEqual(["2 waiting now", null, null, null, 900, 2]);
  });

  it("cases opened and closed, with time to close", async () => {
    const t = await mk(); seed(t);
    const c = tbl(t, "cases").rows;
    expect(c).toEqual([["opened", 4, 4], ["closed", 4, 4], ["still open", 1, 1], ["time to close, median (s)", 9000, 4], ["time to close, p90 (s)", 86400, 4]]);
    expect(tbl(t, "cases_closed").rows).toHaveLength(4);
  });

  it("rule health summary", async () => {
    const t = await mk(); seed(t);
    const h = Object.fromEntries(tbl(t, "rule_health").rows.map((r) => [r[0] as string, r[1]]));
    expect(h).toMatchObject({ "rules healthy": 2, "rules failed": 1, "rules degraded": 0, "evaluations in period": 150, "rule errors in period": 2, "rule timeouts in period": 1 });
  });

  it("a table for a feature that is not running says so and invents nothing", async () => {
    const t = await mk(["reports"]);
    const d = api(t).build("2026-03-01", "2026-03-08", NOW);
    for (const id of ["alerts_status", "feedback", "cases", "rule_health"]) expect(d.tables.find((x) => x.id === id)!.unavailable).toMatch(/not running/);
    // with nothing stored, a median is null and not zero
    expect(tbl(t, "incident_timing").rows).toEqual([["incident to shadow", null, null, 0, 0], ["incident to enforce", null, null, 0, 0]]);
  });

  it("refuses a period that is backwards, malformed or over a year", async () => {
    const t = await mk();
    for (const q of ["from=2026-03-08&to=2026-03-01", "from=nonsense-date&to=2026-03-01", "from=2024-01-01&to=2026-03-01"]) {
      const r = await req(t, "GET", `/v1/reports/kpis?${q}`, t.h("viewer"));
      expect(r.statusCode).toBe(400);
      expect(r.json().error.message).toMatch(/^Rejected\./);
    }
  });
});

describe("reports: coverage snapshots", () => {
  it("writes a day once, and the trend reads the days back", async () => {
    const t = await mk(); const s = seed(t);
    const day1 = Date.parse("2026-03-05T12:00:00.000Z");
    expect(api(t).snapshotNow(day1)).toBe(true);
    expect(api(t).snapshotNow(day1 + 3600_000)).toBe(false);
    t.db.prepare("UPDATE rules SET ring='canary' WHERE id=?").run(s.rules["C"]!.id);
    expect(api(t).snapshotNow(Date.parse("2026-03-06T12:00:00.000Z"))).toBe(true);
    // Day 1: T1197 in enforce (A) and shadow (C), T1059.001 in canary (B); 5 live rules (A to D and the out-of-period E), 2 without a technique (D, E).
    // Day 2: C moved to canary.
    const trend = tbl(t, "coverage_trend").rows;
    expect(trend).toEqual([["2026-03-05", 2, 1, 1, 1, 5, 2], ["2026-03-06", 2, 0, 2, 1, 5, 2]]);
    expect(tbl(t, "coverage_techniques").rows).toEqual([["T1059.001", "canary", 1], ["T1197", "canary", 1], ["T1197", "enforce", 1]]);
    // Before the first snapshot there is nothing, and nothing is filled in.
    expect(tbl(t, "coverage_trend", "2026-02-01", "2026-03-01").rows).toEqual([]);
  });

  it("the daily job is registered and writes today's snapshot at boot", async () => {
    const t = await mk();
    const day = new Date().toISOString().slice(0, 10);
    expect((t.db.prepare("SELECT COUNT(*) c FROM reports_snapshot_day WHERE day=?").get(day) as { c: number }).c).toBe(1);
    const st = (await req(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((f: { name: string }) => f.name === "reports");
    expect(JSON.stringify(st.jobs ?? [])).toContain("coverage-snapshot");
  });
});

describe("reports: base rate at the real volume", () => {
  it("the facade answers the engine's projectBaseRate over a grid", async () => {
    const t0 = await mk();
    const localProject = (h: number, n: number, d: number) => t0.features.facade.projectBaseRate(h, n, d);
    for (const [hits, events] of [[0, 1000], [0, 7], [1, 500], [2, 1000], [5, 12_345], [3, 3], [0, 0]] as const) {
      for (const perDay of [0, 1, 1234.5, 100_000]) {
        if (events === 0 && hits === 0) { expect(localProject(0, 0, perDay)).toEqual(engineProject(0, 0, perDay)); continue; }
        expect(localProject(hits, events, perDay)).toEqual(engineProject(hits, events, perDay));
      }
    }
    expect(() => localProject(2, 1, 5)).toThrow(RangeError);
  });

  it("measures the volume from stored events and bounds each canary or enforced rule with its certificate holdout", async () => {
    const t = await mk(); const s = seed(t);
    const d = api(t).build("2026-03-01", "2026-03-08", NOW);
    const stored = (t.db.prepare("SELECT COUNT(*) c FROM events WHERE received_at>=? AND received_at<?").get("2026-03-01T00:00:00.000Z", "2026-03-08T00:00:00.000Z") as { c: number }).c;
    expect(stored).toBeGreaterThan(0);
    expect(d.volume.events).toBe(stored);
    expect(d.volume.days).toBe(7);
    expect(d.volume.mean_per_day).toBeCloseTo(stored / 7, 9);
    const perDay = t.db.prepare("SELECT COUNT(*) c FROM events WHERE substr(received_at,1,10)=?").get(d.volume.peak_day) as { c: number };
    expect(d.volume.peak_per_day).toBe(perDay.c);

    const br = tbl(t, "base_rate");
    expect(br.rows.map((r) => r[0])).toEqual([s.rules["A"]!.id, s.rules["B"]!.id]); // canary and enforce only; shadow rules have no row
    for (const [row, hits] of [[br.rows[0]!, 0], [br.rows[1]!, 2]] as const) {
      expect(row[4]).toBe(1000);
      expect(row[5]).toBe(hits);
      const e = engineProject(hits, 1000, d.volume.mean_per_day!);
      const pk = engineProject(hits, 1000, d.volume.peak_per_day!);
      expect(row[6]).toBe(e.upper95);
      expect(row[7]).toBe(e.upper95Method);
      expect(row[8]).toBe(e.falseAlertsPerDayUpper);
      expect(row[9]).toBe(pk.falseAlertsPerDayUpper);
      expect(row[6]).toBe(baseRateOf({ hits, events: 1000 }).upper95);
    }
    expect(br.rows[0]![7]).toBe("rule-of-three");
    expect(br.rows[0]![6]).toBe(0.003);
    expect(br.rows[1]![7]).toBe("clopper-pearson");
    const method = api(t).build("2026-03-01", "2026-03-08", NOW).tables.find((x) => x.id === "base_rate") as unknown as { method: string };
    expect(method.method).toMatch(/upper bound from lab data, not a forecast/);
  });

  it("with no stored events no projection is made", async () => {
    const t = await mk();
    t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at) VALUES (?,?,?,?,?,?,?)").run("mth-ffffffffffff", "r", "title: x\n", "x", "enforce", "cert_f", "2026-03-01T00:00:00.000Z");
    t.db.prepare("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)").run("cert_f", "mth-ffffffffffff", JSON.stringify({ body: { metrics: { holdout: { events: 100, hits: 0 } } } }), "2026-03-01T00:00:00.000Z");
    const b = tbl(t, "base_rate", "2026-03-01", "2026-03-08").rows[0]!;
    expect(b.slice(4, 8)).toEqual([100, 0, 0.03, "rule-of-three"]);
    expect(b[8]).toBeNull();
    expect(b[9]).toBeNull();
  });
});

describe("reports: CSV and HTML export", () => {
  const gen = async (t: T) => {
    const r = await req(t, "POST", "/v1/reports", t.asPerson("ann", "analyst"), { from: "2026-03-01", to: "2026-03-08" });
    expect(r.statusCode).toBe(201);
    return r.json() as { id: string; sha256: string; ledger_seq: number; generated_by: string };
  };

  it("generating records reports.generated, stores an immutable snapshot, and exporting records reports.exported", async () => {
    const t = await mk(); seed(t);
    const g = await gen(t);
    expect(g.generated_by).toBe("ann");
    const led = t.ledgerKinds(["reports.generated"]);
    expect(led).toHaveLength(1);
    expect(led[0]!.seq).toBe(g.ledger_seq);
    expect(led[0]!.data).toMatchObject({ target: g.id, sha256: g.sha256, from: "2026-03-01T00:00:00.000Z", person: "ann" });
    const got = (await req(t, "GET", `/v1/reports/${g.id}`, t.h("viewer"))).json();
    expect(got.intact).toBe(true);
    expect(got.data.generated_by).toBe("ann");
    expect((await req(t, "GET", "/v1/reports", t.h("viewer"))).json().reports.map((x: { id: string }) => x.id)).toEqual([g.id]);
    expect((await req(t, "GET", `/v1/reports/${g.id}/csv?table=cases`, t.h("viewer"))).statusCode).toBe(200);
    expect((await req(t, "GET", `/v1/reports/${g.id}/html`, t.h("viewer"))).statusCode).toBe(200);
    expect(t.ledgerKinds(["reports.exported"]).map((e) => (e.data as { format: string }).format)).toEqual(["csv", "html"]);
    // a stored copy that was changed is refused, not exported
    t.db.prepare("UPDATE reports_report SET data=replace(data,'\"events\":','\"events\":1')").run();
    expect((await req(t, "GET", `/v1/reports/${g.id}/html`, t.h("viewer"))).statusCode).toBe(409);
    expect((await req(t, "GET", `/v1/reports/${g.id}`, t.h("viewer"))).json().intact).toBe(false);
  });

  it("CSV: one per table, RFC 4180, a link column where cells link, and formula injection guarded", async () => {
    const t = await mk(); const s = seed(t);
    const g = await gen(t);
    const r = await req(t, "GET", `/v1/reports/${g.id}/csv?table=feedback`, t.h("viewer"));
    expect(r.headers["content-type"]).toMatch(/text\/csv/);
    const lines = r.body.trim().split("\r\n");
    expect(lines[0]).toBe("rule,rule_link,certificate,certificate_link,verdicts,false_positive,true_positive,false_positive_rate");
    expect(lines[1]).toBe(`${s.rules["A"]!.id},/v1/rules/${s.rules["A"]!.id},cert_a,/v1/certificates/cert_a,4,3,1,0.75`);
    expect((await req(t, "GET", `/v1/reports/${g.id}/csv?table=nothing_here`, t.h("viewer"))).statusCode).toBe(404);
    expect(csvCell("=HYPERLINK(\"x\")")).toBe("\"'=HYPERLINK(\"\"x\"\")\"");
    expect(csvCell("+1")).toBe("'+1");
    expect(csvCell("-2")).toBe("'-2");
    expect(csvCell("@a")).toBe("'@a");
    expect(csvCell("a,b")).toBe("\"a,b\"");
    expect(csvCell(null)).toBe("");
    expect(tableCsv({ id: "x", title: "x", method: "", source: "", columns: ["a", "b"], rows: [["=cmd|' /C calc'!A0", { v: "ok", href: "/v1/x" }]] })).toBe("a,b,b_link\r\n'=cmd|' /C calc'!A0,ok,/v1/x\r\n");
  });

  it("HTML: one self-contained page with the period, who and when, evidence links, and no external URL", async () => {
    const t = await mk(); const s = seed(t);
    const g = await gen(t);
    const r = await req(t, "GET", `/v1/reports/${g.id}/html`, t.h("viewer"));
    expect(r.headers["content-type"]).toMatch(/text\/html/);
    const html = r.body;
    expect(html).not.toMatch(/https?:\/\//i);
    expect(html).not.toMatch(/<script|<link|<img|<iframe|@import|url\(|src=|\son[a-z]+=/i);
    expect(r.headers["content-security-policy"]).toMatch(/default-src 'none'/);
    // every href is a path on the service itself
    const hrefs = [...html.matchAll(/href="([^"]*)"/g)].map((m) => m[1]!.replace(/&amp;/g, "&"));
    expect(hrefs.length).toBeGreaterThan(20);
    for (const h of hrefs) expect(h).toMatch(/^\/v1\//);
    expect(html).toContain(`/v1/rules/${s.rules["A"]!.id}`);
    expect(html).toContain("/v1/certificates/cert_a");
    expect(html).toContain(`/v1/log/proof/${s.rules["A"]!.id}`);
    expect(html).toMatch(/\/v1\/cases\/case_/);
    expect(html).toMatch(/\/v1\/ledger\?from=\d+&amp;limit=1/);
    expect(html).toContain("2026-03-01T00:00:00.000Z to 2026-03-08T00:00:00.000Z");
    expect(html).toMatch(/Generated:<\/strong> <span class="mono">\d{4}-\d\d-\d\dT[^ ]+ by ann/);
    expect(html).toContain(g.sha256);
    expect(html).toContain("upper bound");
    expect(html).toContain("Sysmon process-creation");
  });

  it("HTML escapes what it prints, and only service paths become links", async () => {
    const { reportHtml } = await import("../src/features/reports/render.ts");
    const html = reportHtml({
      schema: "mithridate.report/1", period: { from: "2026-03-01T00:00:00.000Z", to: "2026-03-02T00:00:00.000Z" }, generated_at: "2026-03-02T00:00:00.000Z", generated_by: "<script>alert(1)</script>", ledger_head: null, scope: "s",
      volume: { events: 0, days: 1, mean_per_day: null, peak_day: null, peak_per_day: null },
      tables: [{ id: "t", title: "T<b>", method: "m", source: "s", columns: ["x"], rows: [[{ v: "<img src=x onerror=alert(1)>", href: "https://evil.example/x" }], [{ v: "ok", href: "/v1/rules/mth-1" }]] }],
    }, { id: "rpt_000000000000", sha256: "0".repeat(64), ledgerSeq: 1, css: null });
    expect(html).not.toContain("<script");
    expect(html).not.toContain("<img");
    expect(html).not.toContain("evil.example");
    expect(html).toContain("&lt;script&gt;");
    expect(html).toContain('<a href="/v1/rules/mth-1">ok</a>');
  });

  it("the console stylesheet is inlined with fonts, imports and every url() removed, and falls back when it cannot be made safe", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "rpt-css-"));
    try {
      fs.mkdirSync(path.join(dir, "assets"));
      fs.writeFileSync(path.join(dir, "assets", "main-abc.css"), `@import url("https://fonts.example/x.css");@font-face{font-family:F;src:url(/assets/f.woff2)}body{color:#111;background:url(data:image/svg+xml;http://www.w3.org/2000/svg)}.tag{margin:0}`);
      const css = inlineConsoleCss(dir)!;
      expect(css).toContain(".tag{margin:0}");
      expect(css).not.toMatch(/url\(|@font-face|@import|https?:/);
      fs.writeFileSync(path.join(dir, "assets", "main-abc.css"), "a{content:'//evil.example'}");
      expect(inlineConsoleCss(dir)).toBeNull();
      expect(inlineConsoleCss(path.join(dir, "missing"))).toBeNull();
      expect(inlineConsoleCss(null)).toBeNull();
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
});

describe("reports: the built console's own styles", () => {
  const dist = path.resolve(import.meta.dirname, "../../console/dist");
  it.skipIf(!fs.existsSync(path.join(dist, "index.html")))("are inlined into the page and the page still has no external URL", async () => {
    const t = await makeFeatureApp(["reports"], { consoleDir: dist }); open.push(t);
    const g = (await req(t, "POST", "/v1/reports", t.h("analyst"), { from: "2026-03-01", to: "2026-03-08" })).json();
    const html = (await req(t, "GET", `/v1/reports/${g.id}/html`, t.h("viewer"))).body;
    expect(html.length).toBeGreaterThan(20_000);
    expect(html).toContain("table.grid");
    expect(html).not.toMatch(/https?:\/\/|@import|url\(|@font-face|<script|<link/i);
  });
});

describe("reports: roles", () => {
  it("viewers read and export; generating needs an analyst; a sensor reads nothing; no key is refused", async () => {
    const t = await mk(["reports"]);
    const q = "from=2026-03-01&to=2026-03-08";
    expect((await req(t, "GET", `/v1/reports/kpis?${q}`, t.h("viewer"))).statusCode).toBe(200);
    expect((await req(t, "GET", `/v1/reports/kpis?${q}`, t.h("sensor"))).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: `/v1/reports/kpis?${q}` })).statusCode).toBe(401);
    expect((await req(t, "POST", "/v1/reports", t.h("viewer"), { from: "2026-03-01", to: "2026-03-08" })).statusCode).toBe(403);
    expect((await req(t, "POST", "/v1/reports", t.h("sensor"), { from: "2026-03-01", to: "2026-03-08" })).statusCode).toBe(403);
    const ok = await req(t, "POST", "/v1/reports", t.h("analyst"), { from: "2026-03-01", to: "2026-03-08" });
    expect(ok.statusCode).toBe(201);
    expect((await req(t, "POST", "/v1/reports", t.h("analyst"), { from: "2026-03-08", to: "2026-03-01" })).statusCode).toBe(400);
    expect((await req(t, "POST", "/v1/reports", t.h("analyst"), { from: "2026-03-01", to: "2026-03-08", extra: 1 })).statusCode).toBe(400);
    const id = ok.json().id;
    for (const u of [`/v1/reports`, `/v1/reports/${id}`, `/v1/reports/${id}/html`, `/v1/reports/${id}/csv?table=cases`]) {
      expect((await req(t, "GET", u, t.h("viewer"))).statusCode).not.toBe(403);
      expect((await req(t, "GET", u, t.h("sensor"))).statusCode).toBe(403);
    }
    expect((await req(t, "GET", "/v1/reports/rpt_000000000000", t.h("viewer"))).statusCode).toBe(404);
    expect((await req(t, "GET", "/v1/reports/not-an-id", t.h("viewer"))).statusCode).toBe(400);
  });
});
