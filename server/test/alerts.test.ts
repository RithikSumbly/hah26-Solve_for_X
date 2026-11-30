/** F2 alert queue: dedupe and grouping, priority order, suppression preview, role checks, injection-safe filters, bulk atomicity, SLA, response link. */
import { afterEach, describe, expect, it } from "vitest";
import { DEFAULT_SLA, LEGACY_BASIS, WEIGHTS, confidenceOf, criticalityOf, globMatch, levelOfYaml, priorityOf, severityFromRule, slaState, urgencyOf } from "../src/features/alerts/lib.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async () => { const t = await makeFeatureApp(["alerts"]); open.push(t); return t; };
const J = { "content-type": "application/json" };
const req = (t: T, method: string, url: string, who: Record<string, string>, body?: object) => t.app.inject({ method: method as "GET", url, headers: body ? { ...who, ...J } : who, ...(body ? { payload: JSON.stringify(body) } : {}) });
const api = (t: T) => (t.features as unknown as { entries: Map<string, { api: unknown }> }).entries.get("alerts")!.api as { drain(): number; sweep(ms?: number): { breached: number; expired: number }; adoptEarlierRows(): number };
const sensor = (t: T, ev: object) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: JSON.stringify(ev) });

/** One stored event per host plus a bred rule; returns the rule id and event ids by host. */
async function seed(t: T, hosts: string[]) {
  const ids: Record<string, string[]> = {};
  let n = 0;
  for (const h of hosts) {
    await sensor(t, { UtcTime: `2026-01-01 00:00:0${n++}.000`, Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: `cmd.exe /c FIXTURE_NOVEL ${h} ${n}`, Computer: h });
  }
  await t.svc.idle();
  const rule = (t.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string }).id;
  for (const r of t.db.prepare("SELECT id, json FROM events ORDER BY seq").all() as { id: string; json: string }[]) {
    const h = String(JSON.parse(r.json).Computer).toLowerCase();
    (ids[h] ??= []).push(r.id);
  }
  // The core already stored its own hits for these events; clear them and the cursor so each test writes exactly the hits it names.
  t.db.prepare("DELETE FROM rule_hits").run();
  return { rule, ids };
}
/** A rule row with no certificate (an authored rule, as a correlation rule is) and the given Sigma level (null: no level line). */
let ruleN = 0;
function authored(t: T, level: string | null, cert: string | null = null): string {
  const yaml = `title: Authored ${ruleN}\n${level ? `level: ${level}\n` : ""}detection:\n  contains: FIXTURE_NOVEL\n`;
  const id = `mth-${(ruleN++).toString(16).padStart(12, "0")}`;
  t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at) VALUES (?,?,?,?,?,?,?)").run(id, "resp_x", yaml, `Authored ${ruleN}`, "canary", cert, "2026-02-01T00:00:00.000Z");
  return id;
}
let tick = 0;
const hit = (t: T, rule: string, event: string, ring: string, ts: string) => { t.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)").run(rule, event, ring, ts, ring); tick++; };
const list = async (t: T, q = "", who = t.asPerson("ann", "analyst")) => (await req(t, "GET", `/v1/alerts${q}`, who)).json();

describe("pure model", () => {
  it("priority is the documented sum: urgency 0.55, evidence 0.25, ring 0.10, recurrence 0.10", () => {
    expect(WEIGHTS).toEqual({ urgency: 0.55, evidence: 0.25, ring: 0.10, recurrence: 0.10 });
    expect(priorityOf("high", 0.8, 4, "enforce", false).priority).toBe(71); // 41.25 + 20 + 10 + 0
    expect(priorityOf("high", 0.8, 4, "enforce", true).priority).toBe(81);
    expect(priorityOf("medium", 0.5, 2, "canary", false).priority).toBe(45); // 27.5 + 12.5 + 5
    expect(priorityOf("medium", 0.5, 2, "canary", false).factors.terms).toEqual({ urgency: 0.275, evidence: 0.125, ring: 0.05, recurrence: 0 });
    // The terms sum to the score for any input.
    for (const u of ["low", "medium", "high", "critical"] as const) for (const c of [0.25, 0.98]) for (const ring of ["shadow", "canary", "enforce"]) for (const rec of [false, true]) {
      const r = priorityOf(u, c, 2, ring, rec);
      const sum = Object.values(r.factors.terms).reduce((x, y) => x + y, 0);
      expect(Math.abs(sum * 100 - r.priority)).toBeLessThanOrEqual(0.5);
    }
    expect(criticalityOf("db-01", [{ glob: "*", level: 1 }, { glob: "db-*", level: 4 }])).toBe(4);
    expect(criticalityOf("web", [])).toBe(2);
    expect(globMatch("DB-?1*", "db-a1-x")).toBe(true);
    expect(globMatch("web*", "db-1")).toBe(false);
  });
  it("severity is the rule's own level: each level, informational as low, missing as medium, an override wins", () => {
    for (const l of ["critical", "high", "medium", "low"] as const) expect(severityFromRule(l, null)).toEqual({ severity: l, basis: `rule level ${l}` });
    expect(severityFromRule("informational", null)).toMatchObject({ severity: "low", basis: "rule level informational, counted as low" });
    expect(severityFromRule(null, null)).toEqual({ severity: "medium", basis: "the rule has no level" });
    expect(severityFromRule("bogus", null).severity).toBe("medium");
    const o = severityFromRule("medium", { level: "critical", reason: "domain controller tooling", set_by: "boss" });
    expect(o.severity).toBe("critical");
    expect(o.basis).toContain("override critical, set by boss");
    expect(levelOfYaml("title: x\nlevel: High\ndetection:\n  selection:\n    level: low\n")).toBe("high");
    expect(levelOfYaml("title: x\nlevel: 'medium'  # note\n")).toBe("medium");
    expect(levelOfYaml("title: x\ndetection:\n  level: low\n")).toBeNull(); // only a top-level line counts
  });
  it("urgency matrix: criticality 4 one band up (capped at critical), 1 one band down (floored at low), 2 and 3 unchanged", () => {
    const at = (s: "low" | "medium" | "high" | "critical", c: number) => urgencyOf(s, c, "ok", `rule level ${s}`).urgency;
    expect(["low", "medium", "high", "critical"].map((s) => [1, 2, 3, 4].map((c) => at(s as "low", c)))).toEqual([
      ["low", "low", "low", "medium"], ["low", "medium", "medium", "high"], ["medium", "high", "high", "critical"], ["high", "critical", "critical", "critical"],
    ]);
    expect(urgencyOf("high", 4, "ok", "rule level high").basis).toBe("critical: rule level high; critical asset, one band up");
    expect(urgencyOf("high", 1, "ok", "rule level high").basis).toBe("medium: rule level high; minor asset, one band down");
    expect(urgencyOf("critical", 4, "ok", "rule level critical").basis).toBe("critical: rule level critical; critical asset, already at critical");
    expect(urgencyOf("medium", 3, "ok", "rule level medium").basis).toBe("medium: rule level medium; asset criticality 3, no change");
  });
  it("a certificate that does not verify, or a gate that did not pass, caps urgency at medium; no certificate does not", () => {
    expect(urgencyOf("critical", 4, "unverified", "rule level critical")).toEqual({ urgency: "medium", basis: "medium: rule level critical; critical asset, already at critical; capped at medium: the rule's certificate does not verify" });
    expect(urgencyOf("high", 2, "gate_failed", "rule level high").urgency).toBe("medium");
    expect(urgencyOf("low", 2, "unverified", "rule level low").basis).not.toContain("capped"); // already under the cap
    expect(urgencyOf("critical", 4, "none", "rule level critical").urgency).toBe("critical");
    expect(urgencyOf("critical", 2, "ok", "rule level critical").urgency).toBe("critical");
  });
  it("evidence comes from the certificate and falls without one", () => {
    const cert = { body: { gate: { verdict: "shadow" }, metrics: { holdout: { upper95: 0.0005 }, mutants: { all: { recall: 0.8 } } } } };
    expect(confidenceOf(cert, true).value).toBe(0.88);
    expect(confidenceOf(cert, true).cert_state).toBe("ok");
    expect(confidenceOf(cert, false)).toMatchObject({ value: 0.25, cert_state: "unverified", basis: "certificate does not verify" });
    expect(confidenceOf(null, false)).toMatchObject({ basis: "no certificate: authored rule", cert_state: "none" });
    expect(confidenceOf({ body: { ...cert.body, gate: { verdict: "rejected" } } }, true)).toMatchObject({ value: 0.3, cert_state: "gate_failed" });
  });
  it("SLA state moves ok, due_soon, breached with a fake clock, and met when closed in time", () => {
    const base = { status: "new", created_at: "2026-01-01T00:00:00.000Z", first_touch_at: null, first_touch_due: "2026-01-01T00:30:00.000Z", resolve_due: "2026-01-01T08:00:00.000Z", resolved_at: null };
    const at = (min: number) => Date.parse(base.created_at) + min * 60_000;
    expect(slaState(base, at(5))).toBe("ok");
    expect(slaState(base, at(25))).toBe("due_soon");
    expect(slaState(base, at(31))).toBe("breached");
    expect(slaState({ ...base, status: "acknowledged", first_touch_at: "2026-01-01T00:10:00.000Z" }, at(31))).toBe("ok");
    expect(slaState({ ...base, status: "acknowledged", first_touch_at: "2026-01-01T00:10:00.000Z" }, at(500))).toBe("breached");
    expect(slaState({ ...base, status: "resolved", first_touch_at: "2026-01-01T00:10:00.000Z", resolved_at: "2026-01-01T02:00:00.000Z" }, at(900))).toBe("met");
    expect(slaState({ ...base, status: "resolved", first_touch_at: "2026-01-01T00:10:00.000Z", resolved_at: "2026-01-01T09:00:00.000Z" }, at(900))).toBe("breached");
  });
});

describe("hits become alerts, deduplicated", () => {
  it("merges by rule and host within the window, splits on the edge and by host, skips shadow", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["h1", "h2"]);
    const h1 = ids.h1![0]!, h2 = ids.h2![0]!;
    hit(t, rule, h1, "canary", "2026-02-01T10:00:00.000Z");
    hit(t, rule, h1, "enforce", "2026-02-01T10:10:00.000Z");
    hit(t, rule, h1, "canary", "2026-02-01T10:25:00.000Z"); // exactly 15 min after the last: still joins
    hit(t, rule, h1, "canary", "2026-02-01T10:40:00.001Z"); // 15 min and 1 ms: a new alert
    hit(t, rule, h2, "canary", "2026-02-01T10:00:00.000Z");
    hit(t, rule, h2, "shadow", "2026-02-01T10:01:00.000Z"); // shadow is evidence, not an alert
    expect(api(t).drain()).toBe(6);
    expect(api(t).drain()).toBe(0); // replay is idempotent
    const r = await list(t, "?sort=age");
    expect(r.alerts).toHaveLength(3);
    const a1 = r.alerts.filter((a: { host: string }) => a.host === "h1");
    expect(a1.map((a: { hit_count: number }) => a.hit_count).sort()).toEqual([1, 3]);
    expect(a1.find((a: { hit_count: number }) => a.hit_count === 3).ring).toBe("enforce"); // the higher ring wins
    expect(r.alerts.filter((a: { host: string }) => a.host === "h2")).toHaveLength(1);
    expect(r.counts.signals).toBe(0);
    expect(t.ledgerKinds(["alerts.created"]).length).toBe(1);
  });

  it("a hit after a close is a new alert linked to the old one", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["h1"]);
    hit(t, rule, ids.h1![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const a = (await list(t)).alerts[0];
    const who = t.asPerson("ann", "analyst");
    expect((await req(t, "PATCH", `/v1/alerts/${a.id}`, who, { status: "resolved", verdict: "false_positive" })).statusCode).toBe(200);
    hit(t, rule, ids.h1![0]!, "canary", "2026-02-01T10:05:00.000Z");
    api(t).drain();
    const b = (await list(t)).alerts[0];
    expect(b.id).not.toBe(a.id);
    expect(b.recurrence_of).toBe(a.id);
    expect(b.priority_factors.recurrence).toBe(1);
    const fb = (await req(t, "GET", "/v1/alerts/feedback", who)).json();
    expect(fb.rules[0]).toMatchObject({ rule_id: rule, false_positive: 1, true_positive: 0, false_positive_rate: 1 });
  });
});

describe("priority order", () => {
  it("a critical host outranks a default one, then older first; editing assets reprices", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["web-1", "db-1"]);
    const rule = authored(t, "medium"); // the fixture rule's gate verdict is missing, which caps urgency at medium; an authored rule shows the asset effect
    hit(t, rule, ids["web-1"]![0]!, "canary", "2026-02-01T10:00:00.000Z");
    hit(t, rule, ids["db-1"]![0]!, "canary", "2026-02-01T11:00:00.000Z");
    api(t).drain();
    let r = await list(t);
    expect(r.alerts.map((a: { host: string }) => a.host)).toEqual(["web-1", "db-1"]); // equal priority: the older first
    const admin = t.asPerson("root", "admin");
    const put = await req(t, "PUT", "/v1/alerts/assets", admin, { assets: [{ glob: "db-*", level: 4 }] });
    expect(put.statusCode).toBe(200);
    r = await list(t);
    expect(r.alerts.map((a: { host: string }) => a.host)).toEqual(["db-1", "web-1"]);
    expect(r.alerts[0].priority).toBeGreaterThan(r.alerts[1].priority);
    expect(r.alerts[0].priority_factors.criticality).toBe(4);
    expect(r.alerts[0]).toMatchObject({ severity: "medium", urgency: "high" }); // the asset moves urgency, not severity
    expect((await req(t, "PUT", "/v1/alerts/assets", t.asPerson("ann", "analyst"), { assets: [] })).statusCode).toBe(403);
    expect(t.ledgerKinds(["alerts.assets_changed"]).length).toBe(1);
  });
});

describe("severity, urgency, evidence and priority in the queue", () => {
  const both = async () => { const t = await makeFeatureApp(["alerts", "library"]); open.push(t); return t; };
  const one = async (t: T, rule: string, event: string, host?: string) => { hit(t, rule, event, "canary", "2026-02-01T10:00:00.000Z"); api(t).drain(); return (await list(t, `?rule=${rule}${host ? `&host=${host}` : ""}`)).alerts[0]; };

  it("severity is the rule's level (informational as low, no level as medium) and urgency starts equal on a default asset", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["h1"]);
    const e = ids.h1![0]!;
    const want: [string | null, string, string][] = [["critical", "critical", "rule level critical"], ["high", "high", "rule level high"], ["medium", "medium", "rule level medium"], ["low", "low", "rule level low"],
      ["informational", "low", "rule level informational, counted as low"], [null, "medium", "the rule has no level"]];
    for (const [level, sev, basis] of want) {
      const a = await one(t, authored(t, level), e);
      expect(a).toMatchObject({ severity: sev, urgency: sev, severity_basis: basis });
      expect(a.urgency_basis).toBe(`${sev}: ${basis}; asset criticality 2, no change`);
    }
  });

  it("the urgency matrix by host criticality 1, 2, 3 and 4, with the basis in words", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["c1", "c2", "c3", "c4"]);
    expect((await req(t, "PUT", "/v1/alerts/assets", t.asPerson("root", "admin"), { assets: [{ glob: "c1", level: 1 }, { glob: "c3", level: 3 }, { glob: "c4", level: 4 }] })).statusCode).toBe(200);
    const rule = authored(t, "high");
    const out: Record<string, string> = {};
    for (const h of ["c1", "c2", "c3", "c4"]) { const a = await one(t, rule, ids[h]![0]!, h); out[h] = a.urgency; expect(a.severity).toBe("high"); }
    expect(out).toEqual({ c1: "medium", c2: "high", c3: "high", c4: "critical" });
    expect((await list(t, "?host=c4")).alerts[0].urgency_basis).toBe("critical: rule level high; critical asset, one band up");
    expect((await list(t, "?host=c1")).alerts[0].urgency_basis).toBe("medium: rule level high; minor asset, one band down");
    const crit = authored(t, "critical");
    expect((await one(t, crit, ids.c4![0]!, "c4")).urgency_basis).toBe("critical: rule level critical; critical asset, already at critical");
    const low = authored(t, "low");
    expect((await one(t, low, ids.c1![0]!, "c1")).urgency_basis).toBe("low: rule level low; minor asset, already at low");
  });

  it("a certificate that does not verify, or a gate that did not pass, caps urgency at medium and says why; an authored rule is not capped", async () => {
    const t = await mk();
    const { rule: fixture, ids } = await seed(t, ["h1", "h2"]);
    expect((await req(t, "PUT", "/v1/alerts/assets", t.asPerson("root", "admin"), { assets: [{ glob: "h2", level: 4 }] })).statusCode).toBe(200);
    const certId = (t.db.prepare("SELECT certificate_id c FROM rules WHERE id=?").get(fixture) as { c: string }).c;
    const unverified = authored(t, "critical", certId); // the certificate belongs to other rule text, so it does not verify here
    const a = await one(t, unverified, ids.h2![0]!, "h2");
    expect(a).toMatchObject({ severity: "critical", urgency: "medium", confidence: 0.25, confidence_basis: "certificate does not verify" });
    expect(a.urgency_basis).toBe("medium: rule level critical; critical asset, already at critical; capped at medium: the rule's certificate does not verify");
    const f = await one(t, fixture, ids.h2![0]!, "h2"); // verifies, but its certificate has no gate verdict, so the gate did not pass
    expect(f.urgency).toBe("medium");
    expect(f.urgency_basis).toContain("capped at medium: the rule's gate did not pass");
    const corr = await one(t, authored(t, "critical"), ids.h2![0]!, "h2");
    expect(corr).toMatchObject({ urgency: "critical", confidence: 0.25, confidence_basis: "no certificate: authored rule" });
    expect(corr.urgency_basis).not.toContain("capped");
  });

  it("priority terms are the documented ones and sum to the priority; the queue sorts by it and filters by urgency and severity", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["h1", "h2", "h3"]);
    await one(t, authored(t, "low"), ids.h1![0]!);
    await one(t, authored(t, "critical"), ids.h2![0]!);
    await one(t, authored(t, "medium"), ids.h3![0]!);
    const r = await list(t);
    expect(r.alerts.map((a: { urgency: string }) => a.urgency)).toEqual(["critical", "medium", "low"]);
    for (const a of r.alerts) {
      const f = a.priority_factors;
      expect(f.terms.urgency).toBeCloseTo(0.55 * f.urgency, 2);
      expect(f.terms.evidence).toBeCloseTo(0.25 * a.confidence, 2);
      expect(f.terms.ring).toBeCloseTo(0.1 * 0.5, 3); // canary
      expect(Math.abs((f.terms.urgency + f.terms.evidence + f.terms.ring + f.terms.recurrence) * 100 - a.priority)).toBeLessThanOrEqual(0.5);
    }
    expect(r.alerts[0].priority_factors.urgency).toBe(1);
    expect((await list(t, "?urgency=critical")).alerts).toHaveLength(1);
    expect((await list(t, "?urgency=low&urgency=medium")).alerts).toHaveLength(2);
    expect((await list(t, "?severity=low")).alerts).toHaveLength(1);
    expect((await req(t, "GET", "/v1/alerts?urgency=urgent", t.asPerson("ann", "analyst"))).statusCode).toBe(400);
    expect(r.counts.untriaged_high).toBe(1);
  });

  it("SLA timers key on urgency, not severity", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["h1"]);
    expect((await req(t, "PUT", "/v1/alerts/assets", t.asPerson("root", "admin"), { assets: [{ glob: "h1", level: 1 }] })).statusCode).toBe(200);
    const a = await one(t, authored(t, "high"), ids.h1![0]!);
    expect(a).toMatchObject({ severity: "high", urgency: "medium" });
    const row = t.db.prepare("SELECT created_at, first_touch_due, resolve_due FROM alerts_alert WHERE id=?").get(a.id) as { created_at: string; first_touch_due: string; resolve_due: string };
    const mins = (x: string) => (Date.parse(x) - Date.parse(row.created_at)) / 60_000;
    expect(mins(row.first_touch_due)).toBe(DEFAULT_SLA.medium.first_touch_min);
    expect(mins(row.resolve_due)).toBe(DEFAULT_SLA.medium.resolve_min);
  });

  it("the override wins, belongs to one rule id, needs the approver role and a reason, and is a ledger entry; clearing restores the rule's level", async () => {
    const t = await both();
    const { ids } = await seed(t, ["h1", "h2", "h3"]);
    const ruleA = authored(t, "medium"), ruleB = authored(t, "medium");
    const boss = t.asPerson("boss", "approver"), ann = t.asPerson("ann", "analyst");
    const before = await one(t, ruleA, ids.h1![0]!, "h1");
    expect(before.severity).toBe("medium");
    const url = `/v1/library/rules/${ruleA}/severity`;
    expect((await req(t, "POST", url, ann, { level: "critical", reason: "this tool only runs on the DC" })).statusCode).toBe(403);
    expect((await req(t, "POST", url, boss, { level: "critical", reason: "short" })).statusCode).toBe(400);
    expect((await req(t, "POST", url, boss, { level: "urgent", reason: "this tool only runs on the DC" })).statusCode).toBe(400);
    expect((await req(t, "POST", url, boss, { level: null, reason: "nothing is set yet" })).statusCode).toBe(409);
    const ok = await req(t, "POST", url, boss, { level: "critical", reason: "this tool only runs on the DC" });
    expect(ok.statusCode).toBe(200);
    expect(ok.json()).toMatchObject({ rule_id: ruleA, level: "critical", set_by: "boss", set_role: "approver" });
    const e = t.ledgerKinds(["library.severity_set"]);
    expect(e).toHaveLength(1);
    expect(e[0]!.data).toMatchObject({ rule_id: ruleA, rule_level: "medium", from: null, to: "critical", role: "approver" });
    expect((await req(t, "GET", `/v1/library/rules/${ruleA}`, ann)).json()).toMatchObject({ rule_level: "medium", severity_override: { level: "critical", set_by: "boss" } });
    // A new alert reads it; the alert made before keeps what it was given; another rule id (same text, other id) is unaffected.
    const after = await one(t, ruleA, ids.h2![0]!, "h2");
    expect(after).toMatchObject({ severity: "critical", urgency: "critical" });
    expect(after.severity_basis).toContain("override critical, set by boss: this tool only runs on the DC");
    expect((await list(t, "?host=h1")).alerts[0].severity).toBe("medium");
    expect((await one(t, ruleB, ids.h2![0]!, "h2")).severity).toBe("medium");
    const detail = (await req(t, "GET", `/v1/alerts/${after.id}`, ann)).json();
    expect(detail.rule).toMatchObject({ level: "medium", severity_override: { level: "critical" } });
    // Clearing restores the rule's own level for alerts made afterwards.
    expect((await req(t, "POST", url, boss, { level: null, reason: "the tool now runs everywhere" })).statusCode).toBe(200);
    expect(t.ledgerKinds(["library.severity_set"])).toHaveLength(2);
    expect((await one(t, ruleA, ids.h3![0]!, "h3")).severity).toBe("medium");
    expect(t.db.prepare("SELECT COUNT(*) c FROM library_severity").get()).toEqual({ c: 0 });
    // The rule text and its hash are untouched.
    expect((t.db.prepare("SELECT yaml FROM rules WHERE id=?").get(ruleA) as { yaml: string }).yaml).not.toContain("critical");
  });

  it("without the library feature the rule's own level applies", async () => {
    const t = await mk();
    const { ids } = await seed(t, ["h1"]);
    expect((await one(t, authored(t, "high"), ids.h1![0]!)).severity).toBe("high");
  });

  it("rows from the earlier model keep their severity, get urgency equal to it and a basis that says so; their urgency is not recomputed", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["h1"]);
    hit(t, rule, ids.h1![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const id = (await list(t)).alerts[0].id;
    // Make it look like a row the earlier model wrote: severity "critical", no urgency or basis.
    t.db.prepare("UPDATE alerts_alert SET severity='critical', urgency=NULL, severity_basis=NULL, urgency_basis=NULL WHERE id=?").run(id);
    expect(api(t).adoptEarlierRows()).toBe(1);
    expect(api(t).adoptEarlierRows()).toBe(0);
    const a = (await list(t)).alerts[0];
    expect(a).toMatchObject({ id, severity: "critical", urgency: "critical", severity_basis: LEGACY_BASIS, urgency_basis: LEGACY_BASIS });
    expect(LEGACY_BASIS).toBe("computed by the earlier model (before 2026-11-30)");
    expect((await req(t, "PUT", "/v1/alerts/assets", t.asPerson("root", "admin"), { assets: [{ glob: "h1", level: 1 }] })).statusCode).toBe(200);
    expect((await list(t)).alerts[0]).toMatchObject({ severity: "critical", urgency: "critical" });
  });

  it("GET /v1/alerts/model documents the levels, the matrix, the caps, the weights and says the weights are a product choice", async () => {
    const t = await mk();
    const m = (await req(t, "GET", "/v1/alerts/model", t.asPerson("vic", "viewer"))).json();
    expect(m.weights).toEqual({ urgency: 0.55, evidence: 0.25, ring: 0.1, recurrence: 0.1 });
    expect(m.band_values).toEqual({ critical: 1, high: 0.75, medium: 0.5, low: 0.25 });
    expect(m.ring_weights).toEqual({ shadow: 0.2, canary: 0.5, enforce: 1 });
    expect(m.urgency_matrix).toContainEqual({ severity: "high", criticality_1: "medium", criticality_2: "high", criticality_3: "high", criticality_4: "critical" });
    expect(m.severity_levels).toContainEqual({ level: "informational", severity: "low" });
    expect(m.caps.join(" ")).toContain("capped at medium");
    expect(m.weights_note).toContain("product's choice");
    expect(m.formula).toContain("0.55 urgency");
  });
});

describe("bulk actions and states", () => {
  it("is all or none, one ledger entry per alert and one summary", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a", "b", "c"]);
    for (const h of ["a", "b", "c"]) hit(t, rule, ids[h]![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const ann = t.asPerson("ann", "analyst");
    const all = (await list(t)).alerts as { id: string; host: string }[];
    const [x, y, z] = all.map((a) => a.id) as [string, string, string];
    expect((await req(t, "PATCH", `/v1/alerts/${z}`, ann, { status: "resolved", verdict: "true_positive" })).statusCode).toBe(200);
    // z is resolved, so acknowledging all three must refuse and change nothing.
    const bad = await req(t, "POST", "/v1/alerts/bulk", ann, { ids: [x, y, z], op: "status", value: "acknowledged" });
    expect(bad.statusCode).toBe(409);
    expect((await list(t)).alerts.every((a: { status: string }) => a.status === "new")).toBe(true);
    const before = t.ledgerKinds(["alerts.updated"]).length;
    const ok = await req(t, "POST", "/v1/alerts/bulk", ann, { ids: [x, y], op: "status", value: "acknowledged" });
    expect(ok.statusCode).toBe(200);
    expect(t.ledgerKinds(["alerts.updated"]).length - before).toBe(2);
    expect(t.ledgerKinds(["alerts.bulk"]).at(-1)!.data).toMatchObject({ op: "status", count: 2, value: "acknowledged" });
    expect((await req(t, "POST", "/v1/alerts/bulk", ann, { ids: [x, y], op: "status", value: "resolved" })).statusCode).toBe(400); // no verdict
    expect((await req(t, "POST", "/v1/alerts/bulk", ann, { ids: [x, y], op: "note", value: "looking" })).statusCode).toBe(200);
    const d = (await req(t, "GET", `/v1/alerts/${x}`, ann)).json();
    expect(d.notes[0].body).toBe("looking");
    expect(d.history.map((h: { field: string }) => h.field)).toContain("status");
    expect(d.events.length).toBe(1);
    expect(d.alert.sla.state).toBeDefined();
  });

  it("assigns only to active people from identity, or yourself when identity is off", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const ann = t.asPerson("ann", "analyst");
    const id = (await list(t)).alerts[0].id;
    expect((await req(t, "PATCH", `/v1/alerts/${id}`, ann, { assignee: "bob" })).statusCode).toBe(400);
    expect((await req(t, "PATCH", `/v1/alerts/${id}`, ann, { assignee: "ann" })).json().assignee).toBe("ann");
    expect((await req(t, "GET", "/v1/alerts/people", ann)).json().source).toBe("none");
  });

  it("starts an immune response from an alert's events once, and not a second time", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const ann = t.asPerson("ann", "analyst");
    const id = (await list(t)).alerts[0].id;
    const r = await req(t, "POST", `/v1/alerts/${id}/incident`, ann, { reason: "looks real" });
    expect(r.statusCode).toBe(202);
    const rid = r.json().response_id as string;
    expect((await req(t, "POST", `/v1/alerts/${id}/incident`, ann, { reason: "again please" })).statusCode).toBe(409);
    const a = (await list(t, "?status=investigating")).alerts[0];
    expect(a.response_id).toBe(rid);
    expect(t.ledgerKinds(["alerts.incident_opened"]).length).toBe(1);
  });
});

describe("SLA sweep", () => {
  it("emits a breach once per alert, with a fake clock", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    expect(api(t).sweep(Date.now()).breached).toBe(0);
    const later = Date.now() + 10 * 86_400_000;
    expect(api(t).sweep(later).breached).toBe(1);
    expect(api(t).sweep(later).breached).toBe(0);
    expect(t.ledgerKinds(["alerts.sla_breached"]).length).toBe(1);
    const admin = t.asPerson("root", "admin");
    const cur = (await req(t, "GET", "/v1/alerts/sla", admin)).json().sla;
    expect(cur.critical.first_touch_min).toBe(15);
    expect((await req(t, "PUT", "/v1/alerts/sla", admin, { sla: { ...cur, low: { first_touch_min: 90, resolve_min: 30 } } })).statusCode).toBe(400);
    expect((await req(t, "PUT", "/v1/alerts/sla", t.asPerson("ann", "analyst"), { sla: cur })).statusCode).toBe(403);
    expect((await req(t, "PUT", "/v1/alerts/sla", admin, { sla: cur })).statusCode).toBe(200);
  });
});

describe("suppressions", () => {
  async function setup() {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a", "b"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    hit(t, rule, ids.b![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    return { t, rule, ids, ann: t.asPerson("ann", "analyst"), boss: t.asPerson("boss", "approver") };
  }
  const exp = () => new Date(Date.now() + 86_400_000).toISOString();

  it("previews what it would hide, refuses a blind save, and the saved count equals the preview", async () => {
    const { t, rule, ann, boss } = await setup();
    const scope = { rule_id: rule, host_glob: "a*" };
    const pv = await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope });
    expect(pv.statusCode).toBe(200);
    const res = pv.json().result;
    expect(res).toMatchObject({ past_alerts_hidden: 1, past_alerts_total: 2, events_matched: 1, coverage: { skipped: 0 } });
    expect(res.by_rule[0]).toMatchObject({ rule_id: rule, events: 1 });
    const body = { name: "noisy a", scope, expires_at: exp(), reason: "known backup job on host a" };
    expect((await req(t, "POST", "/v1/alerts/suppressions", boss, body)).statusCode).toBe(400); // no preview id (schema)
    expect((await req(t, "POST", "/v1/alerts/suppressions", boss, { ...body, preview_id: "pv_000000000000" })).json().error.code).toBe("preview_required");
    expect((await req(t, "POST", "/v1/alerts/suppressions", boss, { ...body, scope: { rule_id: rule, host_glob: "b*" }, preview_id: pv.json().preview_id })).json().error.code).toBe("preview_mismatch");
    expect((await req(t, "POST", "/v1/alerts/suppressions", ann, { ...body, preview_id: pv.json().preview_id })).statusCode).toBe(403);
    expect((await req(t, "POST", "/v1/alerts/suppressions", boss, { ...body, expires_at: new Date(Date.now() + 100 * 86_400_000).toISOString(), preview_id: pv.json().preview_id })).statusCode).toBe(400);
    const ok = await req(t, "POST", "/v1/alerts/suppressions", boss, { ...body, preview_id: pv.json().preview_id });
    expect(ok.statusCode).toBe(201);
    expect(ok.json().hidden_now).toBe(res.past_alerts_hidden);
    const q = await list(t);
    expect(q.alerts.map((a: { host: string }) => a.host)).toEqual(["b"]);
    expect(q.counts.suppressed).toBe(1);
    expect(t.ledgerKinds(["alerts.suppression_created"]).length).toBe(1);
  });

  it("new hits under a suppression still create suppressed alerts; an expired or deleted one stops hiding", async () => {
    const { t, rule, ids, boss, ann } = await setup();
    const scope = { rule_id: rule, host_glob: "a*" };
    const pv = (await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope })).json();
    const sp = (await req(t, "POST", "/v1/alerts/suppressions", boss, { name: "noisy a", scope, expires_at: exp(), reason: "known backup job on host a", preview_id: pv.preview_id })).json().suppression;
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:05:00.000Z");
    api(t).drain();
    expect((await list(t)).alerts.map((a: { host: string }) => a.host)).toEqual(["b"]);
    const hidden = await list(t, "?status=suppressed");
    expect(hidden.alerts[0]).toMatchObject({ host: "a", suppression_id: sp.id, hit_count: 2 }); // merged into the suppressed alert, not dropped
    expect(api(t).sweep(Date.now() + 2 * 86_400_000).expired).toBe(1);
    expect((await list(t)).alerts.map((a: { host: string }) => a.host).sort()).toEqual(["a", "b"]);
    expect(t.ledgerKinds(["alerts.suppression_expired"]).length).toBe(1);
    expect((await req(t, "DELETE", `/v1/alerts/suppressions/${sp.id}`, ann)).statusCode).toBe(403);
    expect((await req(t, "DELETE", `/v1/alerts/suppressions/${sp.id}`, boss)).statusCode).toBe(200);
    expect(((await req(t, "GET", "/v1/alerts/suppressions", ann)).json().suppressions[0] as { state: string }).state).toBe("deleted");
  });

  it("refuses a match-everything scope and field conditions are matched on stored events", async () => {
    const { t, rule, ann } = await setup();
    expect((await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope: {} })).statusCode).toBe(400);
    expect((await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope: { host_glob: "***" } })).statusCode).toBe(400);
    const some = (await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope: { rule_id: rule, conditions: [{ field: "commandline", op: "contains", value: "fixture_novel a" }] } })).json().result;
    expect(some).toMatchObject({ past_alerts_hidden: 1, events_matched: 1 });
    const none = (await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope: { rule_id: rule, conditions: [{ field: "image", op: "equals", value: "C:\\nothing.exe" }] } })).json().result;
    expect(none).toMatchObject({ past_alerts_hidden: 0, events_matched: 0 });
    expect((await req(t, "POST", "/v1/alerts/suppressions/preview", ann, { scope: { rule_id: "nope" } })).statusCode).toBe(404);
  });
});

describe("roles and filters", () => {
  it("enforces roles on every change and reads", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const viewer = t.asPerson("vic", "viewer");
    const id = (await list(t)).alerts[0].id;
    expect((await req(t, "GET", "/v1/alerts", viewer)).statusCode).toBe(200);
    expect((await req(t, "PATCH", `/v1/alerts/${id}`, viewer, { status: "acknowledged" })).statusCode).toBe(403);
    expect((await req(t, "POST", "/v1/alerts/bulk", viewer, { ids: [id], op: "note", value: "x" })).statusCode).toBe(403);
    expect((await req(t, "POST", `/v1/alerts/${id}/notes`, viewer, { body: "x" })).statusCode).toBe(403);
    expect((await req(t, "POST", `/v1/alerts/${id}/incident`, viewer, { reason: "abc" })).statusCode).toBe(403);
    expect((await req(t, "POST", "/v1/alerts/suppressions/preview", viewer, { scope: { rule_id: rule } })).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/alerts" })).statusCode).toBe(401);
    expect((await req(t, "GET", "/v1/alerts", { authorization: `Bearer ${t.keys.sensor}` })).statusCode).toBe(403);
    expect((await req(t, "GET", `/v1/alerts/al_000000000000`, viewer)).statusCode).toBe(404);
  });

  it("filters are parameterised: hostile text matches nothing and breaks nothing", async () => {
    const t = await mk();
    const { rule, ids } = await seed(t, ["a"]);
    hit(t, rule, ids.a![0]!, "canary", "2026-02-01T10:00:00.000Z");
    api(t).drain();
    const ann = t.asPerson("ann", "analyst");
    for (const bad of ["' OR 1=1 --", "%", "a'; DROP TABLE alerts_alert; --", "\\", "%' ESCAPE '"]) {
      const r = await req(t, "GET", `/v1/alerts?q=${encodeURIComponent(bad)}`, ann);
      expect(r.statusCode).toBe(200);
      expect(r.json().alerts).toHaveLength(0);
      for (const key of ["host", "rule", "assignee"]) expect((await req(t, "GET", `/v1/alerts?${key}=${encodeURIComponent(bad)}`, ann)).json().alerts).toHaveLength(0);
    }
    expect((await list(t, "?q=a")).alerts).toHaveLength(1);
    expect((await list(t, "?assignee=unassigned")).alerts).toHaveLength(1);
    expect((await list(t, "?severity=low&severity=medium&severity=high&severity=critical&status=new&ring=canary")).alerts).toHaveLength(1);
    expect((await req(t, "GET", "/v1/alerts?sort=priority;DROP", ann)).statusCode).toBe(400);
    expect((await req(t, "GET", "/v1/alerts?status=x", ann)).statusCode).toBe(400);
    expect((await req(t, "GET", "/v1/alerts?cursor=garbage", ann)).statusCode).toBe(400);
    expect((await req(t, "GET", "/v1/alerts?limit=9999", ann)).statusCode).toBe(400);
    expect((await list(t, "?min_age_minutes=500000")).alerts).toHaveLength(0);
    const page = await list(t, "?limit=1");
    expect(page.next_cursor).toBeNull();
    expect((await req(t, "GET", "/v1/alerts/model", ann)).json().formula).toContain("priority");
  });
});
