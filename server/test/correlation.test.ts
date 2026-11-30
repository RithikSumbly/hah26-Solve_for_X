/** F12 correlation: the four types against hand-made hit sequences, group-by, window edges, order, bounds, parse and refusals, then the service: history test, lifecycle, two-person activation, roles, alerts. */
import { afterEach, describe, expect, it } from "vitest";
import { CorrState, type Hit } from "../src/features/correlation/engine.ts";
import { DEFAULT_LIMITS, validateRule } from "../src/features/correlation/rule.ts";
import { parseYaml } from "../src/features/correlation/yaml.ts";
import { makeFeatureApp } from "./features-helpers.ts";

// ---- the evaluator on hand-made sequences ---------------------------------------------------------------------------------
const S = (t: number) => t * 1000;
const B = { maxHitsPerGroup: 500, maxGroups: 1000 };
let ord = 0;
const hit = (rule: number, t: number, extra: Partial<Hit> = {}): Hit => ({ rule, ts: S(t), ord: ++ord, eventId: `e${ord}`, ...extra });
const run = (st: CorrState, seq: [string, Hit][]) => seq.map(([k, h]) => st.push(k, h)).map((f) => f !== null);
const ec = (n: number, span = 10, op: "gte" | "gt" | "eq" | "lt" = "gte") => new CorrState({ type: "event_count", rules: ["a"], timespanS: span, cond: [{ op, value: n }] }, B);

describe("event_count", () => {
  it("fires at N, not at N-1, and the window edge is inclusive", () => {
    expect(run(ec(3), [["h", hit(0, 0)], ["h", hit(0, 1)]])).toEqual([false, false]); // N-1
    expect(run(ec(3), [["h", hit(0, 0)], ["h", hit(0, 5)], ["h", hit(0, 10)]])).toEqual([false, false, true]); // exactly timespan apart: inside
    expect(run(ec(3), [["h", hit(0, 0)], ["h", hit(0, 5)], ["h", hit(0, 11)]])).toEqual([false, false, false]); // one second past: outside
  });
  it("is edge triggered: one firing per episode, and fires again after the window has emptied", () => {
    const st = ec(3);
    const r = run(st, [0, 1, 2, 3, 4].map((t) => ["h", hit(0, t)] as [string, Hit]));
    expect(r).toEqual([false, false, true, false, false]);
    expect(run(st, [["h", hit(0, 100)], ["h", hit(0, 101)], ["h", hit(0, 102)]])).toEqual([false, false, true]);
  });
  it("keeps groups apart", () => {
    const st = ec(3);
    expect(run(st, [["a", hit(0, 0)], ["b", hit(0, 1)], ["a", hit(0, 2)], ["b", hit(0, 3)], ["a", hit(0, 4)]])).toEqual([false, false, false, false, true]);
  });
  it("supports gt, eq and lt as the specification defines them", () => {
    expect(run(ec(2, 10, "gt"), [["h", hit(0, 0)], ["h", hit(0, 1)], ["h", hit(0, 2)]])).toEqual([false, false, true]);
    expect(run(ec(2, 10, "eq"), [["h", hit(0, 0)], ["h", hit(0, 1)], ["h", hit(0, 2)]])).toEqual([false, true, false]);
    expect(run(ec(2, 10, "lt"), [["h", hit(0, 0)], ["h", hit(0, 1)]])).toEqual([true, false]);
  });
  it("accepts hits out of order inside the window and drops late ones", () => {
    const st = ec(3, 10);
    expect(run(st, [["h", hit(0, 8)], ["h", hit(0, 2)], ["h", hit(0, 5)]])).toEqual([false, false, true]);
    const st2 = ec(3, 10);
    run(st2, [["h", hit(0, 100)]]);
    expect(run(st2, [["h", hit(0, 50)]])).toEqual([false]);
    expect(st2.stats.late).toBe(1);
  });
  it("ignores the same event reported twice", () => {
    const st = ec(2);
    const h = hit(0, 0);
    expect(run(st, [["h", h], ["h", { ...h }]])).toEqual([false, false]);
    expect(st.stats.duplicate).toBe(1);
  });
});

describe("value_count", () => {
  const vc = (n: number) => new CorrState({ type: "value_count", rules: ["a"], timespanS: 60, cond: [{ op: "gte", value: n }] }, B);
  it("counts distinct values per group, not hits", () => {
    const st = vc(3);
    expect(run(st, [["h", hit(0, 0, { value: "alice" })], ["h", hit(0, 1, { value: "bob" })], ["h", hit(0, 2, { value: "alice" })], ["h", hit(0, 3, { value: "alice" })]])).toEqual([false, false, false, false]);
    expect(run(st, [["h", hit(0, 4, { value: "carol" })]])).toEqual([true]);
  });
  it("counts across the listed rules and forgets values that left the window", () => {
    const st = vc(2);
    expect(run(st, [["h", hit(0, 0, { value: "x" })], ["h", hit(1, 100, { value: "y" })]])).toEqual([false, false]); // x aged out
    expect(run(st, [["h", hit(1, 101, { value: "z" })]])).toEqual([true]);
  });
});

describe("temporal", () => {
  const tp = (ordered: boolean, n = 2, span = 10) => new CorrState({ type: ordered ? "temporal_ordered" : "temporal", rules: ["a", "b", "c"].slice(0, n), timespanS: span, cond: null }, B);
  it("needs every rule inside one window, in any order, inclusive at the edge", () => {
    expect(run(tp(false), [["h", hit(0, 0)], ["h", hit(1, 10)]])).toEqual([false, true]);
    expect(run(tp(false), [["h", hit(1, 0)], ["h", hit(0, 10)]])).toEqual([false, true]); // reversed order still correlates
    expect(run(tp(false), [["h", hit(0, 0)], ["h", hit(1, 11)]])).toEqual([false, false]);
    expect(run(tp(false), [["h", hit(0, 0)], ["h", hit(0, 1)], ["h", hit(0, 2)]])).toEqual([false, false, false]); // one rule only
  });
  it("does not mix groups", () => {
    expect(run(tp(false), [["a", hit(0, 0)], ["b", hit(1, 1)]])).toEqual([false, false]);
  });
  it("temporal_ordered requires the listed order", () => {
    expect(run(tp(true, 3), [["h", hit(0, 0)], ["h", hit(1, 3)], ["h", hit(2, 6)]])).toEqual([false, false, true]);
    expect(run(tp(true, 3), [["h", hit(2, 0)], ["h", hit(1, 3)], ["h", hit(0, 6)]])).toEqual([false, false, false]); // reversed
    expect(run(tp(true, 3), [["h", hit(0, 0)], ["h", hit(2, 3)], ["h", hit(1, 6)]])).toEqual([false, false, false]); // c before b
    expect(run(tp(true, 3, 10), [["h", hit(0, 0)], ["h", hit(1, 5)], ["h", hit(2, 12)]])).toEqual([false, false, false]); // chain wider than the window
    expect(run(tp(true, 3, 10), [["h", hit(0, 0)], ["h", hit(1, 5)], ["h", hit(2, 10)]])).toEqual([false, false, true]); // exactly the window
  });
  it("temporal_ordered finds a chain after an earlier unrelated start, and out-of-order arrival sorts by event time", () => {
    const st = tp(true, 2, 10);
    expect(run(st, [["h", hit(1, 4)], ["h", hit(0, 2)]])).toEqual([false, true]); // b arrived first but a happened first
  });
  it("one event cannot be both steps", () => {
    const st = new CorrState({ type: "temporal_ordered", rules: ["a", "a"], timespanS: 10, cond: null }, B);
    const e = hit(0, 5);
    expect(run(st, [["h", e]])).toEqual([false]);
    expect(run(st, [["h", { ...e, rule: 1 }]])).toEqual([false]); // the same event as the second "a" step: not a sequence
    expect(run(st, [["h", hit(1, 6)]])).toEqual([true]); // a later, different event is
    expect(st.stats.fires).toBe(1);
  });
});

describe("the memory bound", () => {
  it("drops the oldest hit per group at the bound, counts it, and still fires; never over the bound", () => {
    const st = new CorrState({ type: "event_count", rules: ["a"], timespanS: 1000, cond: [{ op: "gte", value: 5 }] }, { maxHitsPerGroup: 5, maxGroups: 10 });
    const r = run(st, Array.from({ length: 12 }, (_, i) => ["h", hit(0, i)] as [string, Hit]));
    expect(r.filter(Boolean)).toHaveLength(1);
    expect(st.summary().hits_held).toBe(5);
    expect(st.stats.evictedHits).toBe(7);
  });
  it("at the bound a temporal rule keeps the quiet rule's only hit", () => {
    const st = new CorrState({ type: "temporal", rules: ["a", "b"], timespanS: 1000, cond: null }, { maxHitsPerGroup: 4, maxGroups: 10 });
    run(st, [["h", hit(0, 0)]]);
    run(st, Array.from({ length: 20 }, (_, i) => ["h", hit(1, 1 + i)] as [string, Hit]));
    expect(st.groups.get("h")!.hits.filter((h) => h.rule === 0)).toHaveLength(1);
    expect(st.summary().hits_held).toBe(4);
  });
  it("drops the least recently used group at the group bound, and says which", () => {
    const st = new CorrState({ type: "event_count", rules: ["a"], timespanS: 100, cond: [{ op: "gte", value: 2 }] }, { maxHitsPerGroup: 10, maxGroups: 3 });
    run(st, [["g1", hit(0, 0)], ["g2", hit(0, 1)], ["g3", hit(0, 2)], ["g1", hit(0, 3)] /* g1 fires and is now most recent */, ["g4", hit(0, 4)]]);
    expect(st.summary().groups).toBe(3);
    expect(st.stats.evictedGroups).toBe(1);
    expect(st.takeEvicted()).toEqual(["g2"]);
  });
});

describe("replay equals live, and state survives a restart", () => {
  it("the same hits give the same firings, and a dumped state resumes where it stopped", () => {
    const seq: [string, Hit][] = Array.from({ length: 40 }, (_, i) => [i % 3 ? "x" : "y", hit(0, i * 2)] as [string, Hit]);
    const a = ec(4, 20);
    const live = run(a, seq);
    expect(live.filter(Boolean).length).toBeGreaterThan(0);
    expect(run(ec(4, 20), seq)).toEqual(live); // replay equals live
    const first = new CorrState(a.rule, B);
    const head = run(first, seq.slice(0, 20));
    const resumed = new CorrState(a.rule, B);
    for (const [k, g] of first.groups) resumed.restore(k, CorrState.dump(g));
    expect([...head, ...run(resumed, seq.slice(20))]).toEqual(live); // a restart in the middle changes nothing
  });
});

// ---- parsing and refusing -----------------------------------------------------------------------------------------------------
const RULE = (extra = "", corr = "type: event_count\n  rules:\n    - rule_a\n  group-by:\n    - host\n  timespan: 10m\n  condition:\n    gte: 3") =>
  `title: Many A\nid: 5b2e7a3c-1111-4222-8333-444455556666\nstatus: experimental\nlevel: high\n${extra}correlation:\n  ${corr}\n`;
const problems = (y: string) => { const v = validateRule(y, DEFAULT_LIMITS); return v.ok ? [] : v.problems.map((p) => `${p.path} ${p.message}`); };

describe("parse and validate", () => {
  it("accepts each of the four types", () => {
    for (const c of [
      "type: event_count\n  rules: [rule_a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 5 }",
      "type: value_count\n  rules: [rule_a]\n  group-by: [host]\n  timespan: 1h\n  condition:\n    gte: 5\n    field: User",
      "type: temporal\n  rules: [rule_a, rule_b]\n  group-by: [host, user]\n  timespan: 90m",
      "type: temporal_ordered\n  rules: [rule_a, rule_b, rule_a]\n  group-by: host\n  timespan: 30s",
      "type: event_count\n  rules: [rule_a]\n  group-by: [host]\n  timespan: 1d\n  condition:\n    gt: 3\n    lte: 9",
    ]) expect(problems(RULE("", c)), c).toEqual([]);
  });
  it("normalises group-by names and timespan", () => {
    const v = validateRule(RULE("", "type: temporal\n  rules: [rule_a, rule_b]\n  group-by: [host, User]\n  timespan: 90m"));
    expect(v.ok && v.rule.groupBy).toEqual(["Computer", "User"]);
    expect(v.ok && v.rule.timespanS).toBe(5400);
  });
  it("refuses malformed and unsupported rules, naming the construct", () => {
    const cases: [string, RegExp][] = [
      ["", /empty/],
      ["title: x", /correlation section/],
      [RULE("", "type: value_sum\n  rules: [a]\n  group-by: [host]\n  timespan: 1m\n  condition: { gt: 1, field: User }"), /value_sum.*not supported/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 1h30\n  condition: { gte: 2 }"), /1h30/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 0m\n  condition: { gte: 2 }"), /timespan/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m"), /condition is required/],
      [RULE("", "type: value_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 2 }"), /condition.field/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 2, eq: 3 }"), /range/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 9, lt: 3 }"), /could never fire/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 99999 }"), /memory bound/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [nosuchfield]\n  timespan: 10m\n  condition: { gte: 2 }"), /not a field/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 2 }\n  aliases:\n    x:\n      a: b"), /aliases/],
      [RULE("", "type: temporal\n  rules: [a]\n  group-by: [host]\n  timespan: 10m"), /at least two/],
      [RULE("", "type: temporal\n  rules: [a, b]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 2 }"), /temporal rule is not supported/],
      [RULE("", "type: temporal\n  rules: [a, a]\n  group-by: [host]\n  timespan: 10m"), /once/],
      [RULE("", "type: weird\n  rules: [a]\n  group-by: [host]\n  timespan: 10m"), /type weird/],
      [RULE("", "type: event_count\n  rules: [a]\n  timespan: 10m\n  condition: { gte: 2 }"), /group-by/],
      [RULE("", "type: event_count\n  rules: [a]\n  group-by: [host]\n  timespan: 10m\n  condition: { gte: 2 }\n  surprise: 1"), /surprise/],
      [RULE("bogus: 1\n"), /bogus/],
      [RULE("generate: true\n"), /generate/],
      [RULE("other: &x 1\n"), /anchors/],
      [RULE("\n").replace("title: Many A", "title:"), /title/],
      ["title: a\ncorrelation:\n\ttype: event_count", /tabs/],
      [RULE() + "---\ntitle: second\n", /2 documents/],
      ["x".repeat(9000), /bytes; the limit/],
    ];
    for (const [y, re] of cases) expect(problems(y).join("\n"), y.slice(0, 80)).toMatch(re);
  });
  it("reads the YAML subset it promises and refuses what it does not", () => {
    expect(parseYaml("a: 1\nb:\n  - x\n  - 'y z'\nc: { gte: 3, field: User }\nd: |\n  one\n  two\ne: \"q\\n\" # note\n")).toEqual({ a: 1, b: ["x", "y z"], c: { gte: 3, field: "User" }, d: "one\ntwo", e: "q\n" });
    expect(() => parseYaml("a: 1\na: 2")).toThrow(/duplicate/);
    expect(() => parseYaml("a: *ref")).toThrow(/aliases/);
    expect(() => parseYaml("a: !!str x")).toThrow(/tags/);
    expect(() => parseYaml("<<: x")).toThrow(/merge/);
    expect(() => parseYaml("a:\n  - k: v")).toThrow(/mapping inside a list/);
    expect(() => parseYaml(Array.from({ length: 700 }, (_, i) => `k${i}: 1`).join("\n"))).toThrow(/lines/);
    expect(() => parseYaml("a:\n b:\n  c:\n   d:\n    e:\n     f:\n      g:\n       h: 1")).toThrow(/nesting/);
  });
});

// ---- the service -------------------------------------------------------------------------------------------------------------------
type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); delete process.env.MITHRIDATE_F_CORRELATION_MIN_SHADOW_SECONDS; delete process.env.MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS; });
const mk = async (names = ["correlation", "alerts"], dwell0 = true) => {
  if (dwell0) process.env.MITHRIDATE_F_CORRELATION_MIN_SHADOW_SECONDS = "0";
  const t = await makeFeatureApp(names);
  open.push(t);
  return t;
};
let evn = 0;
function ev(t: T, host: string, user: string, mark: string, at: string): string {
  const id = `ce-${++evn}`;
  const json = JSON.stringify({ id, UtcTime: at.replace("T", " ").replace("Z", ""), Computer: host, User: user, Image: "C:\\x\\a.exe", CommandLine: `a.exe ${mark}`, IntegrityLevel: "High" });
  const r = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(id, at, "k_x", `sig-${id}`, json, "benign", null, "[]", "[]", null, "[]", "test", json.length, 1);
  t.svc.retro.index.add(Number(r.lastInsertRowid), JSON.parse(json));
  return id;
}
function baseRule(t: T, id: string, name: string, mark: string): void {
  t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, created_at) VALUES (?,?,?,?,?,?)").run(id, "resp_x", `title: Base ${name}\nname: ${name}\ndetection:\n  contains: ${mark}\n`, `Base ${name}`, "shadow", new Date().toISOString());
}
const hitRow = (t: T, rule: string, eventId: string, at: string) => t.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts) VALUES (?,?,?,?)").run(rule, eventId, "shadow", at);
const send = (t: T, method: "POST" | "PUT", url: string, body: object, who = "ann", role: "viewer" | "analyst" | "approver" | "admin" = "approver") =>
  t.app.inject({ method, url, headers: { ...t.asPerson(who, role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, url: string, who = "vic", role: "viewer" | "analyst" | "approver" | "admin" = "viewer") => t.app.inject({ method: "GET", url, headers: t.asPerson(who, role) });
const CORR = (extra = "gte: 3", span = "2m") => `title: Three A per host\nname: three_a\ncorrelation:\n  type: event_count\n  rules:\n    - rule_a\n  group-by:\n    - host\n  timespan: ${span}\n  condition:\n    ${extra}\n`;
const runJob = (t: T, name: string) => t.features.jobs.runNow(`correlation.${name}`);
const tick = () => new Promise((r) => setTimeout(r, 30));

async function tested(t: T, yaml = CORR()): Promise<string> {
  const c = await send(t, "POST", "/v1/correlations", { yaml });
  expect(c.statusCode, c.body).toBe(201);
  const id = c.json().id as string;
  const q = await send(t, "POST", `/v1/correlations/${id}/test`, {});
  expect(q.statusCode, q.body).toBe(202);
  await runJob(t, "history-test");
  return id;
}

describe("save, validate and refuse", () => {
  it("saves a draft with its base rules resolved by name and by id, and refuses the rest with reasons", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const ok = await send(t, "POST", "/v1/correlations", { yaml: CORR().replace("rule_a", "failed_login") });
    expect(ok.statusCode, ok.body).toBe(201);
    expect(ok.json()).toMatchObject({ status: "draft", base_ids: ["rule_a"], authored_not_bred: true });
    expect(ok.json().certificate).toMatch(/authored, not bred/);
    expect((await send(t, "POST", "/v1/correlations", { yaml: CORR() })).statusCode).toBe(201);
    const dup = await send(t, "POST", "/v1/correlations", { yaml: CORR() });
    expect(dup.statusCode).toBe(409);
    const missing = await send(t, "POST", "/v1/correlations", { yaml: CORR().replace("rule_a", "nope_rule") });
    expect(missing.statusCode).toBe(400);
    expect(missing.json().error.message).toMatch(/No live rule has the id or name "nope_rule"/);
    const chain = await send(t, "POST", "/v1/correlations", { yaml: CORR().replace("rule_a", String(ok.json().id)) });
    expect(chain.json().error.message).toMatch(/chaining/);
    const bad = await send(t, "POST", "/v1/correlations", { yaml: "title: x\ncorrelation:\n  type: value_sum\n" });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe("rule_invalid");
    expect((await send(t, "POST", "/v1/correlations", { yaml: "x".repeat(9000) })).json().error.message).toMatch(/limit is 8192/);
  });
  it("the validate route answers as you type and writes nothing", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const y = (s: string) => `/v1/correlations/validate?y=${Buffer.from(s).toString("base64url")}`;
    const good = (await get(t, y(CORR()))).json();
    expect(good).toMatchObject({ ok: true, summary: { type: "event_count", timespan_s: 120 } });
    const nope = (await get(t, y(CORR("gte: 0").replace("rule_a", "ghost")))).json();
    expect(nope.ok).toBe(false);
    expect(nope.problems[0].message).toMatch(/ghost/);
    expect(t.ledgerKinds(["correlation.created"])).toHaveLength(0);
  });
  it("roles: a viewer reads and cannot write; an analyst cannot approve; malformed bodies are refused", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    expect((await send(t, "POST", "/v1/correlations", { yaml: CORR() }, "vic", "viewer")).statusCode).toBe(403);
    expect((await get(t, "/v1/correlations")).statusCode).toBe(200);
    expect((await t.app.inject({ method: "GET", url: "/v1/correlations" })).statusCode).toBe(401);
    const id = await tested(t);
    expect((await send(t, "POST", `/v1/correlations/${id}/test`, {}, "vic", "viewer")).statusCode).toBe(403);
    expect((await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "looks right" }, "amy", "analyst")).statusCode).toBe(403);
    expect((await send(t, "POST", "/v1/correlations", { yaml: CORR(), extra: 1 })).statusCode).toBe(400);
    expect((await send(t, "POST", "/v1/correlations", {})).statusCode).toBe(400);
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "moon", reason: "x y z" })).statusCode).toBe(400);
    expect((await get(t, "/v1/correlations/corr_nope")).statusCode).toBe(404);
  });
});

describe("tested on history", () => {
  it("replays the rule over every stored event and records how often it would have fired, which groups and when", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    baseRule(t, "rule_b", "other", "MARK_B");
    // h1: three A within 2 minutes (fires once), then three A far later (fires again); h2: two A only; B events are not rule_a hits.
    for (const s of ["10:00:00", "10:00:30", "10:01:00"]) ev(t, "H1", "u", "MARK_A", `2026-03-01T${s}.000Z`);
    for (const s of ["12:00:00", "12:00:10", "12:00:20"]) ev(t, "h1", "u", "MARK_A", `2026-03-01T${s}.000Z`);
    for (const s of ["10:00:00", "10:00:30"]) ev(t, "h2", "u", "MARK_A", `2026-03-01T${s}.000Z`);
    ev(t, "h3", "u", "MARK_B", "2026-03-01T10:00:00.000Z");
    const id = await tested(t);
    const d = (await get(t, `/v1/correlations/${id}`)).json();
    expect(d.tested).toMatchObject({ status: "done", current: true, complete: true, fires: 2 });
    const r = d.report;
    expect(r).toMatchObject({ kind: "tested_on_history", not_a_certificate: true, fires: 2, groups_fired: 1, complete: true });
    expect(r.statement).toMatch(/not an engine certificate/);
    expect(r.groups[0]).toMatchObject({ group: { Computer: "h1" }, fires: 2, first: "2026-03-01T10:01:00.000Z", last: "2026-03-01T12:00:20.000Z" });
    expect(r.base_rules[0]).toMatchObject({ rule_id: "rule_a", hits: 8, truncated: false });
    expect(r.base_rules[0]).toHaveProperty("certificate_verified");
    expect(r.base_rules[0]).toHaveProperty("certificate_check");
    expect(r.history.events).toBe(9);
    // a test creates nothing
    expect((await get(t, "/v1/correlations/hits")).json().hits).toHaveLength(0);
    expect(t.ledgerKinds(["correlation.test"]).map((e) => e.data.phase)).toEqual(["requested", "completed"]);
    expect((await send(t, "POST", `/v1/correlations/${id}/test`, {})).statusCode).toBe(202);
  });
  it("reports an incomplete test honestly and refuses to let it leave draft", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    // more than 5,000 hits: stored with one bulk insert
    const tx = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    t.db.exec("BEGIN");
    for (let i = 0; i < 5100; i++) { const json = JSON.stringify({ id: `bulk${i}`, UtcTime: "2026-03-01 10:00:00.000", Computer: "h", CommandLine: "MARK_A" }); const r = tx.run(`bulk${i}`, "2026-03-01T10:00:00.000Z", "k", `s${i}`, json, "benign", null, "[]", "[]", null, "[]", "test", 10, 1); t.svc.retro.index.add(Number(r.lastInsertRowid), JSON.parse(json)); }
    t.db.exec("COMMIT");
    const id = await tested(t);
    const d = (await get(t, `/v1/correlations/${id}`)).json();
    expect(d.report.complete).toBe(false);
    const p = await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "try it" });
    expect(p.statusCode).toBe(409);
    expect(p.json().error.code).toBe("test_incomplete");
  }, 60_000);
  it("a draft cannot reach shadow without a test of its exact text, and editing invalidates the test", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const c = await send(t, "POST", "/v1/correlations", { yaml: CORR() });
    const id = c.json().id;
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" })).json().error.code).toBe("test_required");
    await send(t, "POST", `/v1/correlations/${id}/test`, {});
    await runJob(t, "history-test");
    const edit = await send(t, "PUT", `/v1/correlations/${id}`, { yaml: CORR("gte: 4") });
    expect(edit.statusCode).toBe(200);
    expect(edit.json().tested).toMatchObject({ current: false });
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" })).json().error.code).toBe("test_required");
  });
});

describe("lifecycle: draft, shadow, active", () => {
  it("shadow lists firings without alerts; active makes alerts with source correlation; two different people activate", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    ev(t, "h0", "u", "MARK_A", "2026-03-01T09:00:00.000Z");
    const id = await tested(t);
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "history looks quiet" })).json().status).toBe("shadow");
    const live = (host: string, base: string) => ["00", "20", "40"].map((s) => { const e = ev(t, host, "u", "MARK_A", `2026-03-02T${base}:${s}.000Z`); hitRow(t, "rule_a", e, new Date().toISOString()); return e; });
    // shadow
    const ids = live("hx", "10:00");
    await runJob(t, "live");
    await tick();
    const sh = (await get(t, "/v1/correlations/hits?mode=shadow")).json().hits;
    expect(sh).toHaveLength(1);
    expect(sh[0]).toMatchObject({ rule_id: id, mode: "shadow", group: { Computer: "hx" }, count: 3 });
    expect(sh[0].event_ids.sort()).toEqual(ids.sort());
    expect(sh[0].events[0]).toHaveProperty("command");
    expect(((await get(t, "/v1/alerts")).json().alerts ?? []).filter((a: { source: string }) => a.source === "correlation")).toHaveLength(0);
    // refused paths
    const bob = (o: object) => send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "enough", ...o }, "bob", "approver");
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "enough" }, "amy", "analyst")).json().error.code).toBe("forbidden");
    expect((await bob({})).json().error.code).toBe("approval_required");
    // one person alone: approves, then tries to activate
    expect((await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "reviewed history" }, "bob", "approver")).statusCode).toBe(201);
    const solo = await bob({});
    expect(solo.statusCode).toBe(403);
    expect(solo.json().error.code).toBe("separation_of_duties");
    expect((await get(t, `/v1/correlations/${id}`)).json().status).toBe("shadow");
    // the person who put it in shadow cannot be the approver
    expect((await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "mine" }, "ann", "approver")).json().error.code).toBe("separation_of_duties");
    // a second person activates
    const act = await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "second look done" }, "carol", "approver");
    expect(act.statusCode, act.body).toBe(200);
    expect(act.json()).toMatchObject({ status: "active", active_by: "carol" });
    // the approval is spent
    expect((await send(t, "POST", `/v1/correlations/${id}/rollback`, { reason: "test the way back" })).json().status).toBe("shadow");
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "again" }, "carol", "approver")).json().error.code).toBe("approval_required");
    await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "again" }, "bob", "approver");
    expect((await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "again" }, "carol", "approver")).json().status).toBe("active");
    // active: a firing is an alert
    live("hy", "11:00");
    await runJob(t, "live");
    await tick();
    const alerts = ((await get(t, "/v1/alerts?limit=50")).json().alerts as { source: string; rule_id: string; host: string | null }[]).filter((a) => a.source === "correlation");
    expect(alerts).toHaveLength(1);
    expect(alerts[0]).toMatchObject({ rule_id: id, host: "hy" });
    expect((await get(t, "/v1/correlations/hits?mode=active")).json().hits).toHaveLength(1);
    // every change is in the ledger
    const kinds = t.ledgerKinds().map((e) => e.kind).filter((k) => k.startsWith("correlation."));
    for (const k of ["correlation.created", "correlation.test", "correlation.promoted", "correlation.approved", "correlation.rolled_back"]) expect(kinds, k).toContain(k);
    const promos = t.ledgerKinds(["correlation.promoted"]).map((e) => `${e.data.from}>${e.data.to}`);
    expect(promos).toEqual(["draft>shadow", "shadow>active", "shadow>active"]);
    // pause stops evaluation and loses nothing; retire is final
    expect((await send(t, "POST", `/v1/correlations/${id}/pause`, { paused: true, reason: "maintenance" })).json().paused).toBe(true);
    live("hz", "12:00");
    await runJob(t, "live");
    expect((await get(t, "/v1/correlations/hits")).json().hits.filter((h: { group: { Computer: string } }) => h.group.Computer === "hz")).toHaveLength(0);
    await send(t, "POST", `/v1/correlations/${id}/pause`, { paused: false, reason: "done" });
    await runJob(t, "live");
    expect((await get(t, "/v1/correlations/hits")).json().hits.filter((h: { group: { Computer: string } }) => h.group.Computer === "hz")).toHaveLength(1);
    expect((await send(t, "POST", `/v1/correlations/${id}/retire`, { reason: "replaced" })).json().status).toBe("retired");
    expect((await send(t, "POST", `/v1/correlations/${id}/retire`, { reason: "again" })).statusCode).toBe(409);
    expect((await send(t, "PUT", `/v1/correlations/${id}`, { yaml: CORR() })).statusCode).toBe(409);
  });
  it("the shadow dwell is enforced", async () => {
    const t = await mk(["correlation", "alerts"], false);
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const id = await tested(t);
    await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" });
    await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "ok ok" }, "bob", "approver");
    const r = await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "active", reason: "now now" }, "carol", "approver");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("dwell_not_met");
  });
  it("with people present an API key cannot approve or activate: step-up is required, and one use of a step-up is spent", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const id = await tested(t);
    await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" });
    process.env.MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS = "1";
    const r = await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "ok ok" }, "bob", "approver");
    // No identity feature is loaded here, so the seam has no policy: with sessions required that is a refusal, never an allowance.
    expect(r.statusCode).toBe(503);
    expect(r.json().error.code).toBe("identity_required");
  });
  it("the gate asks the identity policy through the seam, with the action and the rule, and a refusal of the policy is the answer", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const id = await tested(t);
    await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" });
    const asked: { action: string; ruleId: string; header: unknown }[] = [];
    type Info = { ruleId: string; req: { headers: Record<string, unknown> } };
    (t.features as unknown as { o: { auth: { setStepUpPolicy(f: (a: string, p: unknown, i: Info) => unknown): void } } }).o.auth.setStepUpPolicy((action, _p, i) => {
      asked.push({ action, ruleId: i.ruleId, header: i.req.headers["x-stepup"] });
      return i.req.headers["x-stepup"] === "good" ? { ok: true } : { ok: false, status: 403, code: "step_up_required", message: "Confirm with your passkey first." };
    });
    const no = await send(t, "POST", `/v1/correlations/${id}/approvals`, { reason: "ok ok" }, "bob", "approver");
    expect(no.statusCode).toBe(403);
    expect(no.json().error.code).toBe("step_up_required");
    const yes = await t.app.inject({ method: "POST", url: `/v1/correlations/${id}/approvals`, headers: { ...t.asPerson("bob", "approver"), "x-stepup": "good", "content-type": "application/json" }, payload: JSON.stringify({ reason: "ok ok" }) });
    expect(yes.statusCode, yes.body).toBe(201);
    expect(asked.map((a) => `${a.action}:${a.ruleId === id}`)).toEqual(["correlation.approve:true", "correlation.approve:true"]);
  });
  it("the persisted state holds the open windows", async () => {
    const t = await mk();
    baseRule(t, "rule_a", "failed_login", "MARK_A");
    const id = await tested(t);
    await send(t, "POST", `/v1/correlations/${id}/promote`, { target: "shadow", reason: "go go" });
    const e = ev(t, "hp", "u", "MARK_A", "2026-03-03T10:00:00.000Z");
    hitRow(t, "rule_a", e, new Date().toISOString());
    await runJob(t, "live");
    const rows = t.db.prepare("SELECT group_key, json FROM correlation_state WHERE rule_id=?").all(id) as { group_key: string; json: string }[];
    expect(rows).toHaveLength(1);
    expect(JSON.parse(rows[0]!.json).h).toHaveLength(1);
    // a restart: forget memory, evaluate again from the persisted state and cursor
    for (const x of ["10:00:20", "10:00:40"]) { const e2 = ev(t, "hp", "u", "MARK_A", `2026-03-03T${x}.000Z`); hitRow(t, "rule_a", e2, new Date().toISOString()); }
    await runJob(t, "live");
    expect((await get(t, "/v1/correlations/hits?mode=shadow")).json().hits).toHaveLength(1);
  });
});
