import { afterEach, describe, expect, it } from "vitest";
import { necessaryCondition, planPrefilter, MAX_PHRASES } from "../src/retrohunt.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const post = (t: T, role: Role, body: string, headers: Record<string, string> = {}) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson", ...headers }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });

async function makeRule(t: T): Promise<string> {
  expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
  await t.svc.idle();
  const rules = (await get(t, "viewer", "/v1/rules")).json().rules;
  expect(rules).toHaveLength(1);
  return rules[0].id as string;
}
/** A stored event that is normal activity (disposition self) and that the fixture rule matches. */
function storeSelfHit(t: T, n: number, host = "ws-0001") {
  const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
  for (let i = 0; i < n; i++) {
    const json = JSON.stringify({ id: `self-${i}`, UtcTime: "2026-01-02 00:00:00.000", Computer: host, Image: "C:\\Windows\\notepad.exe", CommandLine: `notepad.exe FIXTURE_NOVEL normal ${i}` });
    const r = ins.run(`self-${i}`, new Date(Date.parse("2026-01-02T00:00:00Z") + i * 1000).toISOString(), "k_x", `sigself${i}`, json, "self", null, "[]", "[]", null, "[]", "test", json.length, 1);
    t.svc.retro.index.add(Number(r.lastInsertRowid), JSON.parse(json));
  }
}

describe("necessary condition", () => {
  const lit = (s: string) => ({ k: "lit", s });
  const item = (resolved: string, values: object[][], extra: object = {}) => ({ field: resolved, resolved, known: true, modifiers: [], values, all: false, cased: false, ...extra });
  const str = (...p: object[]) => ({ kind: "str", pattern: p });
  const any = { k: "any" };
  const rule = (sels: Record<string, object>, condition: object) => ({ selections: sels, condition });
  const map = (...items: object[]) => ({ kind: "map", items });

  it("ANDs items, ORs values, drops negations, short literals, regexes and other fields", () => {
    const r = rule(
      { a: map(item("CommandLine", [[str(any, lit("Powershell"), any)], [str(any, lit("cmd.exe"), any)]]), item("Image", [[str(any, lit("\\evil.exe"))]])), f: map(item("CommandLine", [[str(any, lit("benign-thing"), any)]])) },
      { op: "and", args: [{ op: "ref", name: "a" }, { op: "not", arg: { op: "ref", name: "f" } }] },
    );
    expect(necessaryCondition(r)).toEqual({
      t: "and", args: [
        { t: "or", args: [{ t: "lit", field: "CommandLine", text: "powershell" }, { t: "lit", field: "CommandLine", text: "cmd.exe" }] },
        { t: "lit", field: "Image", text: "\\evil.exe" },
      ],
    });
    expect(necessaryCondition(rule({ a: map(item("CommandLine", [[str(any, lit("ab"), any)]])) }, { op: "ref", name: "a" }))).toBeNull(); // 2 characters
    expect(necessaryCondition(rule({ a: map(item("CommandLine", [[{ kind: "re", source: "abc+", flags: "" }]])) }, { op: "ref", name: "a" }))).toBeNull();
    expect(necessaryCondition(rule({ a: map(item("User", [[str(any, lit("system"), any)]])) }, { op: "ref", name: "a" }))).toBeNull(); // not indexed
    expect(necessaryCondition(rule({ a: map(item("CommandLine", [[str(any, lit("abcdef"), any)]])) }, { op: "not", arg: { op: "ref", name: "a" } }))).toBeNull();
  });
  it("an OR with any unconstrained branch is unconstrained (never narrows what it cannot prove)", () => {
    const r = rule(
      { a: map(item("CommandLine", [[str(any, lit("abcdef"), any)]])), b: map(item("User", [[str(any, lit("system"), any)]])) },
      { op: "or", args: [{ op: "ref", name: "a" }, { op: "ref", name: "b" }] },
    );
    expect(necessaryCondition(r)).toBeNull();
  });
  it("unknown shapes and cased capital sigma give a full scan", () => {
    expect(necessaryCondition({ needle: "x" })).toBeNull();
    expect(necessaryCondition(null)).toBeNull();
    const cased = rule({ a: map(item("CommandLine", [[str(any, lit("xx\u0391\u03a3"), any)]], { cased: true })) }, { op: "ref", name: "a" });
    expect(necessaryCondition(cased)).toBeNull();
  });
  it("quotes phrases, and goes to a full scan over the phrase cap or without FTS", () => {
    const q = planPrefilter({ t: "lit", field: "CommandLine", text: 'a "b" c' }, true);
    expect(q).toMatchObject({ mode: "fts", query: 'commandline : "a ""b"" c"' });
    const many = { t: "or" as const, args: Array.from({ length: MAX_PHRASES + 1 }, (_, i) => ({ t: "lit" as const, field: "CommandLine", text: `literal-${i}` })) };
    expect(planPrefilter(many, true).mode).toBe("full");
    expect(planPrefilter({ t: "lit", field: "Image", text: "abc" }, false).mode).toBe("full");
  });
});

describe("retrohunt in the service (fixture engine)", () => {
  it("runs on birth over every stored event, records the run, and appends a ledger entry", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const j = (await get(t, "viewer", `/v1/rules/${id}/retrohunt`)).json();
    expect(j.enabled).toBe(true);
    expect(j.latest).toMatchObject({
      status: "complete", trigger: "shadow", events_scanned: 1, engine_version: expect.any(String), rule_sha256: expect.stringMatching(/^[0-9a-f]{64}$/),
      hits: { total: 1, by_disposition: { self: 0, known: 0, foreign: 1 }, seed_incident: 1, self_outside_seed: 0 }, blocks_promotion: false,
    });
    expect(j.latest.first_hit_at).toBeTruthy();
    expect(j.latest.duration_ms).toBeGreaterThanOrEqual(0);
    const led = (await get(t, "viewer", "/v1/ledger")).json().entries.filter((e: { kind: string }) => e.kind === "retrohunt.complete");
    expect(led).toHaveLength(1);
    expect(led[0].data).toMatchObject({ target: id, trigger: "shadow", events_scanned: 1, hits: { total: 1 } });
    expect(j.latest.ledger_seq).toBe(led[0].seq);
    expect((await get(t, "viewer", "/v1/ledger/verify")).json().ok).toBe(true);
    // the rule view carries the summary
    expect((await get(t, "viewer", `/v1/rules/${id}`)).json().retrohunt).toMatchObject({ status: "complete", events_scanned: 1 });
  });

  it("POST is analyst and above, runs over all history now, and counts hits by disposition", async () => {
    const t = await mk();
    const id = await makeRule(t);
    storeSelfHit(t, 3);
    expect((await act(t, "viewer", id, "retrohunt")).statusCode).toBe(403);
    expect((await act(t, "sensor", id, "retrohunt")).statusCode).toBe(403);
    const r = await act(t, "analyst", id, "retrohunt", { wait: true });
    expect(r.statusCode).toBe(200);
    const run = r.json().retrohunt;
    expect(run).toMatchObject({ status: "complete", trigger: "on_demand", requested_by: "analyst:fixture-analyst", events_scanned: 4 });
    expect(run.hits).toMatchObject({ total: 4, by_disposition: { self: 3, known: 0, foreign: 1 }, seed_incident: 1, self_outside_seed: 3 });
    expect(run.samples.self).toHaveLength(3);
    expect(run.samples.self[0]).toMatchObject({ disposition: "self", host: "ws-0001" });
    expect(run.blocks_promotion).toBe(true);
    expect(run.window.first_received_at).toBeTruthy();
    const noWait = await act(t, "analyst", id, "retrohunt", {});
    expect([200, 202]).toContain(noWait.statusCode);
    expect((await act(t, "analyst", "nope", "retrohunt", {})).statusCode).toBe(404);
    expect((await act(t, "analyst", id, "retrohunt", { bogus: 1 })).statusCode).toBe(400);
  });

  it("hits on the organisation's own normal activity block promotion past shadow, with the evidence", async () => {
    const t = await mk();
    const id = await makeRule(t);
    storeSelfHit(t, 2, "ws-9");
    const p = await act(t, "analyst", id, "promote", {});
    expect(p.statusCode).toBe(409);
    const e = p.json().error;
    expect(e.code).toBe("retrohunt_self_hits");
    expect(e.message).toContain("2 hits on this organisation's own normal activity");
    expect(e.details.retrohunt.hits).toMatchObject({ by_disposition: { self: 2 }, self_outside_seed: 2 });
    expect(e.details.retrohunt.samples.self[0]).toMatchObject({ host: "ws-9", disposition: "self" });
    expect((await get(t, "viewer", `/v1/rules/${id}`)).json().ring).toBe("shadow");
  });

  it("a threshold above the self hits lets the rule through, and the promotion records the retrohunt in the ledger", async () => {
    const t = await mk({ retrohuntMaxSelfHits: 5 });
    const id = await makeRule(t);
    storeSelfHit(t, 2);
    const p = await act(t, "analyst", id, "promote", {});
    expect(p.statusCode).toBe(200);
    const promote = (await get(t, "viewer", "/v1/ledger")).json().entries.filter((x: { kind: string }) => x.kind === "rule.promote").pop();
    expect(promote.data.retrohunt).toMatchObject({ events_scanned: 3, hits_self_outside_seed: 2 });
  });

  it("promotion runs a retrohunt itself when events arrived after the last one", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const before = (await get(t, "viewer", `/v1/rules/${id}/retrohunt`)).json().runs.length;
    storeSelfHit(t, 0);
    await post(t, "sensor", nd({ UtcTime: "2026-01-01 00:00:09.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe later.txt" }));
    await t.svc.idle();
    const p = await act(t, "analyst", id, "promote", {});
    expect(p.statusCode).toBe(200);
    const runs = (await get(t, "viewer", `/v1/rules/${id}/retrohunt`)).json().runs;
    expect(runs.length).toBe(before + 1);
    expect(runs[0]).toMatchObject({ trigger: "promotion", events_scanned: 2 });
  });

  it("can be switched off: no run, no gate", async () => {
    const t = await mk({ retrohunt: false });
    const id = await makeRule(t);
    expect((await get(t, "viewer", `/v1/rules/${id}/retrohunt`)).json()).toMatchObject({ enabled: false, latest: null });
    expect((await act(t, "analyst", id, "retrohunt", {})).statusCode).toBe(409);
    expect((await act(t, "analyst", id, "promote", {})).statusCode).toBe(200);
  });

  it("a job a crash left running is queued again at boot and completes once", async () => {
    const t = await mk();
    const id = await makeRule(t);
    // as a killed process leaves it: running, and no result
    t.db.prepare("INSERT INTO retrohunts (rule_id, status, trigger, requested_by, requested_at, started_at, attempts) VALUES (?, 'running', 'shadow', 'engine', ?, ?, 1)").run(id, new Date().toISOString(), new Date().toISOString());
    t.svc.retro.recover();
    await t.svc.idle();
    const rows = t.db.prepare("SELECT status, attempts FROM retrohunts WHERE rule_id=? ORDER BY id").all(id) as { status: string; attempts: number }[];
    expect(rows.map((r) => r.status)).toEqual(["complete", "complete"]);
    expect(rows[1]!.attempts).toBe(2);
    const entries = t.db.prepare("SELECT COUNT(*) c FROM ledger WHERE json LIKE '%retrohunt.complete%'").get() as { c: number };
    expect(entries.c).toBe(2);
  });

  it("one open job per rule: asking again returns it", async () => {
    const t = await mk();
    const id = await makeRule(t);
    t.db.prepare("INSERT INTO retrohunts (rule_id, status, trigger, requested_by, requested_at) VALUES (?, 'queued', 'on_demand', 'x', ?)").run(id, new Date().toISOString());
    const r = await act(t, "analyst", id, "retrohunt", {});
    expect(r.json().deduped).toBe(true);
  });

  it("the index follows ingest and retention", async () => {
    const t = await mk({ retentionDays: 1 });
    await post(t, "sensor", nd({ UtcTime: "2026-01-01 00:00:09.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe UniqueNeedleXYZ" }));
    const n = (q: string) => (t.db.prepare("SELECT COUNT(*) c FROM events_fts WHERE events_fts MATCH ?").get(q) as { c: number }).c;
    expect(n('commandline : "uniqueneedlexyz"')).toBe(1);
    expect(t.svc.retro.index.indexedThrough()).toBe((t.db.prepare("SELECT MAX(seq) m FROM events").get() as { m: number }).m);
    t.db.prepare("UPDATE events SET received_at='2000-01-01T00:00:00.000Z'").run();
    expect(t.svc.retentionSweep().events).toBe(1);
    expect(n('commandline : "uniqueneedlexyz"')).toBe(0);
  });

  it("builds the index for events stored before it existed", async () => {
    const t = await mk();
    t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, source, bytes, priority) VALUES ('old1','2026-01-01T00:00:00Z','k','s','{\"CommandLine\":\"Legacy Needle ABC\",\"Image\":\"x\"}','self','t',10,1)").run();
    expect(t.svc.retro.index.indexedThrough()).toBe(0);
    t.svc.retro.recover();
    expect((t.db.prepare("SELECT COUNT(*) c FROM events_fts WHERE events_fts MATCH ?").get('commandline : "legacy needle abc"') as { c: number }).c).toBe(1);
  });
});

describe("retrohunt never overstates what it checked", () => {
  it("reports an unreadable row and a matcher error separately from misses, and blocks promotion", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?)");
    ins.run("bad-json", "2026-01-03T00:00:00Z", "k", "sb1", "{not json", "self", "t", 9, 1);
    ins.run("no-cmd", "2026-01-03T00:00:01Z", "k", "sb2", '{"Image":"x.exe"}', "self", "t", 9, 1); // the fixture matcher throws without CommandLine
    const run = (await act(t, "analyst", id, "retrohunt", { wait: true })).json().retrohunt;
    expect(run.status).toBe("complete");
    expect(run.coverage).toMatchObject({ events_in_snapshot: 3, skipped: { unparsable: 1 }, errors: { matcher: 1 }, complete: false });
    expect(run.coverage.samples.map((x: { reason: string }) => x.reason).join("|")).toMatch(/not valid JSON.*matcher error|matcher error.*not valid JSON/);
    expect(run.hits.total).toBe(1); // neither bad event was counted as a miss or a hit
    expect(run.blocks_promotion).toBe(true);
    const ledger = (await get(t, "viewer", "/v1/ledger")).json().entries.filter((e: { kind: string }) => e.kind === "retrohunt.complete").pop();
    expect(ledger.data.coverage).toMatchObject({ unparsable: 1, matcher_errors: 1, complete: false });
    const p = await act(t, "analyst", id, "promote", {});
    expect(p.statusCode).toBe(409);
    expect(p.json().error.code).toBe("retrohunt_incomplete");
    expect(p.json().error.message).toContain("1 stored row could not be read");
    expect((await get(t, "viewer", `/v1/rules/${id}`)).json().ring).toBe("shadow");
  });
  it("a clean run states its coverage as complete", async () => {
    const t = await mk();
    const id = await makeRule(t);
    expect((await get(t, "viewer", `/v1/rules/${id}/retrohunt`)).json().latest.coverage).toMatchObject({ events_in_snapshot: 1, events_examined: 1, skipped: { unparsable: 0 }, errors: { matcher: 0 }, complete: true });
  });
});

describe("the gate trusts only a result its ledger entry vouches for", () => {
  it("an edited retrohunt row is refused as unverified, whatever it was edited to", async () => {
    for (const edit of [
      "UPDATE retrohunts SET hits_self_outside_seed=0, hits_self=0 WHERE rule_id=?",
      "UPDATE retrohunts SET detail=replace(detail, '\"complete\":false', '\"complete\":true') WHERE rule_id=?",
      "UPDATE retrohunts SET events_scanned=events_scanned+1 WHERE rule_id=?",
      "UPDATE retrohunts SET ledger_seq=NULL WHERE rule_id=?",
    ]) {
      const t = await mk();
      const id = await makeRule(t);
      storeSelfHit(t, 2);
      t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, source, bytes, priority) VALUES ('bad','2026-01-03T00:00:00Z','k','sbx','{not json','self','t',9,1)").run();
      const run = (await act(t, "analyst", id, "retrohunt", { wait: true })).json().retrohunt;
      expect(run.hits.self_outside_seed).toBe(2);
      t.db.prepare(edit).run(id);
      const p = await act(t, "analyst", id, "promote", {});
      expect(p.statusCode, edit).toBe(409);
      expect(p.json().error.code, edit).toBe("retrohunt_unverified");
    }
  });
  it("the ledger entry carries the result hash and coverage counters", async () => {
    const t = await mk();
    await makeRule(t);
    const e = (await get(t, "viewer", "/v1/ledger")).json().entries.find((x: { kind: string }) => x.kind === "retrohunt.complete");
    expect(e.data.result_sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(e.data.coverage).toMatchObject({ examined: 1, unparsable: 0, matcher_errors: 0, complete: true });
  });
  it("an untouched row passes the check", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const q = await act(t, "analyst", id, "promote", {});
    expect(q.json(), JSON.stringify(q.json())).toMatchObject({ ring: "canary" });
  });
});

describe("Idempotency-Key on ingest", () => {
  it("a repeated key returns the first answer and stores the events once; another body under the same key is refused", async () => {
    const t = await mk();
    const body = nd({ UtcTime: "2026-01-01 00:00:09.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe a.txt" }, { UtcTime: "2026-01-01 00:00:10.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe b.txt" });
    const a = await post(t, "sensor", body, { "idempotency-key": "batch-1" });
    const b = await post(t, "sensor", body, { "idempotency-key": "batch-1" });
    expect(a.statusCode).toBe(202);
    expect(b.statusCode).toBe(202);
    expect(b.headers["idempotent-replayed"]).toBe("true");
    expect(b.json()).toEqual({ ...a.json(), idempotent_replay: true });
    expect((t.db.prepare("SELECT COUNT(*) c FROM events").get() as { c: number }).c).toBe(2);
    const c = await post(t, "sensor", nd({ UtcTime: "2026-01-01 00:00:11.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe c.txt" }), { "idempotency-key": "batch-1" });
    expect(c.statusCode).toBe(422);
    expect(c.json().error.code).toBe("idempotency_conflict");
    expect((await post(t, "sensor", body, { "idempotency-key": "bad key!" })).statusCode).toBe(400);
    expect((await post(t, "sensor", body)).statusCode).toBe(202); // without a key it is stored again, as before
    expect((t.db.prepare("SELECT COUNT(*) c FROM events").get() as { c: number }).c).toBe(4);
  });
});
