/** Coverage, rule hits, incident_to_enforce_s, and the ledger and event filters (parameterised SQL, limits, injection). */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { techniquesOfYaml } from "../src/features/coverage/index.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async (over: Parameters<typeof makeFeatureApp>[1] = {}) => { const t = await makeFeatureApp(["coverage"], over); open.push(t); return t; };
const get = (t: T, url: string, role: "viewer" | "sensor" = "viewer") => t.app.inject({ method: "GET", url, headers: t.h(role) });
const post = (t: T, body: object) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: JSON.stringify(body) });

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-cov-"));
fs.writeFileSync(path.join(dir, "a.yml"), "title: A\ntags:\n    - attack.execution\n    - attack.t1059.001\n    - attack.t1218\ndetection:\n  x: 1\n");
fs.writeFileSync(path.join(dir, "b.yml"), "title: B\ntags:\n    - attack.t1059.001\nlogsource:\n  tags:\n    - attack.t9999\n");
fs.writeFileSync(path.join(dir, "c.yml"), "title: C\ndetection:\n  x: 1\n");

describe("techniquesOfYaml", () => {
  it("reads only the top-level tags list and upper-cases ids", () => {
    expect(techniquesOfYaml("tags:\n  - attack.t1059.001\n  - attack.t1218\nlogsource:\n  - attack.t1111\n").sort()).toEqual(["T1059.001", "T1218"]);
    expect(techniquesOfYaml("tags: [attack.t1003, attack.credential_access]\n")).toEqual(["T1003"]);
    expect(techniquesOfYaml("title: nothing\n")).toEqual([]);
  });
});

describe("GET /v1/coverage", () => {
  it("counts the ruleset's technique tags and lists bred rules with their ring", async () => {
    const t = await mk({ rulesDir: dir });
    await post(t, { UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_NOVEL one", Computer: "h1" });
    await t.svc.idle();
    const rule = t.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string } | undefined;
    expect(rule).toBeTruthy();
    t.db.prepare("UPDATE rules SET yaml=? WHERE id=?").run("title: x\ntags:\n  - attack.t1059.001\n  - attack.t1105\n", rule!.id);
    const r = await get(t, "/v1/coverage");
    expect(r.statusCode).toBe(200);
    const b = r.json();
    expect(b.ruleset.rules).toBe(3);
    expect(b.ruleset.techniques).toEqual([{ id: "T1059.001", rules: 2 }, { id: "T1218", rules: 1 }]);
    expect(b.bred.map((x: { technique: string }) => x.technique).sort()).toEqual(["T1059.001", "T1105"]);
    expect(b.bred[0].rule_id).toBe(rule!.id);
    expect(["shadow", "canary", "enforce"]).toContain(b.bred[0].ring);
    expect((await get(t, "/v1/coverage", "sensor")).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/coverage" })).statusCode).toBe(401);
  });

  it("answers an empty ruleset when the directory is missing", async () => {
    const t = await mk({ rulesDir: path.join(dir, "missing") });
    expect((await get(t, "/v1/coverage")).json().ruleset).toEqual({ rules: 0, techniques: [] });
  });
});

describe("GET /v1/rules/:id/hits", () => {
  it("pages stored hits newest first with last_hit_at, refuses bad cursors, ids and limits, 404s an unknown rule", async () => {
    const t = await mk();
    await post(t, { UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_NOVEL one", Computer: "h1" });
    await t.svc.idle();
    const id = (t.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string }).id;
    t.db.prepare("DELETE FROM rule_hits").run();
    const ins = t.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)");
    for (let i = 0; i < 5; i++) ins.run(id, `evt_${i}`, i < 3 ? "shadow" : "canary", `2026-01-0${i + 1}T00:00:00.000Z`, "shadow");
    const first = (await get(t, `/v1/rules/${id}/hits?limit=2`)).json();
    expect(first.total).toBe(5);
    expect(first.by_ring).toEqual({ shadow: 3, canary: 2 });
    expect(first.last_hit_at).toBe("2026-01-05T00:00:00.000Z");
    expect(first.hits.map((h: { event_id: string }) => h.event_id)).toEqual(["evt_4", "evt_3"]);
    const seen = [...first.hits];
    let cur = first.next_cursor;
    while (cur) { const p = (await get(t, `/v1/rules/${id}/hits?limit=2&cursor=${cur}`)).json(); seen.push(...p.hits); cur = p.next_cursor; }
    expect(seen).toHaveLength(5);
    expect((await get(t, `/v1/rules/${id}/hits?ring=canary`)).json().hits).toHaveLength(2);
    expect((await get(t, `/v1/rules/${id}/hits?cursor=garbage`)).statusCode).toBe(400);
    expect((await get(t, `/v1/rules/${id}/hits?limit=201`)).statusCode).toBe(400);
    expect((await get(t, `/v1/rules/${id}/hits?limit=0`)).statusCode).toBe(400);
    expect((await get(t, `/v1/rules/${id}/hits?ring=' OR 1=1 --`)).statusCode).toBe(400);
    expect((await get(t, "/v1/rules/nope/hits")).statusCode).toBe(404);
    expect((await get(t, "/v1/rules/x'%20OR%201=1--/hits")).statusCode).toBe(400);
    expect((await get(t, `/v1/rules/${id}/hits`, "sensor")).statusCode).toBe(403);
  });
});

describe("incident_to_enforce_s", () => {
  it("is null with n 0 before any rule is enforced, then median and p90 from the first promotion into enforce", async () => {
    const t = await mk();
    const s0 = (await get(t, "/v1/stats/summary")).json();
    expect(s0.incident_to_enforce_s).toMatchObject({ median: null, p90: null, n: 0 });
    const ins = t.db.prepare("INSERT INTO ring_history (rule_id, ts, action, from_ring, to_ring, actor) VALUES (?,?,?,?,?,?)");
    t.db.prepare("INSERT INTO responses (id, created_at, status, event_ids) VALUES ('resp_a','2026-01-01T00:00:00.000Z','complete','[]')").run();
    t.db.prepare("INSERT INTO responses (id, created_at, status, event_ids) VALUES ('resp_b','2026-01-01T00:00:00.000Z','complete','[]')").run();
    const rule = (id: string, resp: string) => t.db.prepare("INSERT INTO rules (id, response_id, yaml, ring, created_at) VALUES (?,?,?,?,?)").run(id, resp, "title: x", "enforce", "2026-01-01T00:01:00.000Z");
    rule("rule_a", "resp_a"); rule("rule_b", "resp_b");
    ins.run("rule_a", "2026-01-01T00:10:00.000Z", "promote", "canary", "enforce", "p");
    ins.run("rule_a", "2026-01-01T00:20:00.000Z", "promote", "canary", "enforce", "p");
    ins.run("rule_b", "2026-01-01T00:30:00.000Z", "promote", "canary", "enforce", "p");
    const s = (await get(t, "/v1/stats/summary")).json().incident_to_enforce_s;
    expect(s.n).toBe(2);
    expect(s.median).toBe(600);
    expect(s.p90).toBe(1800);
  });
});

describe("ledger filters", () => {
  it("filters by kind, actor, target and since; combines them; bound values only", async () => {
    const t = await mk();
    const ledger = t.svc.ledger!;
    ledger.append("alice", "test.one", "rule_x", {});
    ledger.append("bob", "test.two", "rule_y", {});
    ledger.append("alice", "test.two", "rule_x", {});
    const q = async (s: string) => get(t, `/v1/ledger?${s}`);
    const kinds = async (s: string) => ((await q(s)).json().entries as { kind: string }[]).map((e) => e.kind);
    expect(await kinds("kind=test.one")).toEqual(["test.one"]);
    expect((await kinds("kind=test.two")).length).toBe(2);
    expect((await kinds("actor=alice")).length).toBe(2);
    expect(await kinds("actor=alice&kind=test.two&target=rule_x")).toEqual(["test.two"]);
    const m = (await q("actor=bob")).json();
    expect(m.matched).toBe(1);
    expect(m.total).toBeGreaterThanOrEqual(3);
    expect((await kinds("since=2999-01-01T00:00:00Z")).length).toBe(0);
    expect((await kinds("since=2000-01-01T00:00:00Z&kind=test.one")).length).toBe(1);
    expect((await q("limit=1&kind=test.two")).json().entries).toHaveLength(1);
    expect((await q("kind=test.two&from=1&limit=5")).json().entries).toHaveLength(1);
  });

  it("treats injection attempts as plain values and refuses over-long or malformed input", async () => {
    const t = await mk();
    t.svc.ledger!.append("alice", "test.one", "rule_x", {});
    const before = (t.db.prepare("SELECT COUNT(*) c FROM ledger").get() as { c: number }).c;
    for (const evil of ["x' OR '1'='1", "x'; DROP TABLE ledger; --", "' UNION SELECT json FROM api_keys --", "%", "_"]) {
      for (const f of ["kind", "actor", "target"]) {
        const r = await get(t, `/v1/ledger?${f}=${encodeURIComponent(evil)}`);
        expect(r.statusCode).toBe(200);
        expect(r.json().entries).toHaveLength(0);
      }
    }
    expect((t.db.prepare("SELECT COUNT(*) c FROM ledger").get() as { c: number }).c).toBe(before);
    expect((await get(t, `/v1/ledger?kind=${"k".repeat(81)}`)).statusCode).toBe(400);
    expect((await get(t, `/v1/ledger?actor=${"a".repeat(201)}`)).statusCode).toBe(400);
    expect((await get(t, "/v1/ledger?since=yesterday")).statusCode).toBe(400);
    expect((await get(t, "/v1/ledger?kind=")).statusCode).toBe(400);
    expect((await get(t, "/v1/ledger?limit=1001&kind=x")).statusCode).toBe(400);
    expect((await get(t, "/v1/ledger?kind=x", "sensor")).statusCode).toBe(403);
  });
});

describe("event filters", () => {
  it("filters by host, image, text and since; substring, case-insensitive; wildcards are plain characters", async () => {
    const t = await mk();
    await post(t, { UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe fixture.txt", Computer: "Alpha-01" });
    await post(t, { UtcTime: "2026-01-01 00:00:01.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c 100%_done", Computer: "beta-02" });
    await t.svc.idle();
    const n = async (s: string) => ((await get(t, `/v1/events?${s}`)).json().events as unknown[]).length;
    expect(await n("")).toBe(2);
    expect(await n("host=alpha")).toBe(1);
    expect(await n("image=CMD.EXE")).toBe(1);
    expect(await n("text=fixture.txt")).toBe(1);
    expect(await n("text=" + encodeURIComponent("100%_done"))).toBe(1);
    expect(await n("text=%25")).toBe(1);
    expect(await n("host=alpha&image=cmd")).toBe(0);
    expect(await n("since=2999-01-01T00:00:00Z")).toBe(0);
    expect(await n("since=2000-01-01T00:00:00Z&host=beta")).toBe(1);
  });

  it("treats injection attempts as plain values and refuses over-long or malformed input", async () => {
    const t = await mk();
    await post(t, { UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe a", Computer: "alpha" });
    await t.svc.idle();
    const count = () => (t.db.prepare("SELECT COUNT(*) c FROM events").get() as { c: number }).c;
    const before = count();
    for (const evil of ["x' OR '1'='1", "'; DROP TABLE events; --", "' UNION SELECT hash FROM api_keys --"]) {
      for (const f of ["host", "image", "text"]) {
        const r = await get(t, `/v1/events?${f}=${encodeURIComponent(evil)}`);
        expect(r.statusCode).toBe(200);
        expect(r.json().events).toHaveLength(0);
      }
    }
    expect(count()).toBe(before);
    expect((await get(t, `/v1/events?host=${"h".repeat(256)}`)).statusCode).toBe(400);
    expect((await get(t, `/v1/events?image=${"i".repeat(513)}`)).statusCode).toBe(400);
    expect((await get(t, `/v1/events?text=${"t".repeat(201)}`)).statusCode).toBe(400);
    expect((await get(t, "/v1/events?since=not-a-date")).statusCode).toBe(400);
    expect((await get(t, "/v1/events?text=")).statusCode).toBe(400);
    expect((await get(t, "/v1/events?limit=201&host=a")).statusCode).toBe(400);
  });
});
