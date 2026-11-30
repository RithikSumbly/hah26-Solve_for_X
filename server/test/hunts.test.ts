/** F4 search and hunting: filters against a naive reference, aggregations, injection and limits, scheduled hunts, roles, the incident hand-off. */
import { afterEach, describe, expect, it } from "vitest";
import { ServiceFacade } from "../src/features/facade.ts";
import { execute } from "../src/features/hunts/query.ts";
import { FIXTURE_NOVEL_EVENT, nd } from "./helpers.ts";
import { FIXTURE_RULE_YAML } from "./fixtures/fixture-engine.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async () => { const t = await makeFeatureApp(["hunts"]); open.push(t); return t; };

interface Ev { id: string; host: string; user: string; image: string; parent: string; cmd: string; disp: string; at: string }
const BASE = Date.parse("2026-03-01T10:00:00Z");
function store(t: T, e: Ev): number {
  const json = JSON.stringify({ id: e.id, UtcTime: "2026-03-01 10:00:00.000", Computer: e.host, User: e.user, Image: e.image, ParentImage: e.parent, CommandLine: e.cmd, IntegrityLevel: "High" });
  const r = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(e.id, e.at, "k_x", `sig-${e.id}`, json, e.disp, null, "[]", "[]", null, "[]", "test", json.length, 1);
  t.svc.retro.index.add(Number(r.lastInsertRowid), JSON.parse(json));
  return Number(r.lastInsertRowid);
}
const HOSTS = ["ws-01", "ws-02", "SRV-DB"];
const IMAGES = ["C:\\Windows\\System32\\cmd.exe", "C:\\Windows\\System32\\powershell.exe", "C:\\Tools\\Rare.exe"];
const CMDS = ["cmd.exe /c whoami", "powershell -enc AAAA", "rare.exe --dump lsass", "cmd.exe /c dir C:\\", "x"];
function corpus(t: T, n = 60): Ev[] {
  const out: Ev[] = [];
  for (let i = 0; i < n; i++) {
    const e: Ev = { id: `ev-${i}`, host: HOSTS[i % 3]!, user: i % 4 === 0 ? "alice" : "BOB", image: IMAGES[i % 3]!, parent: i % 5 === 0 ? "C:\\Windows\\explorer.exe" : "C:\\Windows\\System32\\services.exe", cmd: CMDS[i % 5]!, disp: i % 7 === 0 ? "foreign" : "self", at: new Date(BASE + i * 20_000).toISOString() };
    store(t, e);
    out.push(e);
  }
  return out;
}
const lc = (s: string) => s.toLowerCase();
const REF: Record<string, (e: Ev) => string> = { host: (e) => e.host, user: (e) => e.user, image: (e) => e.image, parent: (e) => e.parent, command: (e) => e.cmd, disposition: (e) => e.disp };
/** The naive matcher: same events, same answer. */
const naive = (c: Ev[], filters: Record<string, string>, exact: string[] = []) => c.filter((e) => Object.entries(filters).every(([k, v]) => (exact.includes(k) ? lc(REF[k]!(e)) === lc(v) : lc(REF[k]!(e)).includes(lc(v))))).map((e) => e.id).sort();
const qs = (o: Record<string, string | number>) => "?" + new URLSearchParams(Object.entries(o).map(([k, v]) => [k, String(v)])).toString();
const RANGE = { from: "2026-03-01T09:00:00Z", to: "2026-03-01T12:00:00Z" };
const search = (t: T, o: Record<string, string | number>, role: "viewer" | "analyst" = "viewer") => t.app.inject({ method: "GET", url: `/v1/search${qs({ ...RANGE, limit: 200, ...o })}`, headers: t.asPerson("p-" + role, role) });
const idsOf = (r: { json(): { events: { id: string }[] } }) => r.json().events.map((e) => e.id).sort();
const send = (t: T, method: "POST" | "PATCH" | "DELETE", url: string, body: object | undefined, role: "viewer" | "analyst" | "admin" = "analyst", who = "p-" + role) =>
  t.app.inject({ method, url, headers: { ...t.asPerson(who, role), "content-type": "application/json" }, ...(body ? { payload: JSON.stringify(body) } : {}) });

describe("search filters", () => {
  it("each filter and their combinations equal a naive reference, and the index never excludes a true match", async () => {
    const t = await mk();
    const c = corpus(t);
    const cases: [Record<string, string>, string[]?][] = [
      [{ command: "whoami" }], [{ command: "WHOAMI" }], [{ image: "powershell" }], [{ host: "srv-db" }, ["host"]], [{ host: "ws-0" }], [{ user: "bob" }, ["user"]],
      [{ parent: "explorer" }], [{ disposition: "foreign" }, ["disposition"]], [{ command: "cmd.exe", host: "ws-01" }], [{ image: "rare", parent: "services", user: "alice" }],
      [{ command: "C:\\" }], [{ command: "nothing-matches-this" }],
    ];
    for (const [f, exact] of cases) {
      const r = await search(t, { ...f, ...(exact ? { exact: exact.join(",") } : {}) });
      expect(r.statusCode, JSON.stringify(f)).toBe(200);
      expect(idsOf(r), JSON.stringify(f)).toEqual(naive(c, f, exact));
      expect(r.json().truncated).toBe(false);
    }
    const x = await search(t, { command: "lsass" });
    expect(x.json().plan.mode).toBe("fts");
    expect(x.json().scanned).toBe(12); // only the candidates, not the 60 stored events
    const y = await search(t, { host: "ws-01" });
    expect(y.json().plan.mode).toBe("scan");
    const bare = await search(t, { text: "rare.exe" });
    expect(idsOf(bare)).toEqual(c.filter((e) => lc(e.image + e.cmd + e.parent).includes("rare.exe")).map((e) => e.id).sort());
    // the time range bounds the answer
    const narrow = await search(t, { from: new Date(BASE).toISOString(), to: new Date(BASE + 5 * 20_000).toISOString() });
    expect(narrow.json().events.length).toBe(6);
    // events stored but not yet in the trigram index are still found
    t.svc.retro.index.indexedThrough();
    store(t, { id: "late", host: "ws-09", user: "bob", image: "C:\\x.exe", parent: "C:\\y.exe", cmd: "zzzlatecmd", disp: "self", at: new Date(BASE + 3_000_000).toISOString() });
    expect(idsOf(await search(t, { command: "zzzlatecmd" }))).toEqual(["late"]);
  });

  it("refuses a short substring, an unknown field, bad aggs, a long value, an oversized range and an unknown role", async () => {
    const t = await mk();
    corpus(t, 5);
    const short = await search(t, { command: "ab" });
    expect(short.statusCode).toBe(400);
    expect(short.json().error.message).toMatch(/at least 3 characters/);
    expect((await search(t, { host: "ab", exact: "host" })).statusCode).toBe(200);
    expect((await search(t, { exact: "Computer" })).statusCode).toBe(400);
    expect((await search(t, { aggs: "top:CommandLine" })).statusCode).toBe(400);
    expect((await search(t, { aggs: "top:json_extract(json,'$')" })).statusCode).toBe(400);
    expect((await search(t, { aggs: "top:host:99" })).statusCode).toBe(400);
    expect((await search(t, { aggs: "time:1w" })).statusCode).toBe(400);
    expect((await search(t, { command: "x".repeat(301) })).statusCode).toBe(400);
    expect((await search(t, { limit: 201 })).statusCode).toBe(400);
    expect((await search(t, { bogus: "1" })).statusCode).toBe(400);
    expect((await search(t, { cursor: "!!!" })).statusCode).toBe(400);
    const wide = await search(t, { from: "2026-01-01T00:00:00Z", to: "2026-03-01T00:00:00Z" });
    expect(wide.statusCode).toBe(400);
    expect(wide.json().error.message).toMatch(/at most 30 days/);
    expect((await search(t, { from: "2026-03-02T00:00:00Z", to: "2026-03-01T00:00:00Z" })).statusCode).toBe(400);
    expect((await search(t, { aggs: "time:1m", from: "2026-02-10T00:00:00Z", to: "2026-03-01T00:00:00Z" })).json().error.message).toMatch(/2,000 buckets/);
  });

  it("treats injection attempts as plain text: they match nothing, error nothing and change nothing", async () => {
    const t = await mk();
    const c = corpus(t, 20);
    const before = (t.db.prepare("SELECT COUNT(*) n FROM events").get() as { n: number }).n;
    for (const evil of ["' OR 1=1 --", "\"; DROP TABLE events; --", "%%%", "___", "') OR ('1'='1", "\" OR \"a\"=\"a", "}) OR (", "* NOT x", "a' UNION SELECT json FROM events --"]) {
      for (const f of ["command", "image", "host", "text"]) {
        const r = await search(t, { [f]: evil });
        expect(r.statusCode, `${f} ${evil}`).toBe(200);
        expect(r.json().events, `${f} ${evil}`).toEqual([]);
      }
      const ex = await search(t, { user: evil, exact: "user" });
      expect(ex.json().events).toEqual([]);
    }
    expect((t.db.prepare("SELECT COUNT(*) n FROM events").get() as { n: number }).n).toBe(before);
    expect((await search(t, {})).json().events.length).toBe(c.length);
  });
});

describe("aggregations, paging and limits", () => {
  it("top values and counts over time equal reference counts", async () => {
    const t = await mk();
    const c = corpus(t);
    const r = await search(t, { aggs: "top:host:5,top:image:2,time:1m,time:1h" });
    expect(r.statusCode).toBe(200);
    const ref = (k: string) => { const m = new Map<string, number>(); for (const e of c) m.set(REF[k]!(e), (m.get(REF[k]!(e)) ?? 0) + 1); return [...m.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)); };
    const top = r.json().aggs.top;
    expect(top.host.map((x: { value: string; count: number }) => [x.value, x.count])).toEqual(ref("host"));
    expect(top.image).toHaveLength(2);
    expect(top.image[0].count).toBe(ref("image")[0]![1]);
    const perMin = new Map<string, number>();
    for (const e of c) { const k = e.at.slice(0, 16); perMin.set(k, (perMin.get(k) ?? 0) + 1); }
    const time = r.json().aggs.time as { bucket: string; count: number }[];
    expect(time.reduce((s, b) => s + b.count, 0)).toBe(c.length);
    expect(time.length).toBeGreaterThan(0);
    const h = await search(t, { aggs: "time:1h" });
    expect(h.json().aggs.time).toEqual([{ bucket: "2026-03-01T10:00:00.000Z", count: c.length }]);
    const five = await search(t, { aggs: "time:5m" });
    const buckets = new Map<number, number>();
    for (const e of c) { const k = Math.floor(Date.parse(e.at) / 300_000) * 300_000; buckets.set(k, (buckets.get(k) ?? 0) + 1); }
    expect(five.json().aggs.time.map((b: { bucket: string; count: number }) => [Date.parse(b.bucket), b.count])).toEqual([...buckets.entries()].sort((a, b) => a[0] - b[0]));
    expect(r.json().aggs.time).not.toBeNull();
  });

  it("pages newest first with a cursor and no repeats", async () => {
    const t = await mk();
    const c = corpus(t, 25);
    const seen: string[] = [];
    let cursor = "";
    for (let i = 0; i < 6; i++) {
      const r = await search(t, { limit: 10, ...(cursor ? { cursor } : {}) });
      seen.push(...r.json().events.map((e: { id: string }) => e.id));
      cursor = r.json().next_cursor ?? "";
      if (!cursor) break;
    }
    expect(seen).toEqual([...c].reverse().map((e) => e.id));
  });

  it("stops at the scan cap and the deadline and says so", async () => {
    const t = await mk();
    const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    t.db.exec("BEGIN");
    for (let i = 0; i < 25_000; i++) ins.run(`b-${i}`, new Date(BASE + i).toISOString(), "k", `s${i}`, `{"id":"b-${i}","Computer":"h${i % 50}","Image":"a.exe","CommandLine":"a"}`, "self", null, "[]", "[]", null, "[]", "test", 10, 1);
    t.db.exec("COMMIT");
    const facade = new ServiceFacade(t.svc);
    const base = { fromSeq: 0, toSeq: 25_000, filters: { values: { host: "h7" }, exact: ["host"] }, order: "desc" as const, rowCap: 10, aggs: [] };
    const cap = await execute(t.db as never, facade, { ...base, limits: { maxScan: 12_000, deadlineMs: 60_000, maxRangeDays: 30 } });
    expect(cap.truncated).toBe(true);
    expect(cap.partial_reason).toMatch(/scan cap of 12,000 rows/);
    expect(cap.scanned).toBe(10_000);
    const slow = await execute(t.db as never, facade, { ...base, limits: { maxScan: 5_000_000, deadlineMs: -1, maxRangeDays: 30 } });
    expect(slow.truncated).toBe(true);
    expect(slow.partial_reason).toMatch(/deadline/);
    const full = await execute(t.db as never, facade, { ...base, limits: { maxScan: 5_000_000, deadlineMs: 60_000, maxRangeDays: 30 } });
    expect(full.truncated).toBe(false);
    expect(full.scanned).toBe(25_000);
    expect(full.matched).toBe(500);
    // an ascending walk (a hunt) that is stopped reports exactly how far it checked, so the next run resumes there
    const asc = await execute(t.db as never, facade, { ...base, order: "asc", limits: { maxScan: 12_000, deadlineMs: 60_000, maxRangeDays: 30 } });
    expect(asc.truncated).toBe(true);
    expect(asc.through).toBe(10_000);
    expect(asc.matched).toBe(200);
  }, 60_000);
});

describe("saved searches", () => {
  it("saves, lists own and shared, and only the owner or an admin deletes", async () => {
    const t = await mk();
    const a = await send(t, "POST", "/v1/searches", { name: "rare", query: { image: "rare" } }, "analyst", "ann");
    expect(a.statusCode).toBe(201);
    const s = await send(t, "POST", "/v1/searches", { name: "shared one", shared: true, query: { host: "ws-01", exact: ["host"] } }, "analyst", "ann");
    expect((await send(t, "POST", "/v1/searches", { name: "bad", query: { command: "ab" } }, "analyst", "ann")).statusCode).toBe(400);
    const list = (who: string, role: "analyst" | "viewer" = "analyst") => t.app.inject({ method: "GET", url: "/v1/searches", headers: t.asPerson(who, role) });
    expect((await list("ann")).json().searches).toHaveLength(2);
    expect((await list("ben")).json().searches.map((x: { name: string }) => x.name)).toEqual(["shared one"]);
    expect((await send(t, "DELETE", `/v1/searches/${s.json().id}`, undefined, "analyst", "ben")).statusCode).toBe(403);
    expect((await send(t, "DELETE", `/v1/searches/${s.json().id}`, undefined, "admin", "root")).statusCode).toBe(200);
    expect((await send(t, "DELETE", `/v1/searches/${a.json().id}`, undefined, "analyst", "ann")).statusCode).toBe(200);
    expect((await send(t, "POST", "/v1/searches", { name: "v", query: { image: "rare" } }, "viewer")).statusCode).toBe(403);
    expect(t.ledgerKinds(["hunts.search_saved", "hunts.search_deleted"]).map((e) => e.kind)).toEqual(["hunts.search_saved", "hunts.search_saved", "hunts.search_deleted", "hunts.search_deleted"]);
    const log = t.db.prepare("SELECT COUNT(*) n FROM hunts_searchlog").get() as { n: number };
    expect(log.n).toBe(0);
  });

  it("logs each search by person and a hash of the query, never the query text", async () => {
    const t = await mk();
    corpus(t, 5);
    await search(t, { command: "secret-needle-text" });
    const rows = t.db.prepare("SELECT * FROM hunts_searchlog").all() as { person: string; qhash: string }[];
    expect(rows).toHaveLength(1);
    expect(rows[0]!.person).toBe("p-viewer");
    expect(JSON.stringify(rows)).not.toContain("secret-needle");
  });
});

describe("searches run (audit)", () => {
  const logGet = (t: T, role: "viewer" | "analyst" | "admin", who: string, q = "") => t.app.inject({ method: "GET", url: `/v1/search/log${q}`, headers: t.asPerson(who, role) });
  it("an admin sees who searched, when, the query hash and the counts; others are refused; no query text is shown", async () => {
    const t = await mk();
    corpus(t, 10);
    await search(t, { command: "secret-needle-text" });
    await search(t, { command: "whoami" }, "analyst");
    expect((await logGet(t, "viewer", "v1")).statusCode).toBe(403);
    expect((await logGet(t, "analyst", "a1")).json().error.code).toBe("auditor_required");
    expect((await t.app.inject({ method: "GET", url: "/v1/search/log" })).statusCode).toBe(401);
    const r = await logGet(t, "admin", "root");
    expect(r.statusCode, r.body).toBe(200);
    const b = r.json();
    expect(b.searches).toHaveLength(2);
    expect(b.searches[0]).toMatchObject({ person: "p-analyst", scanned: expect.any(Number), matched: expect.any(Number) });
    expect(b.searches[0].query_hash).toMatch(/^[0-9a-f]{64}$/);
    expect(b.searches[1].person).toBe("p-viewer");
    expect(JSON.stringify(b)).not.toContain("secret-needle");
    expect((await logGet(t, "admin", "root", "?person=p-viewer")).json().searches).toHaveLength(1);
    const page = (await logGet(t, "admin", "root", "?limit=1")).json();
    expect(page.searches).toHaveLength(1);
    expect(page.next_cursor).toBeTruthy();
    expect((await logGet(t, "admin", "root", `?limit=1&cursor=${page.next_cursor}`)).json().searches[0].person).toBe("p-viewer");
    expect((await logGet(t, "admin", "root", "?since=garbage")).statusCode).toBe(400);
  });
});

describe("scheduled hunts", () => {
  it("a query hunt finds only new events, advances its mark, and a run with nothing new records nothing", async () => {
    const t = await mk();
    corpus(t, 10);
    const api = t.features.entries.get("hunts")!.api as { runHunt(id: string): Promise<{ run_id: string; finding_id: string | null; matched: number; event_ids: string[] } | null> };
    const mkh = await send(t, "POST", "/v1/hunts", { name: "lsass", kind: "query", body: JSON.stringify({ command: "lsass" }), every_s: 300 });
    expect(mkh.statusCode).toBe(201);
    const hid = mkh.json().id as string;
    expect(await api.runHunt(hid)).toBeNull(); // existing events are not this hunt's
    store(t, { id: "n1", host: "ws-01", user: "x", image: "C:\\a.exe", parent: "C:\\b.exe", cmd: "tool --dump lsass now", disp: "self", at: new Date(BASE + 900_000).toISOString() });
    store(t, { id: "n2", host: "ws-02", user: "x", image: "C:\\a.exe", parent: "C:\\b.exe", cmd: "harmless", disp: "self", at: new Date(BASE + 901_000).toISOString() });
    store(t, { id: "n3", host: "ws-02", user: "x", image: "C:\\a.exe", parent: "C:\\b.exe", cmd: "LSASS again", disp: "self", at: new Date(BASE + 902_000).toISOString() });
    const run = await api.runHunt(hid);
    expect(run!.matched).toBe(2);
    expect([...run!.event_ids].sort()).toEqual(["n1", "n3"]);
    expect(await api.runHunt(hid)).toBeNull();
    const f = (await t.app.inject({ method: "GET", url: "/v1/hunts/findings?status=new", headers: t.asPerson("v", "viewer") })).json().findings;
    expect(f).toHaveLength(1);
    expect(f[0]).toMatchObject({ hunt_id: hid, matched: 2, status: "new", hunt_name: "lsass" });
    const runs = (await t.app.inject({ method: "GET", url: `/v1/hunts/${hid}/runs`, headers: t.asPerson("v", "viewer") })).json().runs;
    expect(runs).toHaveLength(1);
    expect(runs[0]).toMatchObject({ matched: 2, partial: false, error: null });
    expect(runs[0].through_seq).toBe((t.db.prepare("SELECT MAX(seq) m FROM events").get() as { m: number }).m);
    const led = t.ledgerKinds(["hunts.run_completed"]);
    expect(led).toHaveLength(1);
    expect(led[0]!.data).toMatchObject({ target: hid, matched: 2, partial: false });
    expect((await t.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: t.asPerson("v", "viewer") })).json().ok).toBe(true);
    // triage
    const tri = await send(t, "PATCH", `/v1/hunts/findings/${f[0].id}`, { status: "triaged" });
    expect(tri.statusCode).toBe(200);
    expect(t.ledgerKinds(["hunts.finding_triaged"])).toHaveLength(1);
    // schedule: due hunts only
    t.db.prepare("UPDATE hunts_hunt SET last_run_at=?").run(new Date().toISOString());
    expect(await (t.features.entries.get("hunts")!.api as { runDue(): Promise<number> }).runDue()).toBe(0);
  });

  it("a Sigma hunt runs through scanSigma; a rule that does not compile is refused at save time", async () => {
    const t = await mk();
    corpus(t, 4);
    const api = t.features.entries.get("hunts")!.api as { runHunt(id: string): Promise<{ matched: number; event_ids: string[]; finding_id: string | null } | null> };
    const bad = await send(t, "POST", "/v1/hunts", { name: "bad", kind: "sigma", body: "title: nothing here", every_s: 300 });
    expect(bad.statusCode).toBe(400);
    expect(bad.json().error.code).toBe("rule_invalid");
    expect((await send(t, "POST", "/v1/hunts", { name: "q", kind: "query", body: "{}", every_s: 300 })).statusCode).toBe(400);
    expect((await send(t, "POST", "/v1/hunts", { name: "q", kind: "query", body: "{\"command\":\"ab\"}", every_s: 300 })).statusCode).toBe(400);
    expect((await send(t, "POST", "/v1/hunts", { name: "q", kind: "query", body: "{\"command\":\"abc\"}", every_s: 60 })).statusCode).toBe(400);
    const h = await send(t, "POST", "/v1/hunts", { name: "novel", kind: "sigma", body: FIXTURE_RULE_YAML, every_s: 300 });
    expect(h.statusCode).toBe(201);
    store(t, { id: "s1", host: "ws-01", user: "x", image: "C:\\a.exe", parent: "C:\\b.exe", cmd: "a FIXTURE_NOVEL b", disp: "self", at: new Date(BASE + 800_000).toISOString() });
    const r = await api.runHunt(h.json().id);
    expect(r!.matched).toBe(1);
    expect(r!.event_ids).toEqual(["s1"]);
    expect(r!.finding_id).toMatch(/^hf_/);
  });

  it("a dry run writes no findings or runs and does not move the mark, but is ledgered", async () => {
    const t = await mk();
    corpus(t, 12);
    const h = await send(t, "POST", "/v1/hunts", { name: "d", kind: "query", body: JSON.stringify({ command: "whoami" }), every_s: 300, backfill: true });
    const hid = h.json().id as string;
    const before = t.db.prepare("SELECT last_seq FROM hunts_hunt").get() as { last_seq: number };
    const d = await send(t, "POST", `/v1/hunts/${hid}/run`, undefined);
    expect(d.statusCode).toBe(200);
    expect(d.json()).toMatchObject({ dry_run: true, matched: 3 });
    expect(d.json().sample_event_ids).toHaveLength(3);
    expect((t.db.prepare("SELECT COUNT(*) n FROM hunts_finding").get() as { n: number }).n).toBe(0);
    expect((t.db.prepare("SELECT COUNT(*) n FROM hunts_run").get() as { n: number }).n).toBe(0);
    expect(t.db.prepare("SELECT last_seq FROM hunts_hunt").get()).toEqual(before);
    expect(t.ledgerKinds(["hunts.dry_run"])).toHaveLength(1);
    const draft = await send(t, "POST", "/v1/hunts/dry-run", { kind: "query", body: JSON.stringify({ image: "rare" }) });
    expect(draft.json().matched).toBe(4);
    // edit, disable, delete are ledgered
    expect((await send(t, "PATCH", `/v1/hunts/${hid}`, { enabled: false })).statusCode).toBe(200);
    expect((await send(t, "PATCH", `/v1/hunts/${hid}`, { every_s: 10 })).statusCode).toBe(400);
    expect((await send(t, "PATCH", `/v1/hunts/${hid}`, {})).statusCode).toBe(400);
    expect((await send(t, "DELETE", `/v1/hunts/${hid}`, undefined)).statusCode).toBe(200);
    expect(t.ledgerKinds(["hunts.created", "hunts.disabled", "hunts.deleted"]).map((e) => e.kind)).toEqual(["hunts.created", "hunts.disabled", "hunts.deleted"]);
  });

  it("a hunt over a large window finishes within the default cap and moves its mark to the end", async () => {
    const t = await mk();
    const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    const h = await send(t, "POST", "/v1/hunts", { name: "p", kind: "query", body: JSON.stringify({ host: "h7", exact: ["host"] }), every_s: 300 });
    t.db.exec("BEGIN");
    for (let i = 0; i < 25_000; i++) ins.run(`b-${i}`, new Date(BASE + i).toISOString(), "k", `s${i}`, `{"id":"b-${i}","Computer":"h${i % 50}","Image":"a.exe","CommandLine":"a"}`, "self", null, "[]", "[]", null, "[]", "test", 10, 1);
    t.db.exec("COMMIT");
    const api = t.features.entries.get("hunts")!.api as { runHunt(id: string): Promise<{ matched: number; partial: boolean; through_seq: number } | null> };
    // the default cap (500,000) covers it: complete, 500 matches
    const r = await api.runHunt(h.json().id);
    expect(r).toMatchObject({ matched: 500, partial: false, through_seq: 25_000 });
  }, 60_000);
});

describe("roles and the incident hand-off", () => {
  it("roles: sensors and anonymous are refused, viewers read but cannot create, analysts can", async () => {
    const t = await mk();
    expect((await t.app.inject({ method: "GET", url: "/v1/search" })).statusCode).toBe(401);
    expect((await t.app.inject({ method: "GET", url: "/v1/search", headers: t.h("sensor") })).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/hunts", headers: t.asPerson("v", "viewer") })).statusCode).toBe(200);
    expect((await t.app.inject({ method: "GET", url: "/v1/search/fields", headers: t.asPerson("v", "viewer") })).json().fields.length).toBeGreaterThan(5);
    const body = { name: "x", kind: "query", body: JSON.stringify({ command: "abc" }), every_s: 300 };
    expect((await send(t, "POST", "/v1/hunts", body, "viewer")).statusCode).toBe(403);
    expect((await send(t, "POST", "/v1/search/incident", { event_ids: ["a"], reason: "because" }, "viewer")).statusCode).toBe(403);
    expect((await send(t, "POST", "/v1/hunts/dry-run", { kind: "query", body: body.body }, "viewer")).statusCode).toBe(403);
    expect((await send(t, "PATCH", "/v1/hunts/hu_x", { enabled: false }, "viewer")).statusCode).toBe(403);
    expect((await send(t, "POST", "/v1/hunts", body, "analyst")).statusCode).toBe(201);
    expect((await send(t, "PATCH", "/v1/hunts/hu_missing", { enabled: false })).statusCode).toBe(404);
  });

  it("turns selected events into an immune response, caps the count, and promotes a finding", async () => {
    const t = await mk();
    const ing = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
    expect(ing.statusCode).toBe(202);
    await t.svc.idle();
    const ev = t.db.prepare("SELECT id FROM events ORDER BY seq DESC LIMIT 1").get() as { id: string };
    const found = await search(t, { command: "FIXTURE_NOVEL", from: new Date(Date.now() - 3_600_000).toISOString(), to: new Date(Date.now() + 60_000).toISOString() });
    expect(found.json().events.map((e: { id: string }) => e.id)).toContain(ev.id);
    const r = await send(t, "POST", "/v1/search/incident", { event_ids: [ev.id], reason: "Found in search" });
    expect(r.statusCode).toBe(202);
    expect(r.json().events).toBe(1);
    expect(t.ledgerKinds(["hunts.incident_opened"])).toHaveLength(1);
    expect(r.json().response_id).toMatch(/^r_|^resp|\w+/);
    expect((await send(t, "POST", "/v1/search/incident", { event_ids: ["nope"], reason: "Found in search" })).statusCode).toBe(404);
    const many = Array.from({ length: 30 }, (_, i) => `e${i}`);
    const cap = await send(t, "POST", "/v1/search/incident", { event_ids: many, reason: "too many" });
    expect(cap.statusCode).toBe(400);
    expect(cap.json().error.message).toMatch(/at most 25 events/);
    expect((await send(t, "POST", "/v1/search/incident", { reason: "nothing selected" })).statusCode).toBe(400);
    // a finding becomes an incident and is marked promoted
    const h = await send(t, "POST", "/v1/hunts", { name: "n", kind: "query", body: JSON.stringify({ command: "FIXTURE_NOVEL" }), every_s: 300, backfill: true });
    const api = t.features.entries.get("hunts")!.api as { runHunt(id: string): Promise<{ finding_id: string | null } | null> };
    const run = await api.runHunt(h.json().id);
    expect(run!.finding_id).toBeTruthy();
    const p = await send(t, "POST", "/v1/search/incident", { finding_id: run!.finding_id, reason: "Hunt finding" });
    expect(p.statusCode).toBe(202);
    const fs = (await t.app.inject({ method: "GET", url: "/v1/hunts/findings", headers: t.asPerson("v", "viewer") })).json().findings;
    expect(fs[0].status).toBe("promoted");
    expect((await send(t, "PATCH", `/v1/hunts/findings/${run!.finding_id}`, { status: "dismissed" })).statusCode).toBe(409);
  });
});
