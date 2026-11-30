/** F5 entities: first/last seen, risk factors, timeline order and caps, tree, roles, injection-safe parameters. */
import { afterEach, describe, expect, it } from "vitest";
import { approxEdges, buildTree, decodeCursor, encodeCursor, riskOf } from "../src/features/entities/lib.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async () => { const t = await makeFeatureApp(["entities", "alerts"]); open.push(t); return t; };
const get = (t: T, url: string, role: "viewer" | "analyst" | "sensor" = "viewer") => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ev = (t: T, o: Record<string, string>) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: JSON.stringify({ Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c echo", ...o }) });
const NOW = Date.now();
const utc = (offMin: number) => new Date(NOW + offMin * 60_000).toISOString().replace("T", " ").slice(0, 23);

async function fleet(t: T) {
  // 4 hosts; every host runs cmd.exe often, only h1 runs rare.exe once. h1 has a guid chain.
  for (let i = 0; i < 4; i++) for (let k = 0; k < 6; k++) await ev(t, { UtcTime: utc(-600 + i * 10 + k), Computer: `H${i + 1}`, User: i === 0 ? "CORP\\alice" : "CORP\\bob" });
  await ev(t, { UtcTime: utc(-100), Computer: "H1", User: "CORP\\alice", Image: "C:\\temp\\rare.exe", CommandLine: "rare.exe", ProcessGuid: "{b}", ParentProcessGuid: "{a}" });
  await ev(t, { UtcTime: utc(-101), Computer: "H1", User: "CORP\\alice", Image: "C:\\Windows\\explorer.exe", CommandLine: "explorer", ProcessGuid: "{a}", ParentProcessGuid: "{z}" });
  await t.svc.idle();
}
const alertRow = (t: T, id: string, host: string, status: string, priority: number, last: string) => t.db.prepare(
  "INSERT INTO alerts_alert (tenant_id,id,kind,dedup_key,rule_id,host,ring,source,status,severity,urgency,priority,confidence,criticality,hit_count,first_seen,last_seen,created_at,updated_at,first_touch_due,resolve_due) VALUES ('default',?,'alert',?,'rule1',?,'enforce','rule',?,'low','critical',?,0.9,2,1,?,?,?,?,?,?)",
).run(id, id, host, status, priority, last, last, last, last, last, last);

describe("pure", () => {
  it("risk factors sum to the score; decay shrinks old signals", () => {
    const base = { alertPriorities: [80, 60, 40, 10], criticality: 4, rareCount: 2, nowMs: 1e12, halfLifeDays: 7 };
    const fresh = riskOf({ ...base, signalMs: 1e12 });
    expect(fresh.factors.map((f) => f.key)).toEqual(["open_alerts", "criticality", "rare_processes", "recency_decay"]);
    expect(fresh.factors[0]!.contribution).toBeCloseTo(50 * (0.5 * 0.8 + 0.3 * 0.6 + 0.2 * 0.4), 2);
    expect(fresh.factors[1]!.contribution).toBe(15); expect(fresh.factors[2]!.contribution).toBe(8);
    expect(fresh.score).toBeCloseTo(fresh.factors.reduce((s, f) => s + f.contribution, 0), 2);
    const old = riskOf({ ...base, signalMs: 1e12 - 7 * 86_400_000 });
    expect(old.factors[3]!.inputs.multiplier).toBe(0.5);
    expect(old.score).toBeCloseTo(fresh.score / 2, 1);
    expect(riskOf({ ...base, alertPriorities: [], criticality: 1, rareCount: 0, signalMs: 1e12 }).score).toBe(0);
    expect(riskOf({ ...base, rareCount: 99, signalMs: 1e12 }).factors[2]!.contribution).toBe(20);
  });
  it("tree is cycle safe, depth capped; approximate edges without guids; cursor round trip", () => {
    const e = (id: string, g: string, p: string): any => ({ id, ts: id, guid: g, parentGuid: p, image: id, parentImage: "", command: "", user: "" });
    const cyc = buildTree([e("1", "a", "b"), e("2", "b", "a")], 5, 50)!;
    expect(cyc.nodes).toBe(2);
    const chain = buildTree([e("1", "a", ""), e("2", "b", "a"), e("3", "c", "b")], 2, 50)!;
    expect(chain.truncated).toBe(true); expect(chain.roots[0]!.children[0]!.children).toHaveLength(0);
    expect(buildTree([e("1", "", "")], 5, 5)).toBeNull();
    expect(approxEdges([{ ...e("1", "", ""), image: "A.exe", parentImage: "b.exe" }, { ...e("2", "", ""), image: "a.exe", parentImage: "B.exe" }], 5)[0]!.count).toBe(2);
    expect(decodeCursor(encodeCursor("t", "k"))).toEqual({ ts: "t", key: "k" }); expect(decodeCursor("!!")).toBeNull();
  });
});

describe("routes", () => {
  it("first and last seen, counts, user entity, 404, and the list", async () => {
    const t = await mk(); await fleet(t);
    const h = (await get(t, "/v1/entities/host/h1")).json();
    expect(h.entity.name).toBe("H1"); expect(h.entity.events_total).toBe(8);
    expect(h.entity.first_seen).toBe(new Date(NOW - 600 * 60_000).toISOString());
    expect(h.entity.last_seen).toBe(new Date(NOW - 100 * 60_000).toISOString());
    expect(h.volume_by_day.reduce((s: number, d: { events: number }) => s + d.events, 0)).toBe(8);
    expect(h.rare_processes.map((r: { image: string }) => r.image).sort()).toEqual(["C:\\Windows\\explorer.exe", "C:\\temp\\rare.exe"]);
    expect(h.fleet_size).toBe(4);
    const u = (await get(t, `/v1/entities/user/${encodeURIComponent("CORP\\alice")}`)).json();
    expect(u.entity.events_total).toBe(8);
    expect((await get(t, "/v1/entities/host/nope")).statusCode).toBe(404);
    const l = (await get(t, "/v1/entities?kind=host&sort=volume")).json();
    expect(l.total).toBe(4); expect(l.entities[0].name).toBe("H1");
    expect((await get(t, "/v1/entities?kind=host&q=h2")).json().entities.map((x: { name: string }) => x.name)).toEqual(["H2"]);
    // risk order: H1 has a rare process
    const byRisk = (await get(t, "/v1/entities?kind=host&sort=risk")).json().entities;
    expect(byRisk[0].name).toBe("H1"); expect(byRisk[0].risk).toBeGreaterThan(byRisk[1].risk);
    // counters equal a recount, and a later event resumes from the cursor
    await ev(t, { UtcTime: utc(-50), Computer: "H1", User: "CORP\\alice" }); await t.svc.idle();
    expect((await get(t, "/v1/entities/host/h1")).json().entity.events_total).toBe(9);
  });

  it("risk: open alerts count, closed do not, factors sum to the score, route lists the formula", async () => {
    const t = await mk(); await fleet(t);
    const before = (await get(t, "/v1/entities/host/h2")).json().risk;
    const recent = new Date(NOW - 60_000).toISOString();
    alertRow(t, "alr_000000000001", "h2", "new", 80, recent); alertRow(t, "alr_000000000002", "h2", "resolved", 99, recent);
    const r = (await get(t, "/v1/entities/host/h2")).json();
    expect(r.alerts.open).toBe(1); expect(r.alerts.closed).toBe(1);
    expect(r.risk.score).toBeGreaterThan(before.score);
    expect(r.risk.factors.find((f: { key: string }) => f.key === "open_alerts").contribution).toBeCloseTo(20, 1);
    expect(r.risk.score).toBeCloseTo(r.risk.factors.reduce((s: number, f: { contribution: number }) => s + f.contribution, 0), 1);
    // urgency first, severity (the rule's own level) beside it; the factor says its priorities are led by urgency
    expect(r.alerts.items[0]).toMatchObject({ urgency: "critical", severity: "low" });
    const f = r.risk.factors.find((x: { key: string }) => x.key === "open_alerts");
    expect(f.inputs.top_urgencies).toEqual(["critical"]);
    expect(f.label).toMatch(/urgency/); expect(f.inputs.basis).toMatch(/urgency/);
    expect(r.risk.formula).toMatch(/led by its urgency/);
    const doc = (await get(t, "/v1/openapi.json")).json();
    expect(JSON.stringify(doc.paths["/v1/entities/{kind}/{id}"].get)).toContain("recency_decay");
    expect((await get(t, "/v1/entities/risk-model")).json().version).toBe("1.0");
  });

  it("timeline: newest first, merged types, paging without gaps or repeats, cap, range", async () => {
    const t = await mk(); await fleet(t);
    alertRow(t, "alr_000000000003", "h1", "new", 50, new Date(NOW - 300 * 60_000).toISOString());
    const all: { ts: string; type: string; id: string }[] = [];
    let cursor: string | null = null;
    for (let i = 0; i < 20; i++) {
      const b: { items: { ts: string; type: string; id: string }[]; next_cursor: string | null } = (await get(t, `/v1/entities/host/h1/timeline?limit=3${cursor ? `&cursor=${cursor}` : ""}`)).json();
      expect(b.items.length).toBeLessThanOrEqual(3);
      all.push(...b.items); cursor = b.next_cursor; if (!cursor) break;
    }
    expect(all).toHaveLength(9); // 8 events + 1 alert
    expect(new Set(all.map((x) => `${x.type}:${x.id}`)).size).toBe(9);
    for (let i = 1; i < all.length; i++) expect(all[i - 1]!.ts >= all[i]!.ts).toBe(true);
    expect(all.some((x) => x.type === "alert")).toBe(true);
    expect((await get(t, "/v1/entities/host/h1/timeline?types=alert")).json().items[0]).toMatchObject({ urgency: "critical", severity: "low" });
    const only = (await get(t, "/v1/entities/host/h1/timeline?types=alert")).json();
    expect(only.items.map((x: { type: string }) => x.type)).toEqual(["alert"]);
    const from = new Date(NOW - 150 * 60_000).toISOString();
    expect((await get(t, `/v1/entities/host/h1/timeline?from=${from}`)).json().items).toHaveLength(2);
    expect((await get(t, "/v1/entities/host/h1/timeline?limit=201")).statusCode).toBe(400);
    expect((await get(t, "/v1/entities/host/h1/timeline?limit=0")).statusCode).toBe(400);
    expect((await get(t, "/v1/entities/host/h1/timeline?types=nope")).statusCode).toBe(400);
    expect((await get(t, "/v1/entities/host/h1/timeline?cursor=garbage")).statusCode).toBe(400);
    expect((await get(t, "/v1/entities/host/h1/timeline?from=yesterday")).statusCode).toBe(400);
  });

  it("tree: guid links with the hit rule, approximate without guids", async () => {
    const t = await mk(); await fleet(t);
    const ids = t.db.prepare("SELECT id, json FROM events").all() as { id: string; json: string }[];
    const rare = ids.find((r) => JSON.parse(r.json).Image.includes("rare.exe"))!;
    t.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES ('ruleX',?,'enforce','2026-01-01T00:00:00.000Z','enforce')").run(rare.id);
    const b = (await get(t, "/v1/entities/host/h1/tree")).json();
    expect(b.mode).toBe("guid");
    const exp = b.roots.find((r: { image: string }) => r.image.includes("explorer"));
    expect(exp.children[0].image).toContain("rare.exe"); expect(exp.children[0].rules[0].rule_id).toBe("ruleX");
    const a = (await get(t, "/v1/entities/host/h2/tree")).json();
    expect(a.mode).toBe("approximate"); expect(a.note).toContain("no process GUIDs"); expect(a.edges.length).toBeGreaterThan(0);
    expect((await get(t, "/v1/entities/host/h1/tree?depth=13")).statusCode).toBe(400);
  });

  it("roles, kind validation and injection-safe parameters", async () => {
    const t = await mk(); await fleet(t);
    expect((await get(t, "/v1/entities", "sensor")).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/entities" })).statusCode).toBe(401);
    expect((await get(t, "/v1/entities/server/h1")).statusCode).toBe(400);
    for (const bad of ["x'; DROP TABLE entities_entity;--", "%' OR '1'='1", "h1' OR 1=1 --"]) {
      expect((await get(t, `/v1/entities/host/${encodeURIComponent(bad)}`)).statusCode).toBe(404);
      expect((await get(t, `/v1/entities/host/${encodeURIComponent(bad)}/timeline`)).statusCode).toBe(404);
      expect((await get(t, `/v1/entities?q=${encodeURIComponent(bad)}`)).json().total).toBe(0);
    }
    expect((await get(t, "/v1/entities?q=%25")).json().total).toBe(0); // % is literal, not a wildcard
    expect((await get(t, "/v1/entities?kind=host")).json().total).toBe(4);
    expect((await get(t, "/v1/entities/host/h1/timeline", "viewer")).statusCode).toBe(200);
  });
});
