/** The overview tile hook (notes/SEAM.md): the route, role filtering, the time limit, a held feature, and each shipped tile against a fixture. */
import fs from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const scratch: string[] = [];
const here = path.dirname(fileURLToPath(import.meta.url));
afterEach(async () => {
  while (open.length) await open.pop()!.app.close();
  while (scratch.length) fs.rmSync(scratch.pop()!, { recursive: true, force: true });
});
const mk = async (...a: Parameters<typeof makeFeatureApp>) => { const t = await makeFeatureApp(...a); open.push(t); return t; };
const tiles = async (t: T, who: Record<string, string>) => {
  const r = await t.app.inject({ method: "GET", url: "/v1/overview/tiles", headers: who });
  return { status: r.statusCode, body: r.json() as { tiles: { id: string; feature: string; title: string; role: string; value: number | string | null; unit: string | null; detail: string; href: string; state: string }[] } };
};
const byId = (b: Awaited<ReturnType<typeof tiles>>["body"], id: string) => b.tiles.find((x) => x.id === id)!;

/** A scratch feature folder with tiles. */
function scratchFeatures(spec: Record<string, string>): string {
  const dir = path.join(here, `.scratch-${randomBytes(4).toString("hex")}`);
  scratch.push(dir);
  for (const [name, body] of Object.entries(spec)) {
    fs.mkdirSync(path.join(dir, name), { recursive: true });
    fs.writeFileSync(path.join(dir, name, "index.ts"), `import { defineFeature } from "../../../src/features/runtime.ts";
export default defineFeature({ name: ${JSON.stringify(name)}, version: "1.0.0", requires: [], ledgerKinds: [${JSON.stringify(name + ".done")}], register(ctx) { ${body} } });`);
  }
  return dir;
}
const tile = (id: string, role: string, read: string, title = id) => `ctx.overview.tile({ id: ${JSON.stringify(id)}, title: ${JSON.stringify(title)}, role: ${JSON.stringify(role)}, read: ${read} });`;
const good = `() => ({ value: 3, unit: "things", detail: "Three things.", href: "#/x", state: "attention" })`;

describe("the overview tile hook", () => {
  it("serves a feature's tiles to a viewer, as <feature>.<id>, and refuses an unsigned caller", async () => {
    const t = await mk(null, {}, { featuresDir: scratchFeatures({ alpha: tile("things", "viewer", good, "Things") }) });
    const r = await tiles(t, t.h("viewer"));
    expect(r.status).toBe(200);
    expect(r.body.tiles).toEqual([{ id: "alpha.things", feature: "alpha", title: "Things", role: "viewer", value: 3, unit: "things", detail: "Three things.", href: "#/x", state: "attention" }]);
    expect((await t.app.inject({ method: "GET", url: "/v1/overview/tiles" })).statusCode).toBe(401);
  });

  it("shows a tile only to a role at or above its own", async () => {
    const t = await mk(null, {}, { featuresDir: scratchFeatures({ alpha: tile("v", "viewer", good) + tile("a", "analyst", good) + tile("p", "approver", good) + tile("m", "admin", good) }) });
    const ids = async (role: string) => (await tiles(t, t.h(role as never))).body.tiles.map((x) => x.id);
    expect(await ids("viewer")).toEqual(["alpha.v"]);
    expect(await ids("analyst")).toEqual(["alpha.v", "alpha.a"]);
    expect(await ids("approver")).toEqual(["alpha.v", "alpha.a", "alpha.p"]);
    expect(await ids("admin")).toEqual(["alpha.v", "alpha.a", "alpha.p", "alpha.m"]);
  });

  it("a tile that throws or answers badly comes back unavailable with a reason, and the others still read", async () => {
    const t = await mk(null, {}, { featuresDir: scratchFeatures({ alpha: tile("ok", "viewer", good) + tile("boom", "viewer", `() => { throw new Error("secret internals"); }`) + tile("rej", "viewer", `async () => { throw new Error("later"); }`) + tile("bad", "viewer", `() => ({ value: 1 })`) }) });
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "alpha.ok").state).toBe("attention");
    for (const id of ["alpha.boom", "alpha.rej", "alpha.bad"]) { expect(byId(b, id)).toMatchObject({ state: "unavailable", value: null }); expect(byId(b, id).detail).toMatch(/^Not read\./); }
    expect(byId(b, "alpha.boom").detail).not.toMatch(/secret internals/);
  });

  it("a slow tile is cut off at the time limit and does not stall the others", async () => {
    const t = await mk(null, {}, { featuresDir: scratchFeatures({ alpha: tile("slow", "viewer", `() => new Promise(() => {})`) + tile("fast", "viewer", good) }) });
    t.features.tileTimeoutMs = 80;
    const started = Date.now();
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(Date.now() - started).toBeLessThan(1500);
    expect(byId(b, "alpha.slow")).toMatchObject({ state: "unavailable", value: null });
    expect(byId(b, "alpha.slow").detail).toMatch(/did not answer within 80 ms/);
    expect(byId(b, "alpha.fast").state).toBe("attention");
  });

  it("a held feature's tiles come back unavailable, and a bad tile declaration holds the feature", async () => {
    const dir = scratchFeatures({
      held: tile("t", "viewer", good, "Held tile") + `throw new Error("register failed here");`,
      worse: `ctx.overview.tile({ id: "Bad Id", title: "x", role: "viewer", read: ${good} });`,
      dup: tile("d", "viewer", good) + tile("d", "viewer", good),
    });
    const t = await mk(null, {}, { featuresDir: dir });
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "held.t")).toMatchObject({ state: "unavailable", value: null, title: "Held tile" });
    expect(byId(b, "held.t").detail).toMatch(/held\. .*register failed here/);
    const st = (await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") })).json().features as { name: string; state: string; reason: string }[];
    expect(st.find((f) => f.name === "worse")).toMatchObject({ state: "held" });
    expect(st.find((f) => f.name === "worse")!.reason).toMatch(/lowercase letters, digits/);
    expect(st.find((f) => f.name === "dup")!.reason).toMatch(/declared twice/);
  });
});

describe("the shipped tiles against a fixture", () => {
  const now = "2026-11-30T10:00:00.000Z";
  const alert = (t: T, id: string, status: string, urgency: string, kind = "alert") => t.db.prepare(
    "INSERT INTO alerts_alert (tenant_id,id,kind,dedup_key,rule_id,host,ring,source,status,severity,urgency,priority,confidence,criticality,hit_count,first_seen,last_seen,created_at,updated_at,first_touch_due,resolve_due) VALUES ('default',?,?,?,'r1','h1','enforce','rule',?,'low',?,50,0.9,2,1,?,?,?,?,?,?)",
  ).run(id, kind, id, status, urgency, now, now, now, now, now, now);

  it("alerts: critical and high urgency among open alerts, not signals or resolved ones; the link filters the queue", async () => {
    const t = await mk(["alerts"]);
    alert(t, "al_000000000001", "new", "critical"); alert(t, "al_000000000002", "investigating", "high"); alert(t, "al_000000000003", "acknowledged", "high");
    alert(t, "al_000000000004", "new", "medium"); alert(t, "al_000000000005", "resolved", "critical"); alert(t, "al_000000000006", "suppressed", "critical");
    alert(t, "al_000000000007", "new", "critical", "signal");
    const x = byId((await tiles(t, t.h("viewer"))).body, "alerts.open_urgent");
    expect(x).toMatchObject({ value: 3, unit: "alerts", state: "attention", href: "#/alerts?urgency=critical", title: "Urgent open alerts" });
    expect(x.detail).toMatch(/1 critical and 2 high urgency, of 4 open/);
  });
  it("alerts: zero is ok, and with only high urgency the link filters on high", async () => {
    const t = await mk(["alerts"]);
    expect(byId((await tiles(t, t.h("viewer"))).body, "alerts.open_urgent")).toMatchObject({ value: 0, state: "ok" });
    alert(t, "al_000000000001", "new", "high");
    expect(byId((await tiles(t, t.h("viewer"))).body, "alerts.open_urgent")).toMatchObject({ value: 1, href: "#/alerts?urgency=high" });
  });

  it("cases: open cases and overdue ones", async () => {
    const t = await mk(["cases"]);
    const c = (id: string, n: number, status: string, due: string | null) => t.db.prepare("INSERT INTO cases_case (tenant_id,id,number,title,status,priority,created_by,due_at,created_at,updated_at) VALUES ('default',?,?,?,?,'medium','alice',?,?,?)").run(id, n, `Case ${n}`, status, due, now, now);
    expect(byId((await tiles(t, t.h("viewer"))).body, "cases.open_cases")).toMatchObject({ value: 0, state: "ok", href: "#/cases" });
    c("case_000000000001", 1, "open", "2020-01-01T00:00:00.000Z"); c("case_000000000002", 2, "investigating", "2999-01-01T00:00:00.000Z"); c("case_000000000003", 3, "closed", "2020-01-01T00:00:00.000Z"); c("case_000000000004", 4, "contained", null);
    const x = byId((await tiles(t, t.h("viewer"))).body, "cases.open_cases");
    expect(x).toMatchObject({ value: 3, unit: "cases", state: "attention", href: "#/cases?tab=overdue" });
    expect(x.detail).toBe("1 past their due date.");
  });

  it("health: sensors not healthy and evaluation errors in the last 24 hours", async () => {
    const t = await mk(["health"]);
    const st = (s: string, subject: string, state: string) => t.db.prepare("INSERT INTO health_state (tenant_id,scope,subject,state,since) VALUES ('default',?,?,?,?)").run(s, subject, state, now);
    st("sensor", "k1", "healthy"); st("sensor", "k2", "silent"); st("sensor", "k3", "failed"); st("sensor", "k4", "degraded"); st("sensor", "k5", "new"); st("rule", "r1", "failed");
    const hr = (rule: string, ago: number, errors: number, timeouts: number) => t.db.prepare("INSERT INTO rule_eval_counters (rule_id,hour,evals,errors,timeouts) VALUES (?,?,10,?,?)").run(rule, new Date(Date.now() - ago * 3_600_000).toISOString().slice(0, 13), errors, timeouts);
    hr("r1", 1, 2, 1); hr("r2", 2, 4, 0); hr("r3", 3, 0, 0); hr("r4", 30, 9, 9);
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "health.sensors_unhealthy")).toMatchObject({ title: "Sensor health", value: "2 of 5", unit: "healthy", state: "attention", href: "#/health" });
    expect(byId(b, "health.sensors_unhealthy").detail).toMatch(/1 failed, 1 silent, 1 degraded, of 5 judged/);
    expect(byId(b, "health.evaluation_errors")).toMatchObject({ value: 7, unit: "errors", state: "attention" });
    expect(byId(b, "health.evaluation_errors").detail).toBe("6 errors and 1 timeouts across 2 rules.");
  });
  it("health: nothing wrong reads as ok", async () => {
    const t = await mk(["health"]);
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "health.sensors_unhealthy")).toMatchObject({ value: "0 of 0", state: "ok" });
    expect(byId(b, "health.evaluation_errors")).toMatchObject({ value: 0, state: "ok" });
  });

  it("playbooks: runs waiting for approval, and the kill switch (attention while on)", async () => {
    const t = await mk(["playbooks"]);
    const run = (id: string, status: string) => t.db.prepare("INSERT INTO playbooks_run (tenant_id,id,playbook_id,playbook_name,playbook_version,playbook_sha256,source_kind,source_ref,host,reason,status,requested_by,created_at,updated_at) VALUES ('default',?,'pb_1','Contain',1,'x','alert','al_1','h1','r',?,'alice',?,?)").run(id, status, now, now);
    let b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "playbooks.runs_waiting")).toMatchObject({ value: 0, state: "ok", href: "#/playbooks" });
    expect(byId(b, "playbooks.kill_switch")).toMatchObject({ value: "Off", state: "ok" });
    run("run_000000000001", "awaiting_approval"); run("run_000000000002", "awaiting_approval"); run("run_000000000003", "running"); run("run_000000000004", "complete");
    t.db.prepare("INSERT INTO playbooks_switch (tenant_id,active,reason,changed_by,changed_at) VALUES ('default',1,'Drill','dana',?)").run(now);
    b = (await tiles(t, t.h("viewer"))).body;
    expect(byId(b, "playbooks.runs_waiting")).toMatchObject({ value: 2, unit: "runs", state: "attention" });
    expect(byId(b, "playbooks.kill_switch")).toMatchObject({ value: "On", state: "attention" });
    expect(byId(b, "playbooks.kill_switch").detail).toMatch(/Reason given: Drill/);
  });

  it("a feature that is turned off gives no tile", async () => {
    const t = await mk(["alerts", "cases"]);
    const b = (await tiles(t, t.h("viewer"))).body;
    expect(b.tiles.map((x) => x.id)).toEqual(["alerts.open_urgent", "cases.open_cases"]);
  });
});
