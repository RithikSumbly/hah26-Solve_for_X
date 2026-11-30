/** F3 cases: create from an alert through the alerts route, tasks, hand-off, close with an outcome, roles, injection-safe filters, activity from the ledger. */
import { afterEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async () => { const t = await makeFeatureApp(["alerts", "cases"]); open.push(t); return t; };
const J = { "content-type": "application/json" };
const req = (t: T, method: string, url: string, who: Record<string, string>, body?: object) => t.app.inject({ method: method as "GET", url, headers: body ? { ...who, ...J } : who, ...(body ? { payload: JSON.stringify(body) } : {}) });
const alertsApi = (t: T) => (t.features as unknown as { entries: Map<string, { api: unknown }> }).entries.get("alerts")!.api as { drain(): number };
const sensor = (t: T, ev: object) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: JSON.stringify(ev) });

/** One stored event on a host, a bred rule, and one alert on that rule. */
async function seedAlert(t: T) {
  await sensor(t, { UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_NOVEL h1 1", Computer: "h1", User: "corp\\alice" });
  await t.svc.idle();
  const rule = (t.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string }).id;
  const ev = (t.db.prepare("SELECT id FROM events ORDER BY seq LIMIT 1").get() as { id: string }).id;
  t.db.prepare("DELETE FROM rule_hits").run();
  t.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)").run(rule, ev, "canary", "2026-02-01T10:00:00.000Z", "canary");
  alertsApi(t).drain();
  const alert = (t.db.prepare("SELECT id FROM alerts_alert LIMIT 1").get() as { id: string }).id;
  return { rule, ev, alert };
}
const ann = (t: T) => t.asPerson("ann", "analyst");
const mkCase = async (t: T, who = ann(t)) => {
  const s = await seedAlert(t);
  const r = await req(t, "POST", `/v1/alerts/${s.alert}/case`, who, { reason: "Looks real" });
  expect(r.statusCode).toBe(201);
  return { ...s, id: r.json().case_id as string };
};

describe("cases", () => {
  it("creates from an alert through the alerts route, pulling its rule, host, user, event and the activity from the ledger", async () => {
    const t = await mk();
    const c = await mkCase(t);
    const v = (await req(t, "GET", `/v1/cases/${c.id}`, t.asPerson("vic", "viewer"))).json();
    expect(v.case).toMatchObject({ status: "open", owner: "ann", number: 1 });
    const kinds = v.links.map((l: { kind: string; ref: string }) => `${l.kind}:${l.ref}`);
    expect(kinds).toEqual(expect.arrayContaining([`alert:${c.alert}`, `rule:${c.rule}`, "entity:host:h1", "entity:user:corp\\alice", `event:${c.ev}`]));
    expect(v.links.find((l: { kind: string }) => l.kind === "entity").api).toMatch(/^\/v1\/entities\/(host|user)\/.+\/timeline$/);
    const al = t.db.prepare("SELECT status, urgency, severity FROM alerts_alert WHERE id=?").get(c.alert) as { status: string; urgency: string; severity: string };
    expect(v.links.find((l: { kind: string }) => l.kind === "alert").label).toContain(`(${al.status}, urgency ${al.urgency}, severity ${al.severity})`);
    expect(v.comments[0].body).toContain("Looks real");
    expect(v.activity.map((a: { kind: string }) => a.kind)).toEqual(["cases.created"]);
    // the alert records the case
    const a = (await req(t, "GET", `/v1/alerts/${c.alert}`, ann(t))).json();
    expect(a.history.some((h: { field: string; to: string }) => h.field === "case" && h.to === c.id)).toBe(true);
    // a second source: events, and a bad one
    const e = await req(t, "POST", "/v1/cases", ann(t), { title: "From events", source: { event_ids: [c.ev] } });
    expect(e.statusCode).toBe(201);
    expect(e.json().number).toBe(2);
    expect((await req(t, "POST", "/v1/cases", ann(t), { title: "Nothing here", source: { alert_ids: ["al_000000000000"] } })).statusCode).toBe(404);
    expect((await req(t, "POST", "/v1/cases", ann(t), { title: "Two sources", source: { alert_ids: [c.alert], event_ids: [c.ev] } })).statusCode).toBe(400);
  });

  it("a case from an alert starts at the alert's urgency, not the rule's severity, and the timeline names both", async () => {
    const t = await mk();
    const s = await seedAlert(t);
    t.db.prepare("UPDATE alerts_alert SET severity='low', urgency='critical' WHERE id=?").run(s.alert);
    const r = await req(t, "POST", "/v1/cases", ann(t), { title: "Urgent one", source: { alert_ids: [s.alert] } });
    expect(r.statusCode).toBe(201);
    const id = r.json().id ?? r.json().case_id;
    const v = (await req(t, "GET", `/v1/cases/${id}`, ann(t))).json();
    expect(v.case.priority).toBe("critical");
    expect(v.links.find((l: { kind: string }) => l.kind === "alert").label).toContain("urgency critical, severity low");
    const tl = (await req(t, "GET", `/v1/cases/${id}/timeline`, ann(t))).json();
    expect(JSON.stringify(tl)).toContain("Urgency critical, severity low.");
  });

  it("without the cases feature the alerts route still says 501", async () => {
    const t = await makeFeatureApp(["alerts"]); open.push(t);
    const s = await seedAlert(t);
    expect((await req(t, "POST", `/v1/alerts/${s.alert}/case`, ann(t), { reason: "no cases" })).statusCode).toBe(501);
  });

  it("tasks with assignees and due dates, links unique, comment edits are new rows", async () => {
    const t = await mk();
    const c = await mkCase(t);
    const task = await req(t, "POST", `/v1/cases/${c.id}/tasks`, ann(t), { title: "Isolate h1", assignee: "bob", due_at: "2026-12-05" });
    expect(task.statusCode).toBe(201);
    expect((await req(t, "POST", `/v1/cases/${c.id}/tasks`, ann(t), { title: "Bad date", due_at: "tomorrow" })).statusCode).toBe(400);
    expect((await req(t, "PATCH", `/v1/cases/${c.id}/tasks/${task.json().id}`, ann(t), { status: "done" })).json().done_at).toBeTruthy();
    expect((await req(t, "POST", `/v1/cases/${c.id}/links`, ann(t), { kind: "alert", ref: c.alert })).statusCode).toBe(409);
    expect((await req(t, "POST", `/v1/cases/${c.id}/links`, ann(t), { kind: "entity", ref: "host:h2" })).statusCode).toBe(201);
    expect((await req(t, "POST", `/v1/cases/${c.id}/links`, ann(t), { kind: "entity", ref: "nonsense" })).statusCode).toBe(400);
    const first = (await req(t, "POST", `/v1/cases/${c.id}/comments`, ann(t), { body: "Original" })).json();
    expect((await req(t, "POST", `/v1/cases/${c.id}/comments`, ann(t), { body: "Corrected", supersedes: first.id })).statusCode).toBe(201);
    expect((await req(t, "POST", `/v1/cases/${c.id}/comments`, t.asPerson("bob", "analyst"), { body: "Hijack", supersedes: first.id })).statusCode).toBe(403);
    const v = (await req(t, "GET", `/v1/cases/${c.id}`, ann(t))).json();
    const cm = v.comments.filter((m: { body: string }) => ["Original", "Corrected"].includes(m.body));
    expect(cm.map((m: { superseded: boolean }) => m.superseded)).toEqual([true, false]);
    const tl = v.timeline.map((r: { ts: string }) => r.ts);
    expect([...tl].sort()).toEqual(tl);
    expect(v.timeline.some((r: { source: string }) => r.source === "task")).toBe(true);
    expect(v.timeline.some((r: { source: string; kind: string }) => r.source === "event" && r.kind === "seen")).toBe(true);
    const only = (await req(t, "GET", `/v1/cases/${c.id}/timeline?source=task`, ann(t))).json().timeline;
    expect(only.every((r: { source: string }) => r.source === "task")).toBe(true);
  });

  it("hand-off changes the owner only when the receiver accepts; then bob closes it with lessons and a rule to improve", async () => {
    const t = await mk();
    const c = await mkCase(t);
    const bob = t.asPerson("bob", "analyst");
    const task = (await req(t, "POST", `/v1/cases/${c.id}/tasks`, ann(t), { title: "Collect memory" })).json();
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff`, bob, { to: "carl", note: "not mine to give" })).statusCode).toBe(403);
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff`, ann(t), { to: "bob", note: "End of shift, memory is half done" })).statusCode).toBe(202);
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff`, ann(t), { to: "carl", note: "second one" })).statusCode).toBe(409);
    let cur = (await req(t, "GET", `/v1/cases/${c.id}`, bob)).json().case;
    expect(cur).toMatchObject({ owner: "ann", handoff_to: "bob", handoff_note: "End of shift, memory is half done" });
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff/accept`, t.asPerson("carl", "analyst"), {})).statusCode).toBe(403);
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff/accept`, t.asPerson("root", "admin"), {})).statusCode).toBe(403);
    // closing is refused while a hand-off waits
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, ann(t), { status: "closed", outcome: "true_positive", lessons: "x".repeat(25) })).statusCode).toBe(409);
    cur = (await req(t, "POST", `/v1/cases/${c.id}/handoff/accept`, bob, {})).json().case;
    expect(cur).toMatchObject({ owner: "bob", handoff_to: null });

    const close = (b: object) => req(t, "PATCH", `/v1/cases/${c.id}`, bob, { status: "closed", ...b });
    expect((await close({})).json().error.code).toBe("outcome_required");
    expect((await close({ outcome: "true_positive", lessons: "too short" })).json().error.code).toBe("lessons_required");
    expect((await close({ outcome: "true_positive", lessons: "The rule fired late; tighten the parent image check." })).json().error.code).toBe("open_tasks");
    expect((await close({ outcome: "true_positive", lessons: "The rule fired late; tighten the parent image check.", waive_tasks: true })).statusCode).toBe(409);
    expect((await close({ outcome: "true_positive", lessons: "The rule fired late; tighten the parent image check.", rule_to_improve: "no_such_rule", waive_tasks: true, waive_reason: "host rebuilt" })).statusCode).toBe(400);
    const done = await close({ outcome: "true_positive", lessons: "The rule fired late; tighten the parent image check.", rule_to_improve: c.rule, waive_tasks: true, waive_reason: "host rebuilt" });
    expect(done.statusCode).toBe(200);
    expect(done.json().case).toMatchObject({ status: "closed", outcome: "true_positive", rule_to_improve: c.rule });
    expect((await req(t, "PATCH", `/v1/cases/${c.id}/tasks/${task.id}`, bob, { status: "done" })).statusCode).toBe(409);
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, bob, { title: "Edit a closed case" })).statusCode).toBe(409);
    const re = await req(t, "PATCH", `/v1/cases/${c.id}`, bob, { status: "investigating" });
    expect(re.json().case).toMatchObject({ status: "investigating", closed_at: null });

    const v = (await req(t, "GET", `/v1/cases/${c.id}`, bob)).json();
    expect(v.activity.map((a: { kind: string }) => a.kind)).toEqual(["cases.created", "cases.task_created", "cases.handoff_requested", "cases.handoff_accepted", "cases.closed", "cases.reopened"]);
    const closed = v.activity.find((a: { kind: string }) => a.kind === "cases.closed");
    expect(closed.person).toBe("bob");
    expect(closed.detail.changes.map((x: { field: string }) => x.field)).toEqual(expect.arrayContaining(["outcome", "lessons", "rule_to_improve", "status"]));
    // every change has a ledger entry
    expect(t.ledgerKinds().filter((e) => e.kind.startsWith("cases.")).length).toBeGreaterThanOrEqual(6);
  });

  it("declining leaves the owner; roles: viewers read, analysts work, only admins reassign anyone's case", async () => {
    const t = await mk();
    const c = await mkCase(t);
    const viewer = t.asPerson("vic", "viewer"); const bob = t.asPerson("bob", "analyst"); const root = t.asPerson("root", "admin");
    expect((await req(t, "GET", "/v1/cases", viewer)).statusCode).toBe(200);
    for (const [m, u, b] of [["POST", "/v1/cases", { title: "Viewer case", source: { event_ids: [c.ev] } }], ["PATCH", `/v1/cases/${c.id}`, { priority: "critical" }], ["POST", `/v1/cases/${c.id}/tasks`, { title: "Nope nope" }], ["POST", `/v1/cases/${c.id}/comments`, { body: "no" }], ["POST", `/v1/cases/${c.id}/handoff`, { to: "bob", note: "nope" }]] as const) {
      expect((await req(t, m, u, viewer, b)).statusCode, `${m} ${u}`).toBe(403);
    }
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, bob, { owner: "bob" })).statusCode).toBe(403); // taking someone's case
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, bob, { priority: "critical" })).statusCode).toBe(200); // working it is fine
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, root, { owner: "carl" })).json().case.owner).toBe("carl");
    await req(t, "POST", `/v1/cases/${c.id}/handoff`, t.asPerson("carl", "analyst"), { to: "bob", note: "please take it" });
    expect((await req(t, "POST", `/v1/cases/${c.id}/handoff/decline`, bob, { note: "busy" })).json().case).toMatchObject({ owner: "carl", handoff_to: null });
    // an unowned case can be claimed
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, root, { owner: null })).json().case.owner).toBeNull();
    expect((await req(t, "PATCH", `/v1/cases/${c.id}`, bob, { owner: "bob" })).json().case.owner).toBe("bob");
  });

  it("filters are parameterised: injection strings match nothing and break nothing", async () => {
    const t = await mk();
    const c = await mkCase(t);
    const vic = t.asPerson("vic", "viewer");
    const n = async (q: string) => (await req(t, "GET", `/v1/cases?${q}`, vic));
    for (const evil of ["x' OR '1'='1", "'; DROP TABLE cases_case;--", "%", "_"]) {
      for (const k of ["q", "owner", "entity", "rule", "handoff_to"]) {
        const r = await n(`${k}=${encodeURIComponent(evil)}`);
        expect(r.statusCode, `${k} ${evil}`).toBe(200);
        expect(r.json().cases.length, `${k} ${evil}`).toBe(0);
      }
    }
    expect((await n("status=nope")).statusCode).toBe(400);
    expect((await n("cursor=%27")).statusCode).toBe(400);
    expect((await n("q=%25")).json().cases.length).toBe(0); // a literal percent, not a wildcard
    expect((await n(`entity=${encodeURIComponent("host:h1")}`)).json().cases.map((x: { id: string }) => x.id)).toEqual([c.id]);
    expect((await n(`rule=${c.rule}&status=open&owner=ann&priority=${(await n("")).json().cases[0].priority}`)).json().cases.length).toBe(1);
    expect((await n("owner=unassigned")).json().cases.length).toBe(0);
    expect((await n("q=%231")).json().cases.length).toBe(1);
    expect((await n("")).json().counts.open).toBe(1);
  });
});
