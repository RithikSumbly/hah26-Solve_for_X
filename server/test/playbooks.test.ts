/** F10 playbooks: guarded automation against the MOCK EDR (a separate local process, started here on a free port). */
import { spawn, type ChildProcess } from "node:child_process";
import { fileURLToPath } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";
import { SoftAuthenticator } from "./webauthn-soft.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const MOCK = fileURLToPath(new URL("../tools/mock-edr/mock-edr.mjs", import.meta.url));
const open: T[] = [];
let child: ChildProcess | null = null;
let edr = "";
const hook = { webhookUrl: "http://receiver.test/hook", webhookSecret: "whsec_test_secret_value_0123456789" };
const okFetch = (async () => new Response("ok", { status: 200 })) as typeof fetch;

beforeAll(async () => {
  child = spawn(process.execPath, [MOCK, "--port", "0", "--control"], { stdio: ["ignore", "pipe", "inherit"] });
  edr = await new Promise<string>((resolve, reject) => {
    const to = setTimeout(() => reject(new Error("mock EDR did not start")), 10_000);
    child!.stdout!.on("data", (d: Buffer) => { const m = /listening (http:\/\/127\.0\.0\.1:\d+)/.exec(String(d)); if (m) { clearTimeout(to); resolve(m[1]!); } });
  });
  process.env.MITHRIDATE_F_PLAYBOOKS_EDR_URL = edr;
});
afterAll(() => { delete process.env.MITHRIDATE_F_PLAYBOOKS_EDR_URL; if (child && child.pid) process.kill(child.pid); });
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

const mk = async () => {
  const t = await makeFeatureApp(["alerts", "cases", "playbooks"], hook, { fetchImpl: okFetch });
  open.push(t);
  return t;
};
const j = (t: T, method: string, url: string, headers: Record<string, string>, body?: object) => t.app.inject({ method: method as "GET", url, headers: { ...headers, "content-type": "application/json" }, ...(body !== undefined ? { payload: JSON.stringify(body) } : {}) });
const mockGet = async (path: string) => (await fetch(`${edr}${path}`)).json() as Promise<Record<string, any>>;
const calls = async () => ((await mockGet("/v1/_control/calls")).calls as { method: string; path: string }[]);
const fault = (host: string, mode: string | null) => fetch(`${edr}/v1/_control/fault`, { method: "POST", body: JSON.stringify({ host, mode }) });

let hostN = 0;
const freshHost = () => `pbhost-${process.pid}-${++hostN}`;
function addAlert(t: T, host: string): string {
  const id = `al_${(++hostN).toString(16).padStart(12, "0")}`;
  const at = new Date().toISOString();
  t.db.prepare("INSERT INTO alerts_alert (tenant_id, id, kind, dedup_key, rule_id, host, ring, source, status, severity, priority, confidence, criticality, hit_count, first_seen, last_seen, created_at, updated_at, first_touch_due, resolve_due) VALUES ('default',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
    .run(id, "alert", `dk-${id}`, "rule-x", host, "enforce", "rule", "open", "high", 80, 0.9, 3, 2, at, at, at, at, at, at);
  return id;
}
const STEPS = [{ type: "enrich", lookup: "entity_risk" }, { type: "notify", message: "Containing now" }, { type: "contain" }];
const save = (t: T, steps: unknown = STEPS, name = `pb-${++hostN}`) => j(t, "POST", "/v1/playbooks", t.asPerson("erin", "approver"), { name, steps });
const ledgerCount = (t: T) => (t.db.prepare("SELECT COUNT(*) c FROM ledger").get() as { c: number }).c;
const rowCounts = (t: T) => ["playbooks_playbook", "playbooks_run", "playbooks_step", "playbooks_approval", "webhook_outbox"].map((n) => (t.db.prepare(`SELECT COUNT(*) c FROM ${n}`).get() as { c: number }).c);

describe("playbooks: definitions and roles", () => {
  it("refuses malformed playbooks in the service's voice and stores nothing", async () => {
    const t = await mk();
    const bad: unknown[] = [[], "x", [{ type: "wipe" }], [{ type: "enrich" }], [{ type: "enrich", lookup: "dns" }], [{ type: "contain", host: "other" }], [{ type: "notify", message: 5 }], [{ type: "notify", message: "x".repeat(501) }], Array.from({ length: 21 }, () => ({ type: "notify" })), Array.from({ length: 6 }, () => ({ type: "contain" })), [null]];
    for (const steps of bad) {
      const r = await save(t, steps);
      expect([400], JSON.stringify(steps).slice(0, 60)).toContain(r.statusCode);
      if (r.statusCode === 400 && Array.isArray(steps) && steps.length < 40) expect(r.json().error.message).toMatch(/^Rejected\./);
    }
    expect((await j(t, "POST", "/v1/playbooks", t.asPerson("erin", "approver"), { name: "n", steps: STEPS, extra: 1 })).statusCode).toBe(400);
    expect((await j(t, "GET", "/v1/playbooks", t.h("viewer"))).json().playbooks).toEqual([]);
  });

  it("saves, versions on a change of steps, and rejects a duplicate name", async () => {
    const t = await mk();
    const a = (await save(t, STEPS, "contain-box")).json();
    expect(a).toMatchObject({ version: 1, enabled: true });
    expect((await save(t, STEPS, "contain-box")).statusCode).toBe(409);
    const same = (await j(t, "PATCH", `/v1/playbooks/${a.id}`, t.asPerson("erin", "approver"), { description: "d" })).json();
    expect(same.version).toBe(1);
    const changed = (await j(t, "PATCH", `/v1/playbooks/${a.id}`, t.asPerson("erin", "approver"), { steps: [{ type: "enrich", lookup: "hunts" }] })).json();
    expect(changed.version).toBe(2);
    expect(changed.sha256).not.toBe(a.sha256);
    expect(t.ledgerKinds(["playbooks.playbook_saved"]).length).toBe(3);
  });

  it("enforces roles: viewers read, analysts run, only approvers save and approve", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const host = freshHost(); const alert = addAlert(t, host);
    expect((await j(t, "POST", "/v1/playbooks", t.asPerson("alice", "analyst"), { name: "x", steps: STEPS })).statusCode).toBe(403);
    expect((await j(t, "PATCH", `/v1/playbooks/${pb.id}`, t.asPerson("alice", "analyst"), { enabled: false })).statusCode).toBe(403);
    expect((await j(t, "GET", "/v1/playbooks", t.h("viewer"))).statusCode).toBe(200);
    expect((await j(t, "GET", "/v1/playbooks", t.h("sensor"))).statusCode).toBe(403);
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, t.h("viewer"), { alert_id: alert })).statusCode).toBe(403);
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.h("viewer"), { alert_id: alert, reason: "because" })).statusCode).toBe(403);
    const run = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: alert, reason: "because" })).json();
    expect((await j(t, "POST", `/v1/playbook-runs/${run.run.id}/approve`, t.asPerson("alice", "analyst"), {})).statusCode).toBe(403);
    expect((await j(t, "POST", `/v1/playbook-runs/${run.run.id}/approve`, t.h("viewer"), {})).statusCode).toBe(403);
    expect((await j(t, "GET", "/v1/playbooks/policy", t.h("viewer"))).json().policy.find((p: any) => p.type === "contain").approvals).toBe(2);
  });
});

describe("playbooks: dry run", () => {
  it("shows the exact requests and writes nothing but one ledger entry; the mock EDR sees zero calls", async () => {
    const t = await mk();
    const pb = (await save(t, [...STEPS, { type: "release" }])).json();
    const host = freshHost(); const alert = addAlert(t, host);
    const before = { rows: rowCounts(t), ledger: ledgerCount(t), calls: (await calls()).length };
    const r = await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, t.asPerson("alice", "analyst"), { alert_id: alert });
    expect(r.statusCode).toBe(200);
    const body = r.json();
    expect(body.dry_run).toBe(true);
    expect(body.host).toBe(host);
    expect(body.plan).toHaveLength(4);
    expect(body.plan[2]).toMatchObject({ type: "contain", approvals_required: 2, step_up: true, reversible: true, target_system: "Mock EDR", mock: true });
    expect(body.plan[2].request).toMatchObject({ method: "POST", path: `/v1/hosts/${host}/isolate` });
    expect(body.plan[2].verification).toContain("isolated");
    expect(rowCounts(t)).toEqual(before.rows);
    expect(ledgerCount(t) - before.ledger).toBe(1);
    expect(t.ledgerKinds(["playbooks.dry_run"])).toHaveLength(1);
    expect((await calls()).length).toBe(before.calls);
  });

  it("refuses a source that is missing, ambiguous or hostless", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const a = t.asPerson("alice", "analyst");
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, a, {})).statusCode).toBe(400);
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, a, { alert_id: "al_nope", case_id: "case_x" })).statusCode).toBe(400);
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, a, { alert_id: "al_nope" })).statusCode).toBe(404);
    const noHost = addAlert(t, "");
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, a, { alert_id: noHost })).json().error.code).toBe("no_host");
    const al = addAlert(t, freshHost());
    expect((await j(t, "POST", `/v1/playbooks/${pb.id}/dry-run`, a, { alert_id: al, host: "someone-else" })).json().error.code).toBe("host_not_in_source");
  });
});

describe("playbooks: enrich and notify", () => {
  it("runs both at once on the analyst role, verifies each, and queues the webhook", async () => {
    const t = await mk();
    const pb = (await save(t, [{ type: "enrich", lookup: "entity_risk" }, { type: "enrich", lookup: "coverage" }, { type: "enrich", lookup: "hunts" }, { type: "notify", message: "hello" }])).json();
    const host = freshHost(); const alert = addAlert(t, host);
    const r = await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: alert, reason: "Check it out" });
    expect(r.statusCode).toBe(201);
    const v = r.json();
    expect(v.run.status).toBe("succeeded");
    expect(v.steps.map((s: any) => s.status)).toEqual(["verified", "verified", "verified", "verified"]);
    expect(v.steps[0].response).toMatchObject({ lookup: "entity_risk", open_alerts: 1 });
    expect(v.steps[3].response.delivery_id).toBeTruthy();
    expect(t.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE delivery_id=?").get(v.steps[3].response.delivery_id)).toEqual({ c: 1 });
    expect(t.ledgerKinds(["playbooks.run_started", "playbooks.step_done", "playbooks.run_finished"]).map((e) => e.kind)).toEqual(["playbooks.run_started", "playbooks.step_done", "playbooks.step_done", "playbooks.step_done", "playbooks.step_done", "playbooks.run_finished"]);
    expect((await calls()).filter((c) => c.path.includes(host))).toHaveLength(0);
  });

  it("a disabled playbook does not start", async () => {
    const t = await mk();
    const pb = (await j(t, "POST", "/v1/playbooks", t.asPerson("erin", "approver"), { name: "off", steps: STEPS, enabled: false })).json();
    const r = await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, freshHost()), reason: "try it" });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("disabled");
  });
});

describe("playbooks: contain needs two different people", () => {
  it("one person is refused, the requester is refused, and the host is isolated only at the second approver, then read back", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const host = freshHost(); const alert = addAlert(t, host);
    const erin = t.asPerson("erin", "approver"); const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver");
    const r = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, erin, { alert_id: alert, reason: "Beaconing host" })).json();
    expect(r.run.status).toBe("awaiting_approval");
    expect(r.steps[2]).toMatchObject({ status: "awaiting_approval", approvals_required: 2, target_system: "Mock EDR" });
    const id = r.run.id;
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    // The requester cannot approve their own run.
    const own = await j(t, "POST", `/v1/playbook-runs/${id}/approve`, erin, {});
    expect(own.statusCode).toBe(403);
    expect(own.json().error.code).toBe("same_person");
    // One approver is not enough, and cannot approve twice.
    const first = await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {});
    expect(first.statusCode).toBe(200);
    expect(first.json().run.status).toBe("awaiting_approval");
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {})).json().error.code).toBe("already_approved");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    expect((await calls()).filter((c) => c.method === "POST" && c.path.includes(host))).toHaveLength(0);
    // The second, different approver runs it and it is verified by reading the mock back.
    const done = await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, {});
    expect(done.statusCode).toBe(200);
    const v = done.json();
    expect(v.run.status).toBe("succeeded");
    expect(v.steps[2]).toMatchObject({ status: "verified", verification: { ok: true, expected: "isolated", observed: "isolated" } });
    expect(v.steps[2].response).toMatchObject({ isolated: true, mock: true });
    expect(await mockGet(`/v1/hosts/${host}`)).toMatchObject({ isolated: true, state: "isolated", mock: true });
    expect(v.approvals.filter((a: any) => a.decision === "approve").map((a: any) => a.person).sort()).toEqual(["bob", "carol"]);
    // The ledger holds each stage, and says it is the mock.
    const kinds = t.ledgerKinds().map((e) => e.kind).filter((k) => k.startsWith("playbooks."));
    for (const k of ["playbooks.run_started", "playbooks.approval_requested", "playbooks.approval_given", "playbooks.action_executing", "playbooks.action_executed", "playbooks.action_verified", "playbooks.run_finished"]) expect(kinds).toContain(k);
    expect(t.ledgerKinds(["playbooks.action_executed"])[0]!.data).toMatchObject({ target_system: "Mock EDR", mock: true });
  });

  it("a rejection stops the run, nothing runs, and a later approval is refused", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const host = freshHost();
    const alice = t.asPerson("alice", "analyst");
    const r = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, host), reason: "needs review" })).json();
    expect((await j(t, "POST", `/v1/playbook-runs/${r.run.id}/reject`, t.asPerson("bob", "approver"), { reason: "No." })).json().run.status).toBe("rejected");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    expect((await j(t, "POST", `/v1/playbook-runs/${r.run.id}/approve`, t.asPerson("carol", "approver"), {})).statusCode).toBe(409);
  });

  it("an expired approval request is refused and nothing runs", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const host = freshHost();
    const r = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, host), reason: "slow approvers" })).json();
    t.db.prepare("UPDATE playbooks_step SET expires_at='2000-01-01T00:00:00.000Z' WHERE run_id=? AND n=3").run(r.run.id);
    const x = await j(t, "POST", `/v1/playbook-runs/${r.run.id}/approve`, t.asPerson("bob", "approver"), {});
    expect(x.statusCode).toBe(409);
    expect(x.json().error.code).toBe("expired");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    expect((await j(t, "GET", `/v1/playbook-runs/${r.run.id}`, t.h("viewer"))).json().run.status).toBe("failed");
  });

  it("refuses to contain when no Mock EDR is configured, before anything starts", async () => {
    const saved = process.env.MITHRIDATE_F_PLAYBOOKS_EDR_URL;
    delete process.env.MITHRIDATE_F_PLAYBOOKS_EDR_URL;
    try {
      const t = await mk();
      const pb = (await save(t)).json();
      const r = await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, freshHost()), reason: "no edr here" });
      expect(r.statusCode).toBe(409);
      expect(r.json().error.code).toBe("edr_not_configured");
      expect(rowCounts(t)[1]).toBe(0);
    } finally { process.env.MITHRIDATE_F_PLAYBOOKS_EDR_URL = saved; }
  });
});

describe("playbooks: verification, stop and rollback", () => {
  it("a failed read-back stops the run, marks the step unverified, and a rollback needs two approvers and releases the host", async () => {
    const t = await mk();
    const pb = (await save(t, [{ type: "contain" }, { type: "notify", message: "never sent" }])).json();
    const host = freshHost();
    await fault(host, "ignore_isolate");
    const alice = t.asPerson("alice", "analyst"); const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver");
    const r = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, host), reason: "Verify me" })).json();
    const id = r.run.id;
    await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {});
    const v = (await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, {})).json();
    expect(v.run.status).toBe("failed");
    expect(v.steps[0]).toMatchObject({ status: "unverified", verification: { ok: false, expected: "isolated", observed: "connected" } });
    expect(v.steps[1].status).toBe("not_run");
    expect(v.run.rollback.available).toBe(true);
    expect(t.ledgerKinds(["playbooks.action_unverified", "playbooks.run_failed"]).length).toBe(2);
    // Rollback: the asker cannot approve, one approver is not enough, two release and verify.
    await fault(host, null);
    const ask = await j(t, "POST", `/v1/playbook-runs/${id}/rollback`, alice, { reason: "Undo the isolation" });
    expect(ask.statusCode).toBe(200);
    expect(ask.json().run.rollback.status).toBe("awaiting_approval");
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/rollback`, alice, { reason: "again" })).statusCode).toBe(409);
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, alice, { scope: "rollback" })).statusCode).toBe(403);
    const p1 = await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, { scope: "rollback" });
    expect(p1.json().run.status).toBe("failed");
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, { scope: "rollback" })).json().error.code).toBe("already_approved");
    const posts = (await calls()).filter((c) => c.method === "POST" && c.path.includes(host) && c.path.endsWith("/release"));
    expect(posts).toHaveLength(0);
    const p2 = (await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, { scope: "rollback" })).json();
    expect(p2.run.status).toBe("rolled_back");
    expect(p2.run.rollback.status).toBe("done");
    expect(p2.steps[0].rollback).toMatchObject({ ok: true, expected: "connected" });
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    for (const k of ["playbooks.rollback_requested", "playbooks.rollback_finished"]) expect(t.ledgerKinds([k]).length).toBe(1);
  });

  it("rolls back a verified containment too: the host is isolated, then released and read back", async () => {
    const t = await mk();
    const pb = (await save(t, [{ type: "contain" }])).json();
    const host = freshHost();
    const alice = t.asPerson("alice", "analyst"); const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver");
    const id = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, host), reason: "contain then undo" })).json().run.id;
    await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {});
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, {})).json().run.status).toBe("succeeded");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(true);
    await j(t, "POST", `/v1/playbook-runs/${id}/rollback`, alice, { reason: "false positive" });
    await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, { scope: "rollback" });
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, { scope: "rollback" })).json().run.status).toBe("rolled_back");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
  });

  it("offers no rollback for a run that never contained", async () => {
    const t = await mk();
    const pb = (await save(t, [{ type: "enrich", lookup: "hunts" }])).json();
    const id = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, freshHost()), reason: "just reading" })).json().run.id;
    const r = await j(t, "POST", `/v1/playbook-runs/${id}/rollback`, t.asPerson("alice", "analyst"), { reason: "nothing to undo" });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("rollback_unavailable");
  });
});

describe("playbooks: cancel", () => {
  const start = async (t: T, steps: unknown = STEPS) => {
    const pb = (await save(t, steps)).json();
    const host = freshHost();
    const r = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, host), reason: "contain it" })).json();
    return { id: r.run.id as string, host };
  };

  it("the requester or any approver may cancel; another analyst and a viewer may not; waiting steps become not_run and nothing runs", async () => {
    const t = await mk();
    const { id, host } = await start(t);
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/cancel`, t.asPerson("zed", "analyst"), {})).statusCode).toBe(403);
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/cancel`, t.h("viewer"), {})).statusCode).toBe(403);
    const r = await j(t, "POST", `/v1/playbook-runs/${id}/cancel`, t.asPerson("alice", "analyst"), { reason: "wrong host" });
    expect(r.statusCode, r.body).toBe(200);
    const v = r.json();
    expect(v.run.status).toBe("cancelled");
    expect(v.steps.map((x: any) => x.status)).toEqual(["verified", "verified", "not_run"]);
    expect(v.host_contained).toBe(false);
    expect(v.message).toMatch(/Nothing was changed in the Mock EDR/);
    expect(t.ledgerKinds(["playbooks.run_cancelled"])[0]!.data).toMatchObject({ host, reason: "wrong host", steps_not_run: [3], host_contained: false });
    // nothing further runs, and a cancelled run cannot be approved or cancelled again
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, t.asPerson("bob", "approver"), {})).statusCode).toBe(409);
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/cancel`, t.asPerson("alice", "analyst"), {})).statusCode).toBe(409);
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    // any approver may cancel someone else's run
    const second = await start(t);
    expect((await j(t, "POST", `/v1/playbook-runs/${second.id}/cancel`, t.asPerson("bob", "approver"), {})).json().run.status).toBe("cancelled");
  });

  it("a finished run cannot be cancelled, and a host that was already contained stays contained with a rollback on offer", async () => {
    const t = await mk();
    const { id, host } = await start(t, [{ type: "contain" }, { type: "release" }]);
    const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver");
    await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {});
    const mid = (await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, {})).json();
    // contain ran; the release step now waits for two other approvals
    expect(mid.run.status).toBe("awaiting_approval");
    expect(mid.steps.map((x: any) => x.status)).toEqual(["verified", "awaiting_approval"]);
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(true);
    const r = await j(t, "POST", `/v1/playbook-runs/${id}/cancel`, bob, { reason: "stop before release" });
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().steps.map((x: any) => x.status)).toEqual(["verified", "not_run"]);
    expect(r.json().host_contained).toBe(true);
    expect(r.json().message).toMatch(new RegExp(`${host} was already contained in the Mock EDR and stays contained.*rollback`));
    expect(r.json().run.rollback.available).toBe(true);
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(true);
    expect(t.ledgerKinds(["playbooks.run_cancelled"])[0]!.data).toMatchObject({ host_contained: true, steps_not_run: [2] });
    // the rollback is still there to use
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/rollback`, t.asPerson("alice", "analyst"), { reason: "release it" })).statusCode).toBe(200);
    // a succeeded run is not cancelled
    const done = await start(t, [{ type: "enrich", lookup: "hunts" }]);
    const c = await j(t, "POST", `/v1/playbook-runs/${done.id}/cancel`, t.asPerson("alice", "analyst"), {});
    expect(c.statusCode).toBe(409);
    expect(c.json().error.message).toMatch(/already succeeded/);
  });
});

describe("playbooks: demo seed", () => {
  it("adds the Mock EDR demo playbook once and it runs to the approval", async () => {
    const t = await mk();
    const hookFn = (await import("../src/features/playbooks/seed.ts")).default;
    const { guardedDb } = await import("../src/features/sql.ts");
    await hookFn({ db: guardedDb(t.db, "playbooks") });
    await hookFn({ db: guardedDb(t.db, "playbooks") });
    const list = (await j(t, "GET", "/v1/playbooks", t.h("viewer"))).json().playbooks as { id: string; name: string; steps: { type: string }[] }[];
    expect(list.map((p) => p.name)).toEqual(["Contain a host (Sandbox EDR)"]);
    expect(list[0]!.steps.map((x) => x.type)).toEqual(["enrich", "notify", "contain"]);
    const r = await j(t, "POST", `/v1/playbooks/${list[0]!.id}/run`, t.asPerson("alice", "analyst"), { alert_id: addAlert(t, freshHost()), reason: "demo run" });
    expect(r.json().run.status).toBe("awaiting_approval");
  });
});

describe("playbooks: kill switch", () => {
  it("only an admin turns it on or off; the state is readable by a viewer; both directions are in the ledger", async () => {
    const t = await mk();
    const sw = (h: Record<string, string>, on: boolean, reason = "incident 42") => j(t, "POST", "/v1/playbooks/kill-switch", h, { on, reason });
    expect((await j(t, "GET", "/v1/playbooks/kill-switch", t.h("viewer"))).json()).toMatchObject({ on: false, reason: null });
    for (const h of [t.h("viewer"), t.asPerson("alice", "analyst"), t.asPerson("bob", "approver")]) expect((await sw(h, true)).statusCode).toBe(403);
    expect((await sw(t.h("admin"), true, "x")).statusCode).toBe(400);
    const on = await sw(t.h("admin"), true);
    expect(on.statusCode, on.body).toBe(200);
    expect(on.json()).toMatchObject({ on: true, reason: "incident 42", changed: true });
    expect((await j(t, "GET", "/v1/playbooks/kill-switch", t.h("viewer"))).json()).toMatchObject({ on: true, reason: "incident 42" });
    expect((await sw(t.asPerson("bob", "approver"), false)).statusCode).toBe(403);
    expect((await sw(t.h("admin"), false, "all clear")).json()).toMatchObject({ on: false, changed: true });
    expect(t.ledgerKinds(["playbooks.kill_switch_on"]).map((e) => e.data.reason)).toEqual(["incident 42"]);
    expect(t.ledgerKinds(["playbooks.kill_switch_off"]).map((e) => e.data.reason)).toEqual(["all clear"]);
  });

  it("while on: approvals are refused with 423, a waiting run stays waiting, enrich still runs, no call reaches the Mock EDR; off lets it go on", async () => {
    const t = await mk();
    const pb = (await save(t)).json();
    const alice = t.asPerson("alice", "analyst"); const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver");
    const host = freshHost();
    const id = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, host), reason: "contain" })).json().run.id;
    await j(t, "POST", "/v1/playbooks/kill-switch", t.h("admin"), { on: true, reason: "freeze" });
    const refused = await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {});
    expect(refused.statusCode).toBe(423);
    expect(refused.json().error.message).toMatch(/kill switch is on.*freeze/);
    const view = (await j(t, "GET", `/v1/playbook-runs/${id}`, t.h("viewer"))).json();
    expect(view.run.status).toBe("awaiting_approval");
    expect(view.approvals).toEqual([]);
    // enrich and notify still run on a new run, which then waits at contain
    const again = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, freshHost()), reason: "second" })).json();
    expect(again.steps.map((x: any) => x.status)).toEqual(["verified", "verified", "awaiting_approval"]);
    expect((await calls()).filter((c) => c.method === "POST" && c.path.includes(host))).toHaveLength(0);
    // switching off lets the same run go on
    await j(t, "POST", "/v1/playbooks/kill-switch", t.h("admin"), { on: false, reason: "clear" });
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, bob, {})).statusCode).toBe(200);
    expect((await j(t, "POST", `/v1/playbook-runs/${id}/approve`, carol, {})).json().run.status).toBe("succeeded");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(true);
  });

  it("a switch turned on between the two approvals stops the second one; rollback of an existing containment is still allowed", async () => {
    const t = await mk();
    const pb = (await save(t, [{ type: "contain" }])).json();
    const alice = t.asPerson("alice", "analyst"); const bob = t.asPerson("bob", "approver"); const carol = t.asPerson("carol", "approver"); const dave = t.asPerson("dave", "approver");
    const hostA = freshHost(); const hostB = freshHost();
    const a = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, hostA), reason: "Run A" })).json().run.id;
    const b = (await j(t, "POST", `/v1/playbooks/${pb.id}/run`, alice, { alert_id: addAlert(t, hostB), reason: "Run B" })).json().run.id;
    await j(t, "POST", `/v1/playbook-runs/${a}/approve`, bob, {});
    expect((await j(t, "POST", `/v1/playbook-runs/${a}/approve`, carol, {})).json().run.status).toBe("succeeded");
    await j(t, "POST", `/v1/playbook-runs/${b}/approve`, bob, {});
    await j(t, "POST", "/v1/playbooks/kill-switch", t.h("admin"), { on: true, reason: "freeze" });
    expect((await j(t, "POST", `/v1/playbook-runs/${b}/approve`, carol, {})).statusCode).toBe(423);
    expect((await mockGet(`/v1/hosts/${hostB}`)).isolated).toBe(false);
    // rollback of A (isolated before the switch) is still allowed, with its two approvers
    expect((await j(t, "POST", `/v1/playbook-runs/${a}/rollback`, alice, { reason: "release A" })).statusCode).toBe(200);
    expect((await j(t, "POST", `/v1/playbook-runs/${a}/approve`, dave, { scope: "rollback" })).statusCode).toBe(200);
    const rb = await j(t, "POST", `/v1/playbook-runs/${a}/approve`, carol, { scope: "rollback" });
    expect(rb.statusCode, rb.body).toBe(200);
    expect(rb.json().run.status).toBe("rolled_back");
    expect((await mockGet(`/v1/hosts/${hostA}`)).isolated).toBe(false);
    // a waiting run can still be cancelled while the switch is on
    expect((await j(t, "POST", `/v1/playbook-runs/${b}/cancel`, alice, {})).json().run.status).toBe("cancelled");
  });
});

describe("playbooks: with identity active, real sessions and step-up", () => {
  const ORIGIN = "http://localhost:8931";
  interface Sess { person: string; auth: SoftAuthenticator; cookie: string; csrf: string }
  const mkId = async () => {
    const t = await makeFeatureApp(["identity", "alerts", "cases", "playbooks"], { ...hook, rpId: "localhost", rpOrigin: ORIGIN, port: 8931 }, { fetchImpl: okFetch });
    open.push(t);
    return t;
  };
  const sj = (t: T, method: string, url: string, headers: Record<string, string>, body?: unknown) => t.app.inject({ method: method as "GET", url, headers: { ...headers, ...(body !== undefined ? { "content-type": "application/json" } : {}) }, ...(body !== undefined ? { payload: JSON.stringify(body) } : {}) });
  const cookieOf = (res: { headers: Record<string, unknown> }) => String(res.headers["set-cookie"] ?? "").split(";")[0]!;
  const ses = (s: Sess, extra: Record<string, string> = {}) => ({ cookie: s.cookie, origin: ORIGIN, "x-csrf": s.csrf, ...extra });
  async function redeem(t: T, ticket: string, person: string): Promise<Sess> {
    const auth = new SoftAuthenticator();
    const opt = (await sj(t, "POST", "/v1/auth/redeem/options", {}, { ticket })).json();
    const res = await sj(t, "POST", "/v1/auth/redeem", {}, { ticket, challenge_id: opt.challenge_id, attestation: auth.register(opt.options, ORIGIN), label: "soft" });
    expect(res.statusCode, res.body).toBe(200);
    return { person, auth, cookie: cookieOf(res), csrf: res.json().csrf };
  }
  /** A confirmation for one action and target: the x-stepup token. */
  async function confirm(t: T, s: Sess, action: string, target: string): Promise<string> {
    const o = await sj(t, "POST", "/v1/auth/stepup/options", ses(s), { action, target });
    expect(o.statusCode, o.body).toBe(200);
    const v = await sj(t, "POST", "/v1/auth/stepup/verify", ses(s), { challenge_id: o.json().challenge_id, assertion: s.auth.assert(o.json().options, ORIGIN) });
    expect(v.statusCode, v.body).toBe(200);
    return v.json().stepup_token as string;
  }
  async function people(t: T) {
    const made = await sj(t, "POST", "/v1/admin/people", t.h("admin"), { person: "root@soc.example", role: "admin" });
    expect(made.statusCode, made.body).toBe(201);
    const root = await redeem(t, made.json().invite.ticket, "root@soc.example");
    const add = async (person: string, role: string) => {
      const o = await sj(t, "POST", "/v1/auth/stepup/options", ses(root), { action: "admin.people", target: person });
      const v = await sj(t, "POST", "/v1/auth/stepup/verify", ses(root), { challenge_id: o.json().challenge_id, assertion: root.auth.assert(o.json().options, ORIGIN) });
      const r = await sj(t, "POST", "/v1/admin/people", ses(root, { "x-stepup": v.json().stepup_token }), { person, role });
      expect(r.statusCode, r.body).toBe(201);
      return redeem(t, r.json().invite.ticket, person);
    };
    return { root, alice: await add("alice@soc.example", "analyst"), bob: await add("bob@soc.example", "approver"), carol: await add("carol@soc.example", "approver"), vera: await add("vera@soc.example", "viewer") };
  }

  it("an analyst starts a run; two approvers each confirm for this run and host; the Mock EDR isolates it and the read-back passes", async () => {
    const t = await mkId();
    const { alice, bob, carol } = await people(t);
    const pb = (await sj(t, "POST", "/v1/playbooks", t.h("approver"), { name: "id-contain", steps: [{ type: "enrich", lookup: "entity_risk" }, { type: "contain" }] })).json();
    const host = freshHost();
    const started = await sj(t, "POST", `/v1/playbooks/${pb.id}/run`, ses(alice), { alert_id: addAlert(t, host), reason: "Beaconing host" });
    expect(started.statusCode, started.body).toBe(201);
    const id = started.json().run.id as string;
    expect(started.json().run.status).toBe("awaiting_approval");
    // no confirmation: refused, nothing recorded
    const bare = await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, ses(bob), {});
    expect(bare.statusCode).toBe(403);
    expect(bare.json().error.code).toBe("step_up_required");
    // a confirmation bound to a different host is refused, and so is one for another action
    const other = await confirm(t, bob, "automation.contain", `${id}:not-${host}`);
    expect((await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, ses(bob, { "x-stepup": other }), {})).json().error.code).toBe("step_up_required");
    const wrongAction = await confirm(t, bob, "automation.release", `${id}:${host}`);
    expect((await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, ses(bob, { "x-stepup": wrongAction }), {})).statusCode).toBe(403);
    expect((await sj(t, "GET", `/v1/playbook-runs/${id}`, t.h("viewer"))).json().approvals).toEqual([]);
    // a key, even an approver's, cannot approve while people are signed up
    expect((await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, t.h("approver"), {})).json().error.code).toBe("step_up_required");
    // approver one, then approver two, each with their own confirmation for this run and host
    const one = await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, ses(bob, { "x-stepup": await confirm(t, bob, "automation.contain", `${id}:${host}`) }), {});
    expect(one.statusCode, one.body).toBe(200);
    expect(one.json().run.status).toBe("awaiting_approval");
    expect((await mockGet(`/v1/hosts/${host}`)).isolated).toBe(false);
    const two = await sj(t, "POST", `/v1/playbook-runs/${id}/approve`, ses(carol, { "x-stepup": await confirm(t, carol, "automation.contain", `${id}:${host}`) }), {});
    expect(two.statusCode, two.body).toBe(200);
    expect(two.json().run.status).toBe("succeeded");
    expect(two.json().steps[1]).toMatchObject({ status: "verified", verification: { ok: true, expected: "isolated", observed: "isolated" } });
    expect(await mockGet(`/v1/hosts/${host}`)).toMatchObject({ isolated: true, mock: true });
    const given = t.ledgerKinds(["playbooks.approval_given"]);
    expect(given).toHaveLength(2);
    for (const e of given) expect(e.data.step_up).toMatchObject({ credential: "session", stepup_nonce: expect.stringMatching(/^su_/) });
    expect(new Set(given.map((e) => (e.data.step_up as { stepup_nonce: string }).stepup_nonce)).size).toBe(2);
    expect(t.ledgerKinds(["identity.stepup_consumed"]).filter((e) => e.data.action === "automation.contain")).toHaveLength(2);
  });

  it("the kill switch goes on without a confirmation and off only with the admin's own confirmation", async () => {
    const t = await mkId();
    const { root, bob } = await people(t);
    const post = (s: Sess, on: boolean, extra: Record<string, string> = {}) => sj(t, "POST", "/v1/playbooks/kill-switch", ses(s, extra), { on, reason: "incident 7" });
    expect((await post(bob, true)).statusCode).toBe(403);
    expect((await post(root, true)).statusCode).toBe(200);
    expect((await post(root, false)).json().error.code).toBe("step_up_required");
    // a key cannot stand in for the confirmation once people exist
    expect((await sj(t, "POST", "/v1/playbooks/kill-switch", t.h("admin"), { on: false, reason: "incident 7" })).json().error.code).toBe("step_up_required");
    // a confirmation for another target does not do
    const wrong = await confirm(t, root, "admin.people", "*");
    expect((await post(root, false, { "x-stepup": wrong })).statusCode).toBe(403);
    expect((await post(root, false, { "x-stepup": await confirm(t, root, "automation.resume", "kill-switch") })).json()).toMatchObject({ on: false, changed: true });
    expect(t.ledgerKinds(["playbooks.kill_switch_on", "playbooks.kill_switch_off"]).map((e) => e.kind)).toEqual(["playbooks.kill_switch_on", "playbooks.kill_switch_off"]);
  });
});

describe("the Mock EDR itself", () => {
  it("answers the isolate, release and get-state contract, labels every answer as a mock, and refuses a bad host or body", async () => {
    const host = freshHost();
    expect(await mockGet("/v1/health")).toMatchObject({ service: "mock-edr", mock: true });
    expect(await mockGet(`/v1/hosts/${host}`)).toMatchObject({ host, isolated: false, state: "connected", mock: true });
    const post = (p: string, body: object) => fetch(`${edr}${p}`, { method: "POST", body: JSON.stringify(body) });
    const iso = await post(`/v1/hosts/${host}/isolate`, { reason: "r", request_id: "run_x" });
    expect(iso.status).toBe(200);
    expect(await iso.json()).toMatchObject({ host, isolated: true, mock: true });
    expect(await mockGet(`/v1/hosts/${host}`)).toMatchObject({ isolated: true, state: "isolated" });
    expect((await post(`/v1/hosts/${host}/isolate`, { reason: "again", request_id: "run_x" })).status).toBe(200);
    expect(await (await post(`/v1/hosts/${host}/release`, { reason: "r", request_id: "run_x" })).json()).toMatchObject({ isolated: false, mock: true });
    expect(await mockGet(`/v1/hosts/${host}`)).toMatchObject({ isolated: false });
    expect((await post(`/v1/hosts/${host}/isolate`, {})).status).toBe(400);
    expect((await post(`/v1/hosts/bad%20host/isolate`, { reason: "r", request_id: "x" })).status).toBe(400);
    expect((await fetch(`${edr}/v1/nothing`)).status).toBe(404);
  });
});
