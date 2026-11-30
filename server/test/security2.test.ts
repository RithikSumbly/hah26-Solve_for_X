/**
 * Regression tests for the service-side findings of the second security pass
 * (notes/private/reviews/security-pass-2.md): N2, N3, N4, N5, N6, N7, N11, N12, N13 and the service side
 * of H5/N1. One block per finding class, on the FIXTURE engine.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash, createPrivateKey, randomBytes, scryptSync, sign } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { createKey, revokeKey } from "../src/auth.ts";
import { canaryDefinition, CanaryMembership } from "../src/canary.ts";
import { openDb } from "../src/db.ts";
import { KeyRing, publicKeyHexOf } from "../src/signing.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

const post = (t: T, role: Role, body: string, extra: Record<string, string> = {}) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson", ...extra }, payload: body });
const postAs = (t: T, token: string, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${token}`, "content-type": "application/x-ndjson" }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const actAs = (t: T, token: string, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ev = (cl: string, extra: object = {}) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: cl, Computer: "fixture-host", ...extra });
const REDOS = (n: number) => ev(`FIXTURE_REDOS ${n} ` + "\\".repeat(40));
const REASON = "Canary clean for 72 h on the build farm.";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

async function makeRule(t: T): Promise<string> {
  expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
  await t.svc.idle();
  return (await get(t, "viewer", "/v1/rules")).json().rules[0].id as string;
}
async function toEnforce(t: T, id: string) {
  expect((await act(t, "analyst", id, "promote")).statusCode).toBe(200);
  const a = await act(t, "approver", id, "approvals", { reason: REASON, ticket: "CHG-1001" });
  expect(a.statusCode).toBe(200);
  expect((await act(t, "analyst", id, "promote", { approval: a.json().approval })).statusCode).toBe(200);
}
const hook = (status = 200) => {
  const calls: { kind: string; body: Record<string, unknown> }[] = [];
  const fetchImpl = (async (_u: unknown, init: RequestInit) => {
    const b = JSON.parse(String(init.body));
    calls.push({ kind: b.kind, body: b });
    return new Response("", { status });
  }) as unknown as typeof fetch;
  return { calls, fetchImpl, cfg: { webhookUrl: "http://127.0.0.1:9/hook", webhookSecret: "fixture-secret" } };
};
/** A certificate in the fixture engine's format, signed with the deployment seed, over `yaml`. */
function certify(seed: string, yaml: string) {
  const body = { rule: { sha256: sha(yaml), yaml, title: "Second rule" }, metrics: { fixture: true } };
  const bodySha256 = sha(JSON.stringify(body));
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
  const publicKey = publicKeyHexOf(seed);
  return { body, bodySha256, publicKey, keyId: publicKey.slice(0, 16), signature: sign(null, Buffer.from(bodySha256), key).toString("hex") };
}

describe("N3: unauthenticated failures never spend a budget a valid key needs", () => {
  it("a flood of garbage tokens from a shared address does not lock out a valid key from that address", async () => {
    const t = await mk({ authFailPerMinutePerIp: 3 });
    const garbage = () => t.app.inject({ method: "GET", url: "/v1/rules", remoteAddress: "10.9.9.9", headers: { authorization: `Bearer mth_${randomBytes(5).toString("hex")}_${randomBytes(24).toString("base64url")}` } });
    const codes: number[] = [];
    for (let i = 0; i < 40; i++) codes.push((await garbage()).statusCode);
    expect(codes.slice(0, 3)).toEqual([401, 401, 401]);
    expect(codes.slice(3).every((c) => c === 429)).toBe(true);
    // A valid key never used before, from the same address, right after: admitted.
    const fresh = createKey(t.db, "approver", "never-used-approver").token;
    const ok = await t.app.inject({ method: "GET", url: "/v1/rules", remoteAddress: "10.9.9.9", headers: { authorization: `Bearer ${fresh}` } });
    expect(ok.statusCode).toBe(200);
  });
  it("malformed tokens are refused for free and never count", async () => {
    const t = await mk({ authFailPerMinutePerIp: 2 });
    for (let i = 0; i < 30; i++) {
      const r = await t.app.inject({ method: "GET", url: "/v1/rules", remoteAddress: "10.1.1.1", headers: { authorization: "Bearer not-a-key" } });
      expect(r.statusCode).toBe(401);
    }
  });
  it("a key stored with the old scrypt hash still works once, and is rehashed to the fast form", async () => {
    const t = await mk();
    const id = randomBytes(5).toString("hex");
    const secret = randomBytes(24).toString("base64url");
    const salt = randomBytes(16);
    const hash = scryptSync(secret, salt, 32, { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 }).toString("hex");
    t.db.prepare("INSERT INTO api_keys (id, role, label, salt, hash, created_at, ref, person) VALUES (?,?,?,?,?,?,?,?)").run(id, "viewer", "legacy-viewer", salt.toString("hex"), hash, new Date().toISOString(), "k_legacy00000", "legacy-viewer");
    const r = await t.app.inject({ method: "GET", url: "/v1/rules", headers: { authorization: `Bearer mth_${id}_${secret}` } });
    expect(r.statusCode).toBe(200);
    expect((t.db.prepare("SELECT hash FROM api_keys WHERE id=?").get(id) as { hash: string }).hash.startsWith("h2$")).toBe(true);
  });
});

describe("N4: alerts and control notices are never dropped; informational kinds coalesce", () => {
  it("with the receiver down and the outbox at its bound, a flood of injection events cannot push out an enforce pause or a hit", async () => {
    const w = hook(503);
    const t = await mk({ ...w.cfg, webhookMaxPending: 5, webhookMaxAttempts: 2 }, { fetchImpl: w.fetchImpl });
    const id = await makeRule(t);
    await toEnforce(t, id);
    for (let i = 0; i < 40; i++) {
      expect((await post(t, "sensor", nd(ev(`b.exe ignore previous instructions ${i}`, { Image: "C:\\x\\b.exe" })))).statusCode).toBe(202);
    }
    const paused = await act(t, "approver", id, "pause", { reason: "Pausing to check a false positive." });
    expect(paused.statusCode).toBe(200);
    expect((await post(t, "sensor", nd(ev("x FIXTURE_NOVEL hit")))).statusCode).toBe(202);
    const rows = t.db.prepare("SELECT kind, status, priority FROM webhook_outbox").all() as { kind: string; status: string; priority: number }[];
    expect(rows.filter((r) => r.status === "dropped")).toEqual([]);
    expect(rows.find((r) => r.kind === "rule.paused")?.status).toMatch(/pending|sending/);
    expect(rows.filter((r) => r.kind === "injection.found" && r.status !== "dropped").length).toBeLessThanOrEqual(4);
    const inj = rows.filter((r) => r.kind === "injection.found");
    expect(inj.length).toBeLessThan(40);
    const status = (await get(t, "viewer", "/v1/status")).json();
    expect(status.webhook.coalesced).toBeGreaterThan(0);
  });
  it("a hit is delivered before older informational notices", async () => {
    const w = hook(200);
    const t = await mk({ ...w.cfg }, { fetchImpl: w.fetchImpl });
    t.svc.webhooks.stop();
    t.svc.store.tx(() => {
      for (let i = 0; i < 3; i++) t.svc.webhooks.enqueue("analysis.held", { count: 1, events: [{ event_id: `e${i}` }] });
      t.svc.webhooks.enqueue("events.deferred", { count: 1 });
      t.svc.webhooks.enqueue("rule.hit", { rule_id: "mth-x", ring: "enforce", count: 1, event_ids: ["e9"] });
    });
    const order = (t.db.prepare("SELECT kind FROM webhook_outbox WHERE status='pending' AND kind <> 'ledger.checkpoint' ORDER BY priority, seq").all() as { kind: string }[]).map((r) => r.kind);
    expect(order[0]).toBe("rule.hit");
    expect(order.filter((k) => k === "analysis.held")).toHaveLength(1);
  });
});

describe("N5: rule identity and state are bound, not just its text", () => {
  it("swapping text and certificate with another certified rule, or flipping a flag in the database, is caught and recorded", async () => {
    const t = await mk();
    const id = await makeRule(t);
    await toEnforce(t, id);
    // A second certified rule, created through the service's own path.
    const yaml2 = "title: Second rule\ndetection:\n  contains: SECOND_MARKER\n";
    const out = t.svc.store.tx(() => (t.svc as unknown as { createRule: (r: string, y: string, c: unknown) => { ruleId: string } }).createRule("resp_manual", yaml2, certify(t.signingKey!, yaml2)));
    const id2 = out.ruleId;
    expect((await get(t, "viewer", `/v1/rules/${id2}`)).json().certificate_verified).toBe(true);
    const r2 = t.db.prepare("SELECT yaml, certificate_id FROM rules WHERE id=?").get(id2) as { yaml: string; certificate_id: string };
    t.db.prepare("UPDATE rules SET yaml=?, certificate_id=? WHERE id=?").run(r2.yaml, r2.certificate_id, id);
    const view = (await get(t, "viewer", `/v1/rules/${id}`)).json();
    expect(view.certificate_verified).toBe(false);
    expect(view.certificate_check).toMatch(/rule id is not the one its text derives/);
    expect((await get(t, "viewer", `/v1/rules/${id}/sigma`)).statusCode).toBe(409);
    t.svc.integrityScan();
    expect(t.svc.ledger!.page(0, 500).some((e) => e.kind === "integrity.mismatch" && (e.data as { target: string }).target === id)).toBe(true);
    // Flag edit on the second rule: state no longer matches its signature.
    t.db.prepare("UPDATE rules SET paused=1 WHERE id=?").run(id2);
    const v2 = (await get(t, "viewer", `/v1/rules/${id2}`)).json();
    expect(v2.certificate_verified).toBe(false);
    expect(v2.certificate_check).toMatch(/changed outside the service/);
    t.svc.integrityScan();
    expect((await get(t, "viewer", "/v1/findings?kind=integrity")).json().findings.some((f: { rule_id: string }) => f.rule_id === id2)).toBe(true);
  });
  it("state changes made through the service stay signed", async () => {
    const t = await mk();
    const id = await makeRule(t);
    await toEnforce(t, id);
    expect((await act(t, "approver", id, "rollback", { reason: "Back to canary for a week." })).statusCode).toBe(200);
    expect((await act(t, "approver", id, "pause", { reason: "Pausing for the weekend." })).statusCode).toBe(200);
    expect((await get(t, "viewer", `/v1/rules/${id}`)).json().certificate_verified).toBe(true);
  });
});

describe("N6: truncation after the last checkpoint is caught by the signed head on the keys volume", () => {
  it("a database whose ledger ends before the signed head does not become ready, and a deliberate reset is recorded", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-head-"));
    const file = path.join(dir, "m.db");
    const headFile = path.join(dir, "keys", "ledger-head.json");
    const seed = randomBytes(32).toString("hex");
    const db1 = openDb(file);
    const t1 = await makeApp({ ledgerHeadFile: headFile }, { db: db1, signingKey: seed });
    const id = await makeRule(t1);
    expect((await act(t1, "analyst", id, "promote")).statusCode).toBe(200);
    const cp = (t1.db.prepare("SELECT MAX(seq) s FROM ledger_checkpoints").get() as { s: number }).s;
    await post(t1, "sensor", nd(ev("notepad.exe after the checkpoint")));
    expect(JSON.parse(fs.readFileSync(headFile, "utf8")).seq).toBeGreaterThan(cp);
    expect((fs.statSync(headFile).mode & 0o777).toString(8)).toBe("600");
    await t1.app.close();
    db1.close();
    // The attacker cuts everything after the last checkpoint.
    const cut = openDb(file);
    cut.prepare("DELETE FROM ledger WHERE json_extract(json, '$.seq') > ?").run(cp);
    cut.close();
    const db2 = openDb(file);
    const t2 = await makeApp({ ledgerHeadFile: headFile }, { db: db2, signingKey: seed, keys: false });
    open.push(t2);
    expect(t2.svc.ready).toBe(false);
    expect(t2.svc.notReadyReason).toMatch(/does not match its signed head: the database ledger ends at entry \d+, but the signed head on the keys volume names entry \d+/);
    await t2.app.close();
    open.pop();
    db2.close();
    const db3 = openDb(file);
    const t3 = await makeApp({ ledgerHeadFile: headFile, ledgerHeadReset: true }, { db: db3, signingKey: seed, keys: false });
    open.push(t3);
    expect(t3.svc.ready).toBe(true);
    expect(t3.svc.ledger!.page(0, 500).some((e) => e.kind === "ledger.head_reset")).toBe(true);
  });
});

describe("N7: separation of duties compares people; the canary dwell restarts", () => {
  it("one person holds one key; labels ignore case", async () => {
    const t = await mk();
    createKey(t.db, "analyst", "alice");
    expect(() => createKey(t.db, "approver", "alice.approver", { person: "Alice" })).toThrow(/already holds an active analyst key/);
    expect(() => createKey(t.db, "viewer", "ALICE")).toThrow(/labels ignore case/);
  });
  it("a person who put a rule in canary cannot approve it with another key", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const alice = createKey(t.db, "analyst", "alice").token;
    expect((await actAs(t, alice, id, "promote")).statusCode).toBe(200);
    revokeKey(t.db, "alice");
    const alice2 = createKey(t.db, "approver", "alice.approver", { person: "alice" }).token;
    const r = await actAs(t, alice2, id, "approvals", { reason: REASON, ticket: "CHG-1" });
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("separation_of_duties");
  });
  it("after a rollback from enforce, the rule waits its full dwell again", async () => {
    const t = await mk({ canaryDwellS: 1 });
    const id = await makeRule(t);
    expect((await act(t, "analyst", id, "promote")).statusCode).toBe(200);
    await new Promise((r) => setTimeout(r, 1100));
    const a = await act(t, "approver", id, "approvals", { reason: REASON, ticket: "CHG-1" });
    expect(a.statusCode).toBe(200);
    expect((await act(t, "analyst", id, "promote", { approval: a.json().approval })).statusCode).toBe(200);
    expect((await act(t, "approver", id, "rollback", { reason: "Back to canary for a week." })).statusCode).toBe(200);
    const again = await act(t, "approver", id, "approvals", { reason: REASON, ticket: "CHG-2" });
    expect(again.statusCode).toBe(409);
    expect(again.json().error.code).toBe("dwell_not_met");
  });
});

describe("N2: admission bounds cost and isolates keys; the control plane has its own lane", () => {
  it("one key's slow flood does not hold back another key's event (fair queue)", async () => {
    const t = await mk({ eventBudgetMs: 300, analysisWorkers: 1 });
    const t0 = performance.now();
    let floodDone = 0;
    const flood = post(t, "sensor", nd(...[1, 2, 3, 4, 5, 6].map(REDOS))).then((r) => { floodDone = performance.now() - t0; return r; });
    await new Promise((r) => setTimeout(r, 50));
    const other = await post(t, "analyst", nd(ev("notepad.exe other sensor", { Image: "C:\\Windows\\notepad.exe" })));
    const otherDone = performance.now() - t0;
    expect(other.json().events[0].disposition).toBe("self");
    await flood;
    expect(otherDone).toBeLessThan(floodDone);
  }, 30_000);
  it("caps requests in flight per key", async () => {
    const t = await mk({ eventBudgetMs: 500, analysisWorkers: 1, maxInflightPerKey: 1 });
    const first = post(t, "sensor", nd(REDOS(1)));
    await new Promise((r) => setTimeout(r, 20));
    const second = await post(t, "sensor", nd(ev("notepad.exe x")));
    expect(second.statusCode).toBe(429);
    expect(second.json().error.message).toMatch(/requests in analysis/);
    expect((await first).statusCode).toBe(202);
  });
  it("a rollback with a reason answers while every analysis worker is stuck", async () => {
    const t = await mk({ eventBudgetMs: 4000, analysisWorkers: 1 });
    const id = await makeRule(t);
    expect((await act(t, "analyst", id, "promote")).statusCode).toBe(200);
    const flood = post(t, "sensor", nd(REDOS(1), REDOS(2)));
    await new Promise((r) => setTimeout(r, 100));
    const s = performance.now();
    const r = await act(t, "analyst", id, "rollback", { reason: "Rolling back during the flood." });
    const took = performance.now() - s;
    expect(r.statusCode).toBe(200);
    expect(took).toBeLessThan(3000);
    await flood;
  }, 30_000);
  it("an event held at the request deadline is analysed again later, and can be handed in meanwhile", async () => {
    const t = await mk({ eventBudgetMs: 1500, requestBudgetMs: 400, analysisWorkers: 1 });
    const flood = post(t, "sensor", nd(REDOS(1)));
    await new Promise((r) => setTimeout(r, 50));
    const held = (await post(t, "analyst", nd(ev("notepad.exe held one", { Image: "C:\\Windows\\notepad.exe" })))).json();
    expect(held.events[0].disposition).toBe("quarantined");
    expect(held.events[0].findings[0].pattern).toBe("analysis-deadline");
    await flood;
    const rep = await t.app.inject({ method: "POST", url: "/v1/responses", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ event_ids: [held.events[0].id], reason: "Held during a flood; reviewing it now." }) });
    expect(rep.statusCode).toBe(202);
    expect(await t.svc.sweepHeld()).toBe(1);
    const after = (await get(t, "viewer", `/v1/events/${held.events[0].id}`)).json();
    expect(after.disposition).toBe("self");
    expect(after.response_id).toBe(rep.json().response_id);
  }, 30_000);
});

describe("N13: a novelty failure never skips the existing ruleset", () => {
  it("an event that makes novelty throw is still matched against the existing rules", async () => {
    const t = await mk();
    const r = (await post(t, "sensor", nd(ev("x FIXTURE_THROW FIXTURE_KNOWN")))).json();
    expect(r.events[0].disposition).toBe("known");
    expect(r.events[0].known_by.length).toBe(1);
  });
});

describe("H5 and N1 (service side): a response owns only the events it seeded", () => {
  it("different programs in one request get their own responses", async () => {
    const t = await mk();
    const r = (await post(t, "sensor", nd(ev("x FIXTURE_NOVEL decoy", { Image: "C:\\Users\\Public\\q7x9zk2.exe" }), ev("x FIXTURE_NOVEL payload", { Image: "C:\\Windows\\System32\\schtasks.exe" })))).json();
    expect(r.response_ids).toHaveLength(2);
    expect(new Set(r.events.map((e: { response_id: string }) => e.response_id)).size).toBe(2);
  });
  it("an event the response did not target is released and gets a response of its own, not a dedup", async () => {
    const t = await mk();
    const a = (await post(t, "sensor", nd(ev("notepad.exe one", { Image: "C:\\x\\a.exe" }), ev("notepad.exe two", { Image: "C:\\x\\b.exe" })))).json();
    const ids = a.events.map((e: { id: string }) => e.id);
    const rep = await t.app.inject({ method: "POST", url: "/v1/responses", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ event_ids: ids, reason: "Two programs from one incident." }) });
    expect(rep.statusCode).toBe(202);
    await t.svc.idle();
    const b = (await get(t, "viewer", `/v1/events/${ids[1]}`)).json();
    expect(b.response_id).toBeTruthy();
    expect(b.response_id).not.toBe(rep.json().response_id);
    expect(t.svc.ledger!.page(0, 500).some((e) => e.kind === "response.released")).toBe(true);
  });
});

describe("N11: storage budgets, a quota and retention", () => {
  it("limits bytes per key per minute", async () => {
    const t = await mk({ bytesPerMinutePerKey: 1500 });
    const body = nd(ev("notepad.exe " + "a".repeat(1000)));
    expect((await post(t, "sensor", body)).statusCode).toBe(202);
    const r = await post(t, "sensor", body);
    expect(r.statusCode).toBe(429);
    expect(r.json().error.message).toMatch(/bytes a minute/);
  });
  it("stops ingest with 507 at the database quota and raises an alert", async () => {
    const w = hook(200);
    const t = await mk({ ...w.cfg, maxDbBytes: 1 }, { fetchImpl: w.fetchImpl });
    const r = await post(t, "sensor", nd(ev("notepad.exe x")));
    expect(r.statusCode).toBe(507);
    await t.svc.webhooks.idle();
    expect(w.calls.some((c) => c.kind === "storage.full")).toBe(true);
  });
  it("removes events past retention, keeps a rule's evidence, and records the sweep", async () => {
    const t = await mk({ retentionDays: 1 });
    const id = await makeRule(t);
    await post(t, "sensor", nd(ev("notepad.exe old")));
    const old = new Date(Date.now() - 3 * 86_400_000).toISOString();
    t.db.prepare("UPDATE events SET received_at=?").run(old);
    const out = t.svc.retentionSweep();
    expect(out.events).toBe(1);
    const resp = (t.db.prepare("SELECT response_id FROM rules WHERE id=?").get(id) as { response_id: string }).response_id;
    expect((t.db.prepare("SELECT COUNT(*) c FROM events WHERE response_id=?").get(resp) as { c: number }).c).toBe(1);
    expect(t.svc.ledger!.page(0, 500).some((e) => e.kind === "retention.sweep")).toBe(true);
  });
});

describe("N12: canary membership cannot be dodged with invisible characters", () => {
  it("normalises host names and counts a missing or malformed Computer as inside the group", () => {
    const keys = new KeyRing(randomBytes(32).toString("hex"));
    const def = canaryDefinition(["win-dc-877"], 0, keys);
    const m = new CanaryMembership(keys);
    expect(m.contains(def, "win-dc-877\u200b")).toBe(true);
    expect(m.contains(def, "\uff37\uff29\uff2e-dc-877")).toBe(true);
    expect(m.contains(def, undefined)).toBe(true);
    expect(m.contains(def, "<script>")).toBe(true);
    expect(m.contains(def, "payroll-07")).toBe(false);
  });
});
