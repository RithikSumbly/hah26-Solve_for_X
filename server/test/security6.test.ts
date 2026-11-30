/**
 * Regression tests for the fixes of security pass 5 (notes/private/reviews/server-security-fixes-6.md): the
 * sandboxed evaluation workers (F2), rule-state reconciliation against the in-memory floor and the
 * fail-closed ledger (F1), key rows, canary health, quarantine recovery and the legacy window. On the FIXTURE engine.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash, createHmac, createPrivateKey, randomBytes, sign } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bindHosts, createApiKey, createKey, registerKeySealer, revokeKey } from "../src/auth.ts";
import { openDb } from "../src/db.ts";
import { resultDigest } from "../src/retrohunt.ts";
import { keyIdOf, publicKeyHexOf } from "../src/signing.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const dirs: string[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => {
  vi.restoreAllMocks();
  while (open.length) await open.pop()!.app.close();
  while (dirs.length) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});
const post = (t: T, role: Role, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson" }, payload: body });
const postAs = (t: T, key: string, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${key}`, "content-type": "application/x-ndjson" }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const REASON = "Canary clean for 72 h on the build farm.";
const row = (t: T, id: string) => t.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as Record<string, unknown> & { ring: string; paused: number; integrity: string; state_version: number };
const maxRow = (t: T) => (t.db.prepare("SELECT MAX(seq) m FROM ledger").get() as { m: number }).m;

async function makeRule(t: T): Promise<string> {
  expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
  await t.svc.idle();
  return (await get(t, "viewer", "/v1/rules")).json().rules[0].id as string;
}
async function toCanary(t: T): Promise<string> {
  const id = await makeRule(t);
  expect((await act(t, "analyst", id, "promote")).statusCode).toBe(200);
  return id;
}
const issue = (t: T, id: string, ticket = "CHG-1001") => act(t, "approver", id, "approvals", { reason: REASON, ticket });
/** What a database writer does: put an older copy of the rule row back. */
function restoreRow(t: T, old: Record<string, unknown>): void {
  const cols = Object.keys(old).filter((k) => k !== "id");
  t.db.prepare(`UPDATE rules SET ${cols.map((c) => `${c}=?`).join(", ")} WHERE id=?`).run(...(cols.map((c) => old[c]) as never[]), old.id as string);
}

describe("F2: evaluation workers cannot read the key file, the root material or the database", () => {
  it("code inside a response worker: read, write, sqlite, spawn and thread are all refused, and its environment is empty", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-f2-"));
    dirs.push(dir);
    const keyFile = path.join(dir, "signing.key");
    const dbFile = path.join(dir, "mithridate.db");
    fs.writeFileSync(keyFile, "00".repeat(32) + "\n", { mode: 0o600 });
    openDb(dbFile).close();
    const t = await mk({ signingKeyFile: keyFile, dbPath: dbFile }, { db: openDb(dbFile) });
    const r = await post(t, "sensor", nd({ ...FIXTURE_NOVEL_EVENT, CommandLine: `cmd.exe /c FIXTURE_NOVEL FIXTURE_PROBE=${keyFile}|${dbFile}` }));
    expect(r.statusCode).toBe(202);
    await t.svc.idle(30_000);
    const row = t.db.prepare("SELECT json FROM response_events WHERE type='trace' AND json_extract(json,'$.stage')='probe'").get() as { json: string } | undefined;
    expect(row, "the probe ran in the worker").toBeTruthy();
    const res = JSON.parse(JSON.parse(row!.json).message) as Record<string, string>;
    expect(res).toMatchObject({ read_key: "ERR_ACCESS_DENIED", read_dir: "ERR_ACCESS_DENIED", write: "ERR_ACCESS_DENIED", spawn: "ERR_ACCESS_DENIED", thread: "ERR_ACCESS_DENIED", env: "empty" });
    expect(res.sqlite).not.toBe("allowed");
  }, 60_000);

  it("a corpus or rules directory that would expose the key file stops the pools from starting (fail closed)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-f2b-"));
    dirs.push(dir);
    const keyFile = path.join(dir, "signing.key");
    fs.writeFileSync(keyFile, "00".repeat(32) + "\n", { mode: 0o600 });
    for (const f of ["benign.train.jsonl", "benign.holdout.jsonl"]) fs.writeFileSync(path.join(dir, f), "");
    const t = await mk({ signingKeyFile: keyFile }, { source: { kind: "files", corpusDir: dir, rulesDir: dir } });
    expect(t.svc.ready).toBe(false);
    expect(t.svc.rawNotReadyReason).toMatch(/sandbox/i);
  }, 30_000);
});

describe("F1: a rule's state must agree with the ledger AND with the map sealState maintains", () => {
  it("restore an older signed row and delete the newer rule.state rows: the rule is held, stays held after checkChain, and cannot be re-sealed", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const v0 = row(t, id);
    const mark = maxRow(t);
    expect((await act(t, "analyst", id, "pause")).statusCode).toBe(200);
    expect(row(t, id).paused).toBe(1);
    // The database writer: old row back, every ledger row written since deleted.
    restoreRow(t, v0);
    t.db.prepare("DELETE FROM ledger WHERE seq > ?").run(mark);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
    t.svc.integrityScan();
    expect(row(t, id).integrity).toBe("mismatch");
    const pin = await act(t, "analyst", id, "pin");
    expect(pin.statusCode).toBe(409);
    expect(["certificate_invalid", "ledger_broken"]).toContain(pin.json().error.code);
    await t.svc.checkChain();
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
  }, 30_000);

  it("restore an older signed row and insert a copy of the old rule.state row (nothing deleted): the rule is held", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const v0 = row(t, id);
    const old = t.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json,'$.kind')='rule.state' AND json_extract(json,'$.data.target')=? ORDER BY seq DESC LIMIT 1").get(id) as { json: string; sig: string };
    expect((await act(t, "analyst", id, "pause")).statusCode).toBe(200);
    restoreRow(t, v0);
    t.db.prepare("INSERT INTO ledger (json, sig) VALUES (?,?)").run(old.json, old.sig);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
    t.svc.integrityScan();
    expect(row(t, id).integrity).toBe("mismatch");
    const pin = await act(t, "analyst", id, "pin");
    expect(pin.statusCode).toBe(409);
    await t.svc.checkChain();
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
    expect(row(t, id).integrity).toBe("mismatch");
  }, 30_000);

  it("a withdrawn approval stays withdrawn when its row is flipped back and its approval.revoked entry is deleted", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect(a.statusCode).toBe(200);
    expect((await act(t, "analyst", id, "pause", { reason: "Pausing to review the canary hits." })).statusCode).toBe(200);
    expect((await act(t, "analyst", id, "pause", { paused: false })).statusCode).toBe(200);
    t.db.prepare("UPDATE approvals SET status='issued', revoked_at=NULL, revoked_reason=NULL").run();
    t.db.prepare("DELETE FROM ledger WHERE json_extract(json,'$.kind')='approval.revoked'").run();
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(409);
    expect(["approval_revoked", "ledger_broken"]).toContain(r.json().error.code);
    expect(row(t, id).ring).toBe("canary");
  }, 30_000);

  it("a withdrawn approval stays withdrawn even before any chain check, when only the revocation entry is deleted", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect((await act(t, "analyst", id, "pause", { reason: "Pausing to review the canary hits." })).statusCode).toBe(200);
    expect((await act(t, "analyst", id, "pause", { paused: false })).statusCode).toBe(200);
    t.db.prepare("UPDATE approvals SET status='issued', revoked_at=NULL, revoked_reason=NULL").run();
    t.db.prepare("DELETE FROM ledger WHERE json_extract(json,'$.kind')='approval.revoked'").run();
    expect(((t.svc as unknown as { chainProblem: unknown }).chainProblem)).toBeNull();
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.json().error.code).toBe("approval_revoked");
  }, 30_000);
});

describe("F1: after a break, or a signed head that disagrees, nothing transitions until an operator recovers", () => {
  async function broken(t: T): Promise<{ id: string; firstBad: number; token: object }> {
    const id = await toCanary(t);
    const token = (await issue(t, id)).json().approval as object;
    // A middle entry removed: the chain no longer links.
    const victim = t.db.prepare("SELECT seq FROM ledger WHERE json_extract(json,'$.kind')='events.ingest' LIMIT 1").get() as { seq: number };
    t.db.prepare("DELETE FROM ledger WHERE seq=?").run(victim.seq);
    const v = await t.svc.checkChain();
    expect(v!.ok).toBe(false);
    return { id, firstBad: v!.first_bad, token };
  }
  const refused = (r: { statusCode: number; json: () => { error?: { code: string } } }) => {
    expect(r.statusCode).toBe(409);
    expect(r.json().error?.code).toBe("ledger_broken");
  };

  it("pause, resume, pin, rollback, restore, promote and approvals are all refused with ledger_broken", async () => {
    const t = await mk();
    const { id, token } = await broken(t);
    refused(await act(t, "analyst", id, "pause", { reason: "Pausing to review the canary hits." }));
    refused(await act(t, "analyst", id, "pin"));
    refused(await act(t, "analyst", id, "rollback", { reason: "Rolling back for the test run." }));
    refused(await act(t, "approver", id, "restore", { reason: "Restoring after the test run." }));
    refused(await act(t, "analyst", id, "promote"));
    refused(await issue(t, id));
    refused(await act(t, "analyst", id, "promote", { approval: token }));
    expect(row(t, id).ring).toBe("canary");
    expect(row(t, id).paused).toBe(0);
  }, 30_000);

  it("a transition that was already inside cas when the break was found is refused too (the check is in the transaction)", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const svc = t.svc as unknown as { chainProblem: unknown; retro: { gate: (r: unknown) => Promise<unknown> } };
    vi.spyOn(svc.retro, "gate").mockImplementation(async () => {
      svc.chainProblem = { reason: "test break", first_bad: 3, checked_at: new Date().toISOString() };
      return { ok: true, record: {} };
    });
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("ledger_broken");
    expect(row(t, id).ring).toBe("shadow");
  }, 30_000);

  it("the operator's documented recovery (accept the break at the entry named) releases it, recorded in the ledger", async () => {
    const t = await mk();
    const { id, firstBad } = await broken(t);
    refused(await act(t, "analyst", id, "pin"));
    (t.cfg as { ledgerBreakAccept: number }).ledgerBreakAccept = firstBad;
    const v = await t.svc.checkChain();
    expect(v!.ok).toBe(true);
    expect((await act(t, "analyst", id, "pin")).statusCode).toBe(200);
    expect((await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries.some((e: { kind: string }) => e.kind === "ledger.break_accepted")).toBe(true);
  }, 30_000);

  it("a break found by the timer holds the rules the broken tail names at once (no wait for the five-minute scan)", async () => {
    const t = await mk();
    const id = await toCanary(t);
    t.db.exec("UPDATE rules SET canary_by='mallory'");
    // Edited row: not yet scanned. Then the chain breaks. The chain check re-checks every rule.
    const victim = t.db.prepare("SELECT seq FROM ledger WHERE json_extract(json,'$.kind')='events.ingest' LIMIT 1").get() as { seq: number };
    t.db.prepare("DELETE FROM ledger WHERE seq=?").run(victim.seq);
    await t.svc.checkChain();
    expect(row(t, id).integrity).toBe("mismatch");
  }, 30_000);
});

const reqAs = (t: T, token: string, url = "/v1/whoami") => t.app.inject({ method: "GET", url, headers: { authorization: `Bearer ${token}` } });
const ev = (cl: string, extra: object = {}) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: cl, Computer: "fixture-host", ...extra });

describe("F3: key rows are sealed, and a revocation the service saw cannot be undone", () => {
  it("revoke, let the service see it, then a raw un-revoke: the key still gets 401, and the ledger holds key.revoked", async () => {
    const t = await mk();
    expect((await reqAs(t, t.keys.approver)).statusCode).toBe(200);
    expect(revokeKey(t.db, "fixture-approver")).toBe(1);
    expect((await reqAs(t, t.keys.approver)).statusCode).toBe(401);
    t.svc.observeKeys();
    t.db.prepare("UPDATE api_keys SET revoked_at=NULL WHERE label='fixture-approver'").run();
    expect((await reqAs(t, t.keys.approver)).statusCode).toBe(401);
    const kinds = (await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries.map((e: { kind: string }) => e.kind);
    expect(kinds).toContain("key.revoked");
    expect(kinds).toContain("key.created");
  }, 30_000);

  it("a revocation seen before a restart is still in force after it (read back from the ledger)", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-f3-"));
    dirs.push(dir);
    const file = path.join(dir, "m.db");
    const t1 = await makeApp({ dbPath: file, signingKeyFile: path.join(dir, "k") }, { db: openDb(file), signingKey: "ab".repeat(32) });
    const tok = t1.keys.approver;
    revokeKey(t1.db, "fixture-approver");
    t1.svc.observeKeys();
    await t1.app.close();
    const db2 = openDb(file);
    db2.prepare("UPDATE api_keys SET revoked_at=NULL WHERE label='fixture-approver'").run();
    const t2 = await makeApp({ dbPath: file, signingKeyFile: path.join(dir, "k") }, { db: db2, signingKey: "ab".repeat(32), keys: false });
    open.push(t2);
    expect((await reqAs(t2, tok)).statusCode).toBe(401);
  }, 30_000);

  it("a raw INSERT of an approver row (the writer chooses the salt) is refused, as is a role edited up to admin", async () => {
    const t = await mk();
    const id = randomBytes(5).toString("hex");
    const secret = randomBytes(24).toString("base64url");
    const salt = randomBytes(16);
    t.db.prepare("INSERT INTO api_keys (id, role, label, salt, hash, created_at, ref, person) VALUES (?,?,?,?,?,?,?,?)").run(
      id, "approver", "mallory", salt.toString("hex"), "h2$" + createHmac("sha256", salt).update(secret, "utf8").digest("hex"), new Date().toISOString(), "k_mallory000", "mallory",
    );
    expect((await reqAs(t, `mth_${id}_${secret}`)).statusCode).toBe(401);
    t.db.prepare("UPDATE api_keys SET role='admin' WHERE label='fixture-analyst'").run();
    expect((await reqAs(t, t.keys.analyst)).statusCode).toBe(401);
    // Unedited sealed keys still work.
    expect((await reqAs(t, t.keys.admin)).statusCode).toBe(200);
  }, 30_000);

  it("an approval's issuing key is checked on the row at use: a key whose seal no longer verifies cannot carry a token", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect(a.statusCode).toBe(200);
    t.db.prepare("UPDATE api_keys SET label='fixture-approver-x' WHERE label='fixture-approver'").run();
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("approver_key_inactive");
  }, 30_000);

  it("a privileged key cannot be created where no signing key is available", () => {
    const db = openDb(":memory:");
    expect(() => createKey(db, "approver", "x")).toThrow(/sealed with the signing key/);
    expect(() => createKey(db, "admin", "y")).toThrow(/sealed with the signing key/);
    expect(() => createKey(db, "analyst", "z")).not.toThrow();
    registerKeySealer(db, () => "00".repeat(32));
    expect(() => createKey(db, "approver", "x")).not.toThrow();
  });
});

describe("F10: a person identity is plain, so a look-alike cannot make a second person", () => {
  it("a Cyrillic look-alike of an active person is refused, and so are case and spacing variants", () => {
    const db = openDb(":memory:");
    registerKeySealer(db, () => "00".repeat(32));
    createKey(db, "approver", "alice");
    expect(() => createKey(db, "approver", "x1", { person: "\u0430lice" })).toThrow(/person identity/);
    expect(() => createKey(db, "approver", "x2", { person: "ALICE " })).toThrow(/already holds/);
    expect(() => createKey(db, "approver", "bob", { person: "bob" })).not.toThrow();
  });
});

describe("F8: shadow sources are active sensor keys only", () => {
  it("an analyst key and a revoked sensor key do not count as sources", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 0 });
    const id = await makeRule(t);
    const b = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, b, nd(ev("notepad.exe a", { Computer: "ws-1" }), ev("notepad.exe b", { Computer: "ws-2" }), ev("notepad.exe c", { Computer: "ws-3" })));
    await postAs(t, t.keys.analyst, nd(ev("notepad.exe d", { Computer: "ws-4" }), ev("notepad.exe e", { Computer: "ws-5" })));
    const e1 = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(e1.record).toMatchObject({ distinct_sources: 1 });
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("shadow_evidence");
    const c = createApiKey(t.db, "sensor", "fixture-sensor-c");
    await postAs(t, c, nd(ev("notepad.exe f", { Computer: "ws-6" })));
    expect(t.svc.shadowEvidence(t.svc.getRule(id)).ok).toBe(true);
    revokeKey(t.db, "fixture-sensor-b");
    const e2 = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(e2.ok).toBe(false);
    expect(e2.record).toMatchObject({ distinct_sources: 1 });
  }, 30_000);

  it("the seed host is excluded under the service's own normalisation (a zero-width character does not hide it)", async () => {
    const t = await mk({ shadowMinEvents: 1, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinSources: 1 });
    const id = await makeRule(t);
    const b = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, b, nd(ev("notepad.exe z", { Computer: "FIXTURE\u200b-HOST" })));
    expect(t.svc.shadowEvidence(t.svc.getRule(id)).record).toMatchObject({ distinct_events: 0 });
  }, 30_000);
});

describe("F11: the retrohunt gate reads an authentic ledger entry", () => {
  it("a result row edited to clear its hits, with the entry's hash rewritten to match (no key), is refused as unverified", async () => {
    const t = await mk();
    const id = await makeRule(t);
    // Normal activity the rule matches: the honest run blocks promotion.
    const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
    for (let i = 0; i < 3; i++) {
      const json = JSON.stringify({ id: `self-${i}`, UtcTime: "2026-01-02 00:00:00.000", Computer: "ws-0001", Image: "C:\\Windows\\notepad.exe", CommandLine: `notepad.exe FIXTURE_NOVEL normal ${i}` });
      const r = ins.run(`self-${i}`, new Date(Date.parse("2026-01-02T00:00:00Z") + i * 1000).toISOString(), "k_x", `sigself${i}`, json, "self", null, "[]", "[]", null, "[]", "test", json.length, 1);
      t.svc.retro.index.add(Number(r.lastInsertRowid), JSON.parse(json));
    }
    const run = (await act(t, "analyst", id, "retrohunt", { wait: true })).json().retrohunt;
    expect(run.status).toBe("complete");
    expect((await act(t, "analyst", id, "promote")).json().error.code).toBe("retrohunt_self_hits");
    // The database writer: clear the hits in the row, recompute the digest, rewrite the entry to carry it.
    const runId = t.svc.retro.latest(id, "complete")!.id;
    t.db.prepare("UPDATE retrohunts SET hits_self_outside_seed=0, hits_self=0, hits_total=0 WHERE id=?").run(runId);
    const r = t.db.prepare("SELECT * FROM retrohunts WHERE id=?").get(runId) as never;
    const cov = (JSON.parse((r as { detail: string }).detail) as { coverage?: never }).coverage;
    const digest = resultDigest(r, cov);
    t.db.prepare("UPDATE retrohunts SET result_sha256=? WHERE id=?").run(digest, runId);
    const led = t.db.prepare("SELECT seq, json FROM ledger WHERE json_extract(json,'$.kind')='retrohunt.complete' ORDER BY seq DESC LIMIT 1").get() as { seq: number; json: string };
    const e = JSON.parse(led.json);
    e.data.result_sha256 = digest;
    t.db.prepare("UPDATE ledger SET json=? WHERE seq=?").run(JSON.stringify(e), led.seq);
    const p = await act(t, "analyst", id, "promote");
    expect(p.statusCode).toBe(409);
    expect(p.json().error.code).toBe("retrohunt_unverified");
  }, 30_000);
});

describe("F4 and F5: canary evidence comes from sensors registered for the canary hosts", () => {
  const evs = (n: number, host: string, tag: string) => nd(...Array.from({ length: n }, (_, i) => ev(`notepad.exe ${tag}${i}`, { Computer: host })));

  it("one sensor key, however many events it sends for a canary host, is one witness: 409 canary_traffic_not_met", async () => {
    const t = await mk({ canaryMinEvents: 3 }); // canaryMinSensors defaults to 2
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]);
    const id = await toCanary(t);
    await post(t, "sensor", evs(20, "fixture-host", "a"));
    const r = await issue(t, id);
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("canary_traffic_not_met");
    expect(r.json().error.message).toMatch(/1 distinct registered sensor/);
  }, 30_000);

  it("a key that is registered for no canary host (the reviewer's probe D1) counts for nothing, even with 20 events naming one", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1 });
    const id = await toCanary(t);
    const fresh = createApiKey(t.db, "sensor", "fixture-sensor-x");
    await postAs(t, fresh, evs(20, "fixture-host", "b"));
    const r = await issue(t, id);
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("canary_traffic_not_met");
    expect(r.json().error.message).toMatch(/Only 0 event/);
  }, 30_000);

  it("a registered key naming a host it is not registered for does not count for that host", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1 });
    bindHosts(t.db, "fixture-sensor", ["some-other-host"]);
    const id = await toCanary(t);
    await post(t, "sensor", evs(20, "fixture-host", "c"));
    expect((await issue(t, id)).json().error.code).toBe("canary_traffic_not_met");
  }, 30_000);

  it("two registered sensors on two canary hosts approve; when one goes silent past the window it is canary_sensor_silent", async () => {
    const t = await mk({ canaryMinEvents: 4, canarySensorSilenceS: 60, canaryHosts: ["fixture-host", "fixture-host-2"] });
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]);
    const b = createKey(t.db, "sensor", "fixture-sensor-b", { hosts: ["fixture-host-2"] });
    const id = await toCanary(t);
    await post(t, "sensor", evs(2, "fixture-host", "d"));
    await postAs(t, b.token, evs(2, "fixture-host-2", "e"));
    t.db.prepare("UPDATE sensor_beats SET minute='2020-01-01T00:00' WHERE key_ref=?").run(b.ref);
    const silent = await issue(t, id);
    expect(silent.statusCode).toBe(409);
    expect(silent.json().error.code).toBe("canary_sensor_silent");
    await postAs(t, b.token, evs(1, "fixture-host-2", "f"));
    t.db.prepare("INSERT OR IGNORE INTO sensor_beats (key_ref, minute) VALUES (?,?)").run(b.ref, new Date().toISOString().slice(0, 16)); // the sensor's next heartbeat
    const ok = await issue(t, id);
    expect(ok.statusCode).toBe(200);
    const issued = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries.find((e: { kind: string }) => e.kind === "approval.issued");
    expect(issued.data.canary_exposure).toMatchObject({ events: 5, sensors: 2, registered_sensors: 2, min_sensors: 2 });
  }, 30_000);

  it("a registered sensor that never reported anything but is registered for a canary host and silent still blocks (a silent host is not invisible)", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1, canarySensorSilenceS: 60, canaryHosts: ["fixture-host", "fixture-host-2"] });
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]);
    const b = createKey(t.db, "sensor", "fixture-sensor-b", { hosts: ["fixture-host-2"] });
    const id = await toCanary(t);
    await post(t, "sensor", evs(3, "fixture-host", "g"));
    t.db.prepare("DELETE FROM sensor_beats WHERE key_ref=?").run(b.ref);
    const r = await issue(t, id);
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("canary_sensor_silent");
  }, 30_000);

  it("F5: another key writing 5,100 events under names that sort first cannot zero the count", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1 });
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]);
    const id = await toCanary(t);
    await post(t, "sensor", evs(3, "fixture-host", "h"));
    const other = createKey(t.db, "sensor", "fixture-flooder", { hosts: ["other-host"] });
    const ins = t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?)");
    t.db.exec("BEGIN");
    for (let i = 0; i < 5100; i++) ins.run(`fl-${i}`, new Date().toISOString(), other.ref, `fsig${i}`, JSON.stringify({ id: `fl-${i}`, Computer: `a${String(i).padStart(5, "0")}`, CommandLine: "x" }), "self", "t", 10, 1);
    t.db.exec("COMMIT");
    const r = await issue(t, id);
    expect(r.statusCode).toBe(200);
    const issued = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries.find((e: { kind: string }) => e.kind === "approval.issued");
    expect(issued.data.canary_exposure.events).toBe(3);
  }, 60_000);
});

describe("F6: quarantine is outside the signed state, and two approvers lift it", () => {
  const TAMPER = "UPDATE rules SET canary_by='mallory' WHERE id=?";
  const quarantined = async (t: T, ring: "shadow" | "canary") => {
    const id = ring === "canary" ? await toCanary(t) : await makeRule(t);
    t.db.prepare(TAMPER).run(id);
    expect((await act(t, "analyst", id, "pause", ring === "canary" ? { reason: "Pausing to review the canary hits." } : {})).statusCode).toBe(200);
    return id;
  };
  const second = (t: T) => createApiKey(t.db, "approver", "fixture-approver-2");
  const reattest = (t: T, token: string, id: string, reason = "Checked the row against the ledger and the backup; the edit was mine.") =>
    t.app.inject({ method: "POST", url: `/v1/rules/${id}/reattest`, headers: { authorization: `Bearer ${token}`, "content-type": "application/json" }, payload: JSON.stringify({ reason }) });

  it("probe E: after the edit is reverted the rule verifies again but stays held (it does not run), and resume and retire say quarantined", async () => {
    const t = await mk();
    const id = await quarantined(t, "shadow");
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
    t.db.prepare("UPDATE rules SET canary_by=NULL WHERE id=?").run(id);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    const spy = vi.spyOn(t.svc.analysis!, "setRules");
    t.svc.refreshRules();
    expect((spy.mock.calls.at(-1)![1] as { id: string }[]).map((x) => x.id)).not.toContain(id);
    for (const [action, body] of [["pause", { paused: false }], ["rollback", {}], ["promote", {}], ["pin", {}]] as const) {
      const r = await act(t, "analyst", id, action, body);
      expect(r.statusCode, action).toBe(409);
      expect(r.json().error.code, action).toBe("quarantined");
    }
    expect((await get(t, "viewer", `/v1/rules/${id}`)).json()).toMatchObject({ paused: true, quarantine: { reason: expect.any(String) } });
  }, 30_000);

  it("two approvers, different people, lift it: the first call attests, a repeat by the same person is refused, the second restores and records why", async () => {
    const t = await mk();
    const id = await quarantined(t, "shadow");
    t.db.prepare("UPDATE rules SET canary_by=NULL WHERE id=?").run(id);
    expect((await act(t, "analyst", id, "reattest", { reason: "Checked the row against the ledger." })).statusCode).toBe(403);
    const a = await reattest(t, t.keys.approver, id);
    expect(a.statusCode).toBe(200);
    expect(a.json().reattestation).toMatchObject({ restored: false, needs: 1 });
    expect(row(t, id)).toMatchObject({ paused: 0 });
    expect((await reattest(t, t.keys.approver, id)).statusCode).toBe(409);
    const b = await reattest(t, second(t), id, "Second look: the row matches the backup and the ledger.");
    expect(b.statusCode).toBe(200);
    expect(b.json().reattestation).toMatchObject({ restored: true, needs: 0 });
    const after = row(t, id) as ReturnType<typeof row> & { quarantined_at: string | null };
    expect(after.quarantined_at).toBeNull();
    expect(after.paused).toBe(1);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    const entries = (await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries as { kind: string; data: Record<string, unknown> }[];
    expect(entries.filter((e) => e.kind === "rule.reattest")).toHaveLength(2);
    const done = entries.find((e) => e.kind === "rule.reattested")!;
    expect(done.data).toMatchObject({ state_trusted: true, persons: expect.any(Array) });
    expect(String(done.data.why)).toMatch(/state/);
    // Back to normal operation.
    expect((await act(t, "analyst", id, "pause", { paused: false })).statusCode).toBe(200);
    expect(row(t, id).paused).toBe(0);
  }, 30_000);

  it("a row that stays tampered is not trusted: the rule returns to a paused shadow, sealed above every version seen, and the ledger says why", async () => {
    const t = await mk();
    const id = await quarantined(t, "canary");
    const before = row(t, id);
    expect(before.ring).toBe("canary");
    expect((await reattest(t, t.keys.approver, id)).statusCode).toBe(200);
    const b = await reattest(t, second(t), id, "The row was edited and is not reverted; restore to a paused shadow.");
    expect(b.statusCode).toBe(200);
    const after = row(t, id) as ReturnType<typeof row> & { canary_by: string | null; quarantined_at: string | null };
    expect(after).toMatchObject({ ring: "shadow", paused: 1, canary_by: null, quarantined_at: null });
    expect(after.state_version).toBeGreaterThan(before.state_version);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    const done = ((await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries as { kind: string; data: Record<string, unknown> }[]).find((e) => e.kind === "rule.reattested")!;
    expect(done.data).toMatchObject({ state_trusted: false, to: { ring: "shadow", paused: true } });
    expect(String(done.data.why)).toMatch(/state|signature/);
  }, 30_000);

  it("a rule whose certificate does not verify is not restorable", async () => {
    const t = await mk();
    const id = await quarantined(t, "shadow");
    t.db.prepare("UPDATE rules SET yaml=yaml || ' ' WHERE id=?").run(id);
    expect((await reattest(t, t.keys.approver, id)).statusCode).toBe(409);
  }, 30_000);
});

describe("F7: the legacy certificate window", () => {
  const seedKey = (t: T) => createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(t.signingKey!, "hex")]), format: "der", type: "pkcs8" });
  /** Replaces a rule's certificate with the same body signed by the root seed: what a pre-round-5 deployment issued. */
  function legacyCertify(t: T, id: string): void {
    const r = t.db.prepare("SELECT certificate_id FROM rules WHERE id=?").get(id) as { certificate_id: string };
    const c = JSON.parse((t.db.prepare("SELECT json FROM certificates WHERE id=?").get(r.certificate_id) as { json: string }).json);
    const publicKey = publicKeyHexOf(t.signingKey!);
    const cert = { body: c.body, bodySha256: c.bodySha256, publicKey, keyId: publicKey.slice(0, 16), signature: sign(null, Buffer.from(c.bodySha256), seedKey(t)).toString("hex") };
    t.db.prepare("UPDATE certificates SET json=? WHERE id=?").run(JSON.stringify(cert), r.certificate_id);
  }
  const days = (n: number) => new Date(Date.now() + n * 86_400_000).toISOString();
  const findings = (t: T, pattern: string) => (t.db.prepare("SELECT COUNT(*) c FROM findings WHERE kind='integrity' AND pattern=?").get(pattern) as { c: number }).c;

  it("the ledger's record is the authority: a file edited to a later date is clamped and flagged, a missing file does not renew or remove the window, an earlier date wins", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: days(10) } });
    const recorded = days(5);
    t.svc.ledger!.append("service", "signing_key.legacy_window", null, { key_id: keyIdOf(publicKeyHexOf(t.signingKey!)), not_after: recorded });
    t.svc.reconcileLegacyWindow({ notAfter: days(400) });
    expect(t.svc.keys!.legacyWindow()!.notAfter).toBe(recorded);
    t.svc.reconcileLegacyWindow(null);
    expect(t.svc.keys!.legacyWindow()!.notAfter).toBe(recorded);
    const earlier = days(2);
    t.svc.reconcileLegacyWindow({ notAfter: earlier });
    expect(t.svc.keys!.legacyWindow()!.notAfter).toBe(earlier);
    t.svc.integrityScan();
    expect(findings(t, "legacy-window-mismatch")).toBeGreaterThanOrEqual(2);
  }, 30_000);

  it("from 30 days before the end the service warns (finding, status): rules count and days left", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: days(29) } });
    const id = await makeRule(t);
    legacyCertify(t, id);
    expect(findings(t, "legacy-window-ending")).toBe(0);
    t.svc.integrityScan();
    expect(findings(t, "legacy-window-ending")).toBe(1);
    const s = (await get(t, "viewer", "/v1/status")).json();
    expect(s.legacy_certificates).toMatchObject({ ended: false, rules: 1 });
    expect(s.legacy_certificates.days_left).toBeGreaterThanOrEqual(28);
  }, 30_000);

  it("re-certify while the window is open: same body, signed by the certificate key; the rule then verifies past the window", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: days(20) } });
    const id = await makeRule(t);
    legacyCertify(t, id);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    expect((await act(t, "analyst", id, "recertify", { reason: "Re-certifying before the window ends." })).statusCode).toBe(403);
    const r = await act(t, "approver", id, "recertify", { reason: "Re-certifying before the window ends." });
    expect(r.statusCode).toBe(200);
    const cert = t.svc.certificateOf(t.svc.getRule(id))!;
    expect(String(cert.publicKey)).toBe(t.svc.keys!.certificatePublic);
    t.svc.keys!.setLegacyWindow({ notAfter: days(-1) });
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    expect((await act(t, "approver", id, "recertify", { reason: "Again, after the window." })).statusCode).toBe(409);
    expect(((await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries as { kind: string }[]).some((e) => e.kind === "rule.recertify")).toBe(true);
  }, 30_000);

  it("after the window ends the rule is held and cannot be re-certified, but an approver can retire it (reason, ledger)", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: days(20) } });
    const id = await toCanary(t);
    legacyCertify(t, id);
    t.svc.keys!.setLegacyWindow({ notAfter: days(-1) });
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
    expect((await act(t, "analyst", id, "pin")).statusCode).toBe(409);
    expect((await act(t, "approver", id, "recertify", { reason: "Trying to re-certify after the window." })).statusCode).toBe(409);
    expect((await act(t, "analyst", id, "retire", { reason: "Retiring a rule whose legacy certificate ended." })).statusCode).toBe(403);
    const r = await act(t, "approver", id, "retire", { reason: "Retiring a rule whose legacy certificate ended." });
    expect(r.statusCode).toBe(200);
    expect(r.json()).toMatchObject({ retired: true });
    const e = ((await get(t, "viewer", "/v1/ledger?limit=1000")).json().entries as { kind: string; data: Record<string, unknown> }[]).filter((x) => x.kind === "rule.retire").pop()!;
    expect(e.data).toMatchObject({ legacy_certificate_expired: true });
    expect((await act(t, "approver", id, "retire", { reason: "Retiring it a second time." })).statusCode).toBe(409);
  }, 30_000);

  it("retire does not accept a certificate whose signature is bad, window or not", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: days(-1) } });
    const id = await makeRule(t);
    legacyCertify(t, id);
    const c = JSON.parse((t.db.prepare("SELECT json FROM certificates").get() as { json: string }).json);
    c.signature = "00".repeat(64);
    t.db.prepare("UPDATE certificates SET json=?").run(JSON.stringify(c));
    expect((await act(t, "approver", id, "retire", { reason: "Retiring a rule with a bad certificate." })).statusCode).toBe(409);
  }, 30_000);
});
