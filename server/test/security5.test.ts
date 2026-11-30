/**
 * Regression tests for the service trust fixes of round 5 (notes/private/reviews/server-security-fixes-5.md,
 * from the verified external review): key separation (N15), approver key state, every transition verifying
 * its predecessor, shadow evidence from sensor identity, canary exposure, certificate trust on every
 * decision, the same-class findings, and GET /v1/whoami. On the FIXTURE engine.
 */
import { createHash, createPrivateKey, randomBytes, sign } from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { bindHosts, createApiKey, revokeKey } from "../src/auth.ts";
import { KeyRing, publicKeyHexOf } from "../src/signing.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { vi.restoreAllMocks(); while (open.length) await open.pop()!.app.close(); });

const post = (t: T, role: Role, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson" }, payload: body });
const postAs = (t: T, key: string, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${key}`, "content-type": "application/x-ndjson" }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ev = (cl: string, extra: object = {}) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: cl, Computer: "fixture-host", ...extra });
const REASON = "Canary clean for 72 h on the build farm.";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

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
const row = (t: T, id: string) => t.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as { ring: string; state_sig: string; state_version: number; paused: number; integrity: string };

/** A certificate in the fixture engine's format, signed with `seed`, over `yaml`. */
function certify(seed: string, yaml: string) {
  const body = { rule: { sha256: sha(yaml), yaml, title: "Second rule" }, metrics: { fixture: true } };
  const bodySha256 = sha(JSON.stringify(body));
  const key = createPrivateKey({ key: Buffer.concat([Buffer.from("302e020100300506032b657004220420", "hex"), Buffer.from(seed, "hex")]), format: "der", type: "pkcs8" });
  const publicKey = publicKeyHexOf(seed);
  return { body, bodySha256, publicKey, keyId: publicKey.slice(0, 16), signature: sign(null, Buffer.from(bodySha256), key).toString("hex") };
}
const YAML2 = "title: Second rule\ndetection:\n  contains: FIXTURE_SECOND\n";

describe("N15: the response worker never holds the root seed", () => {
  it("the worker's inputs contain no root material, and the certificate key is not the seed or any purpose key", async () => {
    const t = await mk();
    const init = JSON.stringify((t.svc.responses as unknown as { init: object }).init);
    const ainit = JSON.stringify((t.svc.analysis as unknown as { init: object }).init);
    const ring = new KeyRing(t.signingKey!);
    expect(init).not.toContain(t.signingKey!);
    expect(ainit).not.toContain(t.signingKey!);
    for (const purpose of [ring.approvalSeed, (ring as unknown as { ledgerSeedForTest?: string }).ledgerSeedForTest]) if (purpose) expect(init).not.toContain(purpose);
    expect(ring.certificateSeed).not.toBe(t.signingKey);
    expect(ring.certificateSeed).not.toBe(ring.approvalSeed);
    expect(ring.certificatePublic).not.toBe(publicKeyHexOf(t.signingKey!));
  });

  it("old certificates (legacy key, in its window) and new ones both verify; after the window the legacy key is refused and the new one is not", async () => {
    const t = await mk({}, { legacyCertKey: { notAfter: new Date(Date.now() + 3_600_000).toISOString() } });
    const id = await makeRule(t); // certified by the worker with the new certificate key
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    const legacy = certify(t.signingKey!, YAML2); // what a pre-round-5 deployment signed
    expect(t.svc.verifyBinding(YAML2, legacy as never).ok).toBe(true);
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 2 * 3_600_000);
    const late = t.svc.verifyBinding(YAML2, legacy as never);
    expect(late.ok).toBe(false);
    expect(late.reason).toMatch(/does not trust/);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
  }, 30_000);

  it("a deployment with no legacy window does not trust a certificate signed with the root seed", async () => {
    const t = await mk({}, { legacyCertKey: false });
    const bad = t.svc.verifyBinding(YAML2, certify(t.signingKey!, YAML2) as never);
    expect(bad.ok).toBe(false);
  });
});

describe("approval tokens follow the approver key's state", () => {
  it("revoking the approver key withdraws its token: the promotion is refused, the row is revoked, the ledger records it", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect(a.statusCode).toBe(200);
    expect(revokeKey(t.db, "fixture-approver")).toBe(1);
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBeGreaterThanOrEqual(400);
    expect(r.json().error.code).toMatch(/approval_revoked|approver_key_inactive/);
    expect(row(t, id).ring).toBe("canary");
    const st = t.db.prepare("SELECT status, revoked_reason FROM approvals").get() as { status: string; revoked_reason: string };
    expect(st.status).toBe("revoked");
    expect(st.revoked_reason).toMatch(/approver key revoked/);
    t.svc.recordWithdrawnApprovals();
    const entries = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries as { kind: string; data: { nonce?: string; reason?: string } }[];
    expect(entries.some((e) => e.kind === "approval.revoked" && /approver key revoked/.test(String(e.data.reason)))).toBe(true);
  }, 30_000);

  it("a token whose approver key expired, or no longer holds the approver role, is refused even if the row says issued", async () => {
    for (const edit of ["UPDATE api_keys SET expires_at='2020-01-01T00:00:00.000Z' WHERE label='fixture-approver'", "UPDATE api_keys SET role='analyst' WHERE label='fixture-approver'"]) {
      const t = await mk();
      const id = await toCanary(t);
      const a = await issue(t, id);
      t.db.exec(edit);
      const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
      expect(r.statusCode).toBe(403);
      expect(r.json().error.code).toBe("approver_key_inactive");
      expect(row(t, id).ring).toBe("canary");
    }
  }, 60_000);
});

describe("every transition verifies its predecessor, inside the transaction", () => {
  const TAMPER = "UPDATE rules SET canary_by='mallory' WHERE id=?";
  const cases: { name: string; prep?: (t: T, id: string) => Promise<void>; run: (t: T, id: string) => Promise<{ statusCode: number; json: () => { error?: { code: string } } }> }[] = [
    { name: "pin", run: (t, id) => act(t, "analyst", id, "pin") },
    { name: "unpin", prep: async (t, id) => { await act(t, "analyst", id, "pin"); }, run: (t, id) => act(t, "analyst", id, "pin", { pinned: false }) },
    { name: "resume", prep: async (t, id) => { await act(t, "analyst", id, "pause"); }, run: (t, id) => act(t, "analyst", id, "pause", { paused: false }) },
    { name: "retire (rollback from shadow)", run: (t, id) => act(t, "analyst", id, "rollback") },
    { name: "promote to canary", run: (t, id) => act(t, "analyst", id, "promote") },
  ];
  for (const c of cases) {
    it(`${c.name}: refused on a row edited outside the service; the signature and version are untouched`, async () => {
      const t = await mk();
      const id = await makeRule(t);
      await c.prep?.(t, id);
      const before = row(t, id);
      t.db.prepare(TAMPER).run(id);
      const r = await c.run(t, id);
      expect(r.statusCode).toBe(409);
      expect(r.json().error?.code).toBe("certificate_invalid");
      const after = row(t, id);
      expect(after.state_sig).toBe(before.state_sig);
      expect(after.state_version).toBe(before.state_version);
    }, 30_000);
  }

  it("rollback from canary is refused too", async () => {
    const t = await mk();
    const id = await toCanary(t);
    t.db.prepare(TAMPER).run(id);
    const r = await act(t, "analyst", id, "rollback", { reason: "Rolling back for the test run." });
    expect(r.statusCode).toBe(409);
    expect(row(t, id).ring).toBe("canary");
  }, 30_000);

  it("emergency pause still works on a tampered rule: it quarantines, records the failure, and never re-signs", async () => {
    const t = await mk();
    const id = await makeRule(t);
    const before = row(t, id);
    t.db.prepare(TAMPER).run(id);
    const r = await act(t, "analyst", id, "pause");
    expect(r.statusCode).toBe(200);
    const after = row(t, id) as ReturnType<typeof row> & { quarantined_at: string | null };
    // Pass 5, F6: the hold is in its own columns (outside the signed tuple), and the view still says paused.
    expect(after.quarantined_at).toBeTruthy();
    expect((r.json() as { paused: boolean }).paused).toBe(true);
    expect(after.integrity).toBe("mismatch");
    expect(after.state_sig).toBe(before.state_sig);
    expect(after.state_version).toBe(before.state_version);
    const ledger = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries as { kind: string; data: Record<string, unknown> }[];
    const q = ledger.find((e) => e.kind === "rule.pause" && e.data.quarantined === true);
    expect(q).toBeTruthy();
    expect(String(q!.data.integrity_failure)).toMatch(/state/);
    expect(ledger.some((e) => e.kind === "integrity.mismatch")).toBe(true);
    // And it does not run any more.
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(false);
  }, 30_000);
});

describe("shadow evidence counts sensor keys, not sender-supplied host names", () => {
  it("one key reporting five Computer names is one source: refused; a second key passes; hosts are recorded as supporting detail", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 0 });
    const id = await makeRule(t);
    const b = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, b, nd(...["a", "b", "c", "d", "e"].map((n, i) => ev(`notepad.exe ${n}`, { Computer: `invented-${i}` }))));
    const e1 = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(e1.ok).toBe(false);
    expect(e1.message).toMatch(/1 distinct sensor key/);
    expect(e1.record).toMatchObject({ distinct_sources: 1, distinct_hosts: 5 });
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("shadow_evidence");
    const c = createApiKey(t.db, "sensor", "fixture-sensor-c");
    await postAs(t, c, nd(ev("notepad.exe f", { Computer: "ws-9" })));
    const ok = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(ok.ok).toBe(true);
    expect(ok.record).toMatchObject({ distinct_sources: 2, distinct_hosts: 6, min_sources: 2 });
  }, 30_000);

  it("events with the injection disposition do not count as shadow evidence", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinSources: 1 });
    const id = await makeRule(t);
    const b = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, b, nd(ev("notepad.exe a", { Computer: "ws-1" }), ev("notepad.exe b", { Computer: "ws-2" }), ev("notepad.exe c", { Computer: "ws-3" })));
    expect(t.svc.shadowEvidence(t.svc.getRule(id)).message).toBe("shadow evidence met");
    t.db.exec("UPDATE events SET disposition='injection' WHERE json_extract(json,'$.CommandLine') LIKE 'notepad.exe %'");
    const e = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(e.ok).toBe(false);
    expect(e.record.distinct_events).toBe(0);
  }, 30_000);
});

describe("canary exposure: traffic and health during the dwell, and new hits invalidate the token", () => {
  it("a quiet canary is refused; with enough events on the canary hosts and a healthy sensor it is approved", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1 });
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]); // pass 5, F4: only sensors registered for a host are witnesses for it
    const id = await toCanary(t);
    const quiet = await issue(t, id);
    expect(quiet.statusCode).toBe(409);
    expect(quiet.json().error.code).toBe("canary_traffic_not_met");
    // Events from other hosts do not count.
    await post(t, "sensor", nd(ev("notepad.exe a", { Computer: "other-host" }), ev("notepad.exe b", { Computer: "other-host" }), ev("notepad.exe c", { Computer: "other-host" })));
    expect((await issue(t, id)).json().error.code).toBe("canary_traffic_not_met");
    await post(t, "sensor", nd(ev("notepad.exe d"), ev("notepad.exe e"), ev("notepad.exe f")));
    const ok = await issue(t, id);
    expect(ok.statusCode).toBe(200);
    const issued = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries.find((e: { kind: string }) => e.kind === "approval.issued");
    expect(issued.data.canary_exposure).toMatchObject({ events: 3, sensors: 1 });
  }, 30_000);

  it("a canary sensor that went silent is refused", async () => {
    const t = await mk({ canaryMinEvents: 3, canaryMinSensors: 1, canarySensorSilenceS: 60 });
    bindHosts(t.db, "fixture-sensor", ["fixture-host"]);
    const id = await toCanary(t);
    await post(t, "sensor", nd(ev("notepad.exe d"), ev("notepad.exe e"), ev("notepad.exe f")));
    t.db.exec("UPDATE sensor_beats SET minute='2020-01-01T00:00'");
    const r = await issue(t, id);
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("canary_sensor_silent");
  }, 30_000);

  it("a new canary hit after the token was issued invalidates it: fresh review needed", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect(a.statusCode).toBe(200);
    expect(a.json().approval.canaryHits).toBe(0);
    // The rule fires on the canary host after the approval was issued.
    expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
    await t.svc.idle();
    expect((t.db.prepare("SELECT COUNT(*) c FROM rule_hits WHERE rule_id=? AND ring='canary'").get(id) as { c: number }).c).toBeGreaterThan(0);
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("approval_stale");
    expect(row(t, id).ring).toBe("canary");
    expect((t.db.prepare("SELECT status FROM approvals").get() as { status: string }).status).toBe("revoked");
  }, 30_000);
});

describe("certificate trust is evaluated on every decision", () => {
  it("a trusted key's notAfter passes mid-process and its (already verified) certificate is refused", async () => {
    const ext = randomBytes(32).toString("hex");
    const pub = publicKeyHexOf(ext);
    const t = await mk({}, { legacyCertKey: false, trustedKeys: [{ publicKey: pub, keyId: pub.slice(0, 16), purpose: "certificate", notAfter: new Date(Date.now() + 3_600_000).toISOString() }] });
    const cert = certify(ext, YAML2) as never;
    expect(t.svc.verifyBinding(YAML2, cert).ok).toBe(true);
    expect(t.svc.verifyBinding(YAML2, cert).ok).toBe(true); // cached signature check
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 2 * 3_600_000);
    const late = t.svc.verifyBinding(YAML2, cert);
    expect(late.ok).toBe(false);
    expect(late.reason).toMatch(/does not trust/);
  });

  it("a key not yet valid (notBefore in the future) is not trusted", async () => {
    const ext = randomBytes(32).toString("hex");
    const pub = publicKeyHexOf(ext);
    const t = await mk({}, { legacyCertKey: false, trustedKeys: [{ publicKey: pub, keyId: pub.slice(0, 16), purpose: "certificate", notAfter: null, notBefore: new Date(Date.now() + 3_600_000).toISOString() } as never] });
    expect(t.svc.verifyBinding(YAML2, certify(ext, YAML2) as never).ok).toBe(false);
  });
});

describe("same-class findings", () => {
  it("verifyState reads the ledger table: a rule state record deleted after boot fails the next verification", async () => {
    const t = await mk();
    const id = await makeRule(t);
    expect(t.svc.verifyRule(t.svc.getRule(id)).ok).toBe(true);
    t.db.prepare("DELETE FROM ledger WHERE json_extract(json,'$.kind')='rule.state' AND json_extract(json,'$.data.target')=?").run(id);
    const v = t.svc.verifyRule(t.svc.getRule(id));
    expect(v.ok).toBe(false);
    expect(v.reason).toMatch(/ledger holds no state record/);
  }, 30_000);

  it("approval status rows are checked against the ledger: a revoked approval flipped back to issued is still refused", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect((await act(t, "approver", id, "pause", { reason: "Pausing to look at the canary hits." })).statusCode).toBe(200);
    expect((await act(t, "approver", id, "pause", { paused: false })).statusCode).toBe(200);
    expect((t.db.prepare("SELECT status FROM approvals").get() as { status: string }).status).toBe("revoked");
    t.db.exec("UPDATE approvals SET status='issued', revoked_at=NULL, revoked_reason=NULL");
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("approval_revoked");
    expect(row(t, id).ring).toBe("canary");
  }, 30_000);

  it("a used approval flipped back to issued is refused by the ledger (the promotion entry names its nonce)", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect((await act(t, "analyst", id, "promote", { approval: a.json().approval })).statusCode).toBe(200);
    const row0 = t.svc.getRule(id);
    t.svc.store.tx(() => (t.svc as unknown as { cas: (r: unknown, s: string, a: unknown[]) => void }).cas(row0, "ring='canary'", [])); // back to canary (as a rollback would)
    t.db.exec("UPDATE approvals SET status='issued', used_at=NULL, used_by=NULL");
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("approval_used");
  }, 30_000);

  it("separation of duties uses the person signed into the approval: a relabelled key row does not move it", async () => {
    const t = await mk();
    const id = await toCanary(t);
    const a = await issue(t, id);
    expect(a.json().approval.approverPerson).toBe("fixture-approver");
    t.db.exec("UPDATE api_keys SET person='someone-else' WHERE label='fixture-approver'");
    const r = await act(t, "analyst", id, "promote", { approval: a.json().approval });
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("approver_key_inactive");
    expect(row(t, id).ring).toBe("canary");
    const entry = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries.find((e: { kind: string }) => e.kind === "approval.issued");
    expect(entry.data.approver_person).toBe("fixture-approver");
  }, 30_000);
});

describe("GET /v1/whoami", () => {
  it("any authenticated key reads its own identity, never key material", async () => {
    const t = await mk();
    for (const role of ["sensor", "viewer", "analyst", "approver", "admin"] as Role[]) {
      const r = await get(t, role, "/v1/whoami");
      expect(r.statusCode).toBe(200);
      const b = r.json();
      expect(b.role).toBe(role);
      expect(Object.keys(b).sort()).toEqual(["expires_at", "key_id", "person", "role", "scopes"]);
      expect(b.key_id).toMatch(/^k_[0-9a-f]{12}$/);
      expect(Array.isArray(b.scopes)).toBe(true);
      expect(r.body).not.toContain(t.keys[role].split("_").slice(2).join("_")); // the whole secret (a base64url secret can contain "_", and a short fragment can occur by chance)
      expect(b.person).toBe(role === "sensor" ? null : `fixture-${role}`);
    }
    expect((await t.app.inject({ method: "GET", url: "/v1/whoami" })).statusCode).toBe(401);
    const doc = (await get(t, "viewer", "/v1/openapi.json")).json();
    expect(doc.paths["/v1/whoami"].get).toBeTruthy();
  });
});
