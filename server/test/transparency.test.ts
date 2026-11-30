/** The transparency log: appends on certificate issue, proofs that verify (also through the console's verifier module), consistency, and a truncated log caught by the witness. */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";
import { FIXTURE_NOVEL_EVENT, nd } from "./helpers.ts";
import { TransparencyLog, canonicalJson, verifyCheckpointConsistency, verifyProofPackage, type ProofPackage } from "mithridate-transparency";
import { loadServiceKeys } from "../src/features/transparency/keys.ts";
import { FileWitness, addLog, initWitness, serveWitness } from "../src/features/transparency/witness-server.ts";
import type { AddressInfo } from "node:net";
import { verifyConsistency, verifyProof, type PinnedKeys } from "../../console/src/pages/transparency/verifier.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const dirs: string[] = [];
const ORIGIN = "mithridate.test/log/v1";
const ENV = ["KEY_DIR", "ORIGIN", "WITNESS_DIR", "WITNESS_URL", "WITNESS_KEY", "VERIFY_TTL_MS", "REQUIRE_WITNESS"].map((k) => `MITHRIDATE_F_TRANSPARENCY_${k}`);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

let keyDir = "", witnessDir = "", pinned: PinnedKeys;
let witnessSrv: import("node:http").Server | null = null;
let certPub = "";
beforeEach(async () => {
  keyDir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-tlog-keys-"));
  witnessDir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-tlog-witness-"));
  dirs.push(keyDir, witnessDir);
  // The operator's side, before the service starts: the service's keys, then a witness that serves this log under its own key.
  const k = loadServiceKeys(keyDir);
  const log = new TransparencyLog({ origin: ORIGIN, secretKey: k.log });
  const att = new TransparencyLog({ origin: "x", secretKey: k.attestation });
  const w = initWitness(witnessDir, "mithridate.test/witness-1");
  addLog(witnessDir, ORIGIN, log.vkey);
  pinned = { log: log.vkey, witnesses: [w.vkey], attestation: Buffer.from(att.publicKey).toString("hex"), origin: ORIGIN };
  process.env.MITHRIDATE_F_TRANSPARENCY_KEY_DIR = keyDir;
  process.env.MITHRIDATE_F_TRANSPARENCY_ORIGIN = ORIGIN;
  // The witness is its own process in production; here its own server on an ephemeral port, with its own directory the service never opens.
  witnessSrv = serveWitness(witnessDir, "127.0.0.1", 0);
  await new Promise<void>((r) => witnessSrv!.on("listening", () => r()));
  process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_URL = `http://127.0.0.1:${(witnessSrv.address() as AddressInfo).port}`;
  process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY = w.vkey;
  process.env.MITHRIDATE_F_TRANSPARENCY_VERIFY_TTL_MS = "0"; // every read re-checks the stored rows, so a rewrite is caught at once
});
afterEach(async () => {
  witnessSrv?.close();
  witnessSrv = null;
  while (open.length) await open.pop()!.app.close();
  while (dirs.length) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
  for (const e of ENV) delete process.env[e];
});

/** A certificate shaped like the engine's, signed by a throwaway key (the fixture engine's certificates are not that shape). */
function engineCert(ruleId: string, yaml: string) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pub = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32);
  const body = {
    schema: "mithridate.certificate/1", engine: { name: "mithridate-engine", version: "0.4.2" },
    rule: { id: ruleId, title: "t", sha256: sha(yaml), yaml },
    incident: { sha256: "a".repeat(64), events: 1, seedEventIds: ["e1"], technique: "T1105", source: "x", policy: "reported" },
    corpus: { files: [{ name: "data/corpus/benign.train.jsonl", sha256: "b".repeat(64) }], rulesetSha256: "c".repeat(64), rulesetRules: 1, baselineDigest: "d".repeat(64) },
    seeds: { response: 1, trainingSeeds: [1], certificateSeeds: [2], heldOutFamily: null, trainingFamilies: [] },
    selection: { generations: 1, populationSize: 1, candidatesBorn: 1, destroyedSelf: 0, destroyedInvalid: 0 },
    model: { id: "none", promptSha256: null }, metrics: { holdout: { hits: 0, events: 10 } },
    gate: { verdict: "shadow", reasons: ["ok"], configSha256: "e".repeat(64) }, time: "2026-11-30T00:00:00.000Z",
  };
  const canon = canonicalJson(body);
  return { body, bodySha256: sha(canon), alg: "Ed25519", publicKey: pub.toString("hex"), keyId: createHash("sha256").update(pub).digest("hex").slice(0, 16), signature: sign(null, Buffer.from(canon), privateKey).toString("hex") };
}

const mk = async () => { const t = await makeFeatureApp(["transparency"]); open.push(t); return t; };
const get = (t: T, url: string) => t.app.inject({ method: "GET", url, headers: t.h("viewer") });
const tlog = (t: T) => (t.features as unknown as { entries: Map<string, { api: { sync(): Promise<{ appended: number; published: { size: number } }>; halted(): { kind: string } | null } }> }).entries.get("transparency")!.api;

/** A real rule through the service (fixture engine), its certificate row swapped for an engine-shaped one so it can be attested. */
async function issueRule(t: T): Promise<string> {
  const r = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
  expect(r.statusCode).toBe(202);
  await t.svc.idle();
  const rule = t.db.prepare("SELECT id, yaml, certificate_id FROM rules LIMIT 1").get() as { id: string; yaml: string; certificate_id: string };
  const cert = engineCert("rule-" + rule.id, rule.yaml);
  certPub = cert.publicKey;
  pinned.certificate = certPub;
  t.db.prepare("UPDATE certificates SET json = ? WHERE id = ?").run(JSON.stringify(cert), rule.certificate_id);
  return rule.id;
}
const retrohuntEntry = (t: T, ruleId: string, n: number) => t.svc.ledger!.append("service", "retrohunt.complete", ruleId, { retrohunt_id: `rh_${n}`, result_sha256: sha(String(n)), rule_sha256: sha(ruleId) });

describe("append", () => {
  it("a certificate issue becomes a signed attestation leaf, and a retrohunt.complete entry becomes a leaf too", async () => {
    const t = await mk();
    const id = await issueRule(t);
    const out = await tlog(t).sync();
    // (a sync triggered by the completed response may already have appended it: the leaf is what matters)
    expect(out.appended + (t.db.prepare("SELECT COUNT(*) c FROM transparency_entries").get() as { c: number }).c).toBeGreaterThanOrEqual(1);
    const rows = t.db.prepare("SELECT idx, kind, rule_id, bundle FROM transparency_entries ORDER BY idx").all() as { idx: number; kind: string; rule_id: string; bundle: string | null }[];
    const att = rows.find((r) => r.kind === "rule-attestation")!;
    expect(att.rule_id).toBe(id);
    expect(JSON.parse(att.bundle!).envelope.payloadType).toBe("application/vnd.in-toto+json");
    retrohuntEntry(t, id, 1);
    const again = await tlog(t).sync();
    expect(again.appended).toBe(1);
    expect((t.db.prepare("SELECT kind FROM transparency_entries ORDER BY idx DESC LIMIT 1").get() as { kind: string }).kind).toBe("retrohunt-complete");
    // The same ledger entries are never appended twice.
    expect((await tlog(t).sync()).appended).toBe(0);
    expect(t.ledgerKinds(["transparency.checkpoint"]).length).toBeGreaterThanOrEqual(1);
  });
});

describe("endpoints and proofs", () => {
  it("needs a viewer key", async () => {
    const t = await mk();
    expect((await t.app.inject({ method: "GET", url: "/v1/log/checkpoint" })).statusCode).toBe(401);
    expect((await t.app.inject({ method: "GET", url: "/v1/log/checkpoint", headers: t.h("sensor") })).statusCode).toBe(403);
  });

  it("the checkpoint is cosigned, and the proof verifies with pinned keys (package verifier and the console's module)", async () => {
    const t = await mk();
    const id = await issueRule(t);
    const cp = (await get(t, "/v1/log/checkpoint")).json();
    expect(cp).toMatchObject({ origin: ORIGIN, cosigned: true, witness_configured: true });
    expect(cp.note).toContain("—");
    const res = await get(t, `/v1/log/proof/${id}`);
    expect(res.statusCode).toBe(200);
    const body = res.json();
    expect(body.package.bundle.envelope.payloadType).toBe("application/vnd.in-toto+json");
    const direct = verifyProofPackage(body.package as ProofPackage, { log: pinned.log, witnesses: pinned.witnesses, witnessQuorum: 1, attestation: pinned.attestation, certificate: pinned.certificate!, origin: ORIGIN });
    expect(direct.checks.filter((c) => !c.ok)).toEqual([]);
    expect(direct.ok).toBe(true);
    // The same code the browser runs, on the same proof.
    const view = verifyProof(body, pinned);
    expect(view.ok).toBe(true);
    expect(view.checks.map((c) => c.name)).toEqual(expect.arrayContaining(["DSSE signature", "checkpoint signature", "witness quorum", "inclusion proof"]));
    // Wrong pinned keys fail, with the reason.
    const other = new TransparencyLog({ origin: ORIGIN, secretKey: new Uint8Array(32).fill(7) });
    expect(verifyProof(body, { ...pinned, log: other.vkey }).ok).toBe(false);
    expect(verifyProof(body, { ...pinned, witnesses: [other.vkey.replace(/^[^+]+/, "w")] }).ok).toBe(false);
    expect(verifyProof(body, { ...pinned, attestation: "00".repeat(32) }).ok).toBe(false);
    const tampered = structuredClone(body);
    tampered.package.inclusion.hashes[0] = tampered.package.inclusion.hashes[0] === undefined ? "AAAA" : "A".repeat(43) + "=";
    const bad = verifyProof(tampered, pinned);
    expect(bad.ok).toBe(false);
    expect(bad.checks.find((c) => !c.ok)!.detail.length).toBeGreaterThan(0);
    const swapped = structuredClone(body);
    swapped.package.bundle.certificate.body.rule.yaml += " ";
    expect(verifyProof(swapped, pinned).ok).toBe(false);
    expect((await get(t, "/v1/log/proof/no-such-rule")).statusCode).toBe(404);
  });

  it("a consistency proof links two checkpoints, and the signed notes check in the browser module", async () => {
    const t = await mk();
    const id = await issueRule(t);
    const first = (await get(t, "/v1/log/checkpoint")).json();
    retrohuntEntry(t, id, 1);
    retrohuntEntry(t, id, 2);
    const second = (await get(t, "/v1/log/checkpoint")).json();
    expect(second.size).toBe(first.size + 2);
    const res = await get(t, `/v1/log/consistency?from=${first.size}&to=${second.size}`);
    expect(res.statusCode).toBe(200);
    const c = res.json();
    expect(c.hashes.length).toBeGreaterThan(0);
    expect(verifyConsistency(c, pinned).ok).toBe(true);
    expect(verifyCheckpointConsistency(c.from_checkpoint, c.to_checkpoint, { from: c.from, to: c.to, hashes: c.hashes }, pinned.log).ok).toBe(true);
    // A proof that does not match the sizes is refused by the verifier.
    expect(verifyConsistency({ ...c, from: c.from - 1 }, pinned).ok).toBe(false);
    expect((await get(t, `/v1/log/consistency?from=${second.size}&to=${first.size}`)).statusCode).toBe(400);
    expect((await get(t, `/v1/log/consistency?from=0&to=${second.size + 5}`)).statusCode).toBe(400);
    const hist = (await get(t, "/v1/log/checkpoints")).json();
    expect(hist.checkpoints.map((x: { size: number }) => x.size)).toEqual([second.size, first.size]);
  });
});

describe("a database writer who changes the log's history is caught by the witness", () => {
  async function twoCheckpoints() {
    const t = await mk();
    const id = await issueRule(t);
    await get(t, "/v1/log/checkpoint");
    retrohuntEntry(t, id, 1);
    retrohuntEntry(t, id, 2);
    const cp = (await get(t, "/v1/log/checkpoint")).json();
    expect(cp.cosigned).toBe(true);
    return { t, id, cp };
  }
  const refused = async (t: T) => {
    const r = await get(t, "/v1/log/checkpoint");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("log_inconsistent");
    expect(r.json().note).toBeUndefined();
    expect((await get(t, "/v1/log/proof/x")).statusCode).toBe(409);
    expect(t.ledgerKinds(["transparency.refused"]).length).toBeGreaterThanOrEqual(1);
    expect(tlog(t).halted()).not.toBeNull();
  };

  it("truncation: rows deleted from the end (and their checkpoint rows, and the cursor kept) is a rollback", async () => {
    const { t, cp } = await twoCheckpoints();
    t.db.prepare("DELETE FROM transparency_entries WHERE idx >= ?").run(cp.size - 2);
    t.db.prepare("DELETE FROM transparency_checkpoints WHERE size > ?").run(cp.size - 2);
    await refused(t);
    expect(t.ledgerKinds(["transparency.refused"])[0]!.data).toMatchObject({ reason: "rollback" });
  });

  it("rewrite: same size, one leaf changed, is a split view (no consistency to the cosigned root)", async () => {
    const { t, cp } = await twoCheckpoints();
    const row = t.db.prepare("SELECT data FROM transparency_entries WHERE idx = ?").get(cp.size - 1) as { data: string };
    t.db.prepare("UPDATE transparency_entries SET data = ? WHERE idx = ?").run(row.data.replace("retrohunt-complete", "retrohunt-compl3te"), cp.size - 1);
    await refused(t);
    expect(t.ledgerKinds(["transparency.refused"])[0]!.data).toMatchObject({ reason: "split-view" });
  });

  it("rewrite and regrow: a rewritten leaf under a bigger tree is inconsistent", async () => {
    const { t, id, cp } = await twoCheckpoints();
    const row = t.db.prepare("SELECT data FROM transparency_entries WHERE idx = ?").get(0) as { data: string };
    t.db.prepare("UPDATE transparency_entries SET data = ? WHERE idx = ?").run(row.data.replace("rule-attestation", "rule-attestatiom"), 0);
    retrohuntEntry(t, id, 3);
    const r = await get(t, "/v1/log/checkpoint");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.message).toMatch(/inconsistent|refused/);
    void cp;
  });

  it("a row removed from inside the log is refused without asking the witness", async () => {
    const { t } = await twoCheckpoints();
    t.db.prepare("DELETE FROM transparency_entries WHERE idx = 1").run();
    await refused(t);
    expect(t.ledgerKinds(["transparency.refused"])[0]!.data).toMatchObject({ reason: "truncated" });
  });

  it("a witness with its own state still catches it after the service restarts on the same database", async () => {
    const { t, cp } = await twoCheckpoints();
    t.db.prepare("DELETE FROM transparency_entries WHERE idx >= ?").run(cp.size - 1);
    t.db.prepare("DELETE FROM transparency_checkpoints").run();
    const w = new FileWitness(witnessDir);
    expect(w.latestSize(ORIGIN)).toBe(cp.size);
    await refused(t);
  });
});

describe("the witness key and the service's keys are different keys in different places", () => {
  it("the witness verifier key is not the log key, its files are not in the service's key directory, and the secret is never in a response", async () => {
    const t = await mk();
    await issueRule(t);
    const cp = (await get(t, "/v1/log/checkpoint")).json();
    expect(cp.keys.witnesses[0]).not.toBe(cp.keys.log);
    expect(cp.keys.witnesses[0]).toBe(pinned.witnesses[0]);
    expect(fs.readdirSync(keyDir).sort()).toEqual(["attestation.key", "log.key"]);
    expect(fs.readdirSync(witnessDir).sort()).toEqual(["witness-state.json", "witness.json", "witness.key"]);
    const secret = JSON.parse(fs.readFileSync(path.join(witnessDir, "witness.key"), "utf8")).secretKey as string;
    const logSecret = JSON.parse(fs.readFileSync(path.join(keyDir, "log.key"), "utf8")).secretKey as string;
    expect(secret).not.toBe(logSecret);
    const all = JSON.stringify([cp, (await get(t, "/v1/log/checkpoints")).json()]);
    expect(all).not.toContain(secret);
    expect(all).not.toContain(logSecret);
    expect(fs.statSync(path.join(witnessDir, "witness.key")).mode & 0o777).toBe(0o600);
  });
});

describe("a witness that runs as its own process", () => {
  it("cosigns over HTTP with its own state, and a truncated log is refused the same way", async () => {
    const t = await mk();
    const id = await issueRule(t);
    retrohuntEntry(t, id, 1);
    const cp = (await get(t, "/v1/log/checkpoint")).json();
    expect(cp.cosigned).toBe(true);
    expect(verifyProof((await get(t, `/v1/log/proof/${id}`)).json(), pinned).ok).toBe(true);
    t.db.prepare("DELETE FROM transparency_entries WHERE idx >= ?").run(cp.size - 1);
    t.db.prepare("DELETE FROM transparency_checkpoints").run();
    const r = await get(t, "/v1/log/checkpoint");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.code).toBe("log_inconsistent");
  });

  it("an unreachable witness is a 503 and publishes nothing; a witness required but not configured holds the feature", async () => {
    process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_URL = "http://127.0.0.1:1";
    const t = await mk();
    const r = await get(t, "/v1/log/checkpoint");
    expect(r.statusCode).toBe(503);
    expect(r.json().error.code).toBe("witness_unreachable");
    delete process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_URL;
    delete process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY;
    process.env.MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS = "1";
    const held = await mk();
    expect((await get(held, "/v1/log/checkpoint")).statusCode).toBe(503);
    delete process.env.MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS;
  });
});

describe("entries the log will not trust (F16, F10)", () => {
  it("an entry whose own signature was altered is skipped and recorded, and later entries still publish", async () => {
    const t = await mk();
    const id = await issueRule(t);
    await tlog(t).sync();
    const bad = retrohuntEntry(t, id, 1);
    const good = retrohuntEntry(t, id, 2);
    const sig = (t.db.prepare("SELECT sig FROM ledger WHERE seq = ?").get(bad.seq + 1) as { sig: string }).sig;
    t.db.prepare("UPDATE ledger SET sig = ? WHERE seq = ?").run((sig[0] === "0" ? "1" : "0") + sig.slice(1), bad.seq + 1);
    const before = (t.db.prepare("SELECT COUNT(*) c FROM transparency_entries").get() as { c: number }).c;
    expect((await tlog(t).sync()).appended).toBe(1);
    expect((t.db.prepare("SELECT COUNT(*) c FROM transparency_entries").get() as { c: number }).c).toBe(before + 1);
    expect((t.db.prepare("SELECT ledger_seq FROM transparency_entries ORDER BY idx DESC LIMIT 1").get() as { ledger_seq: number }).ledger_seq).toBe(good.seq);
    const refused = t.ledgerKinds(["transparency.refused"]).filter((e) => e.data["reason"] === "untrusted_entry");
    expect(refused).toHaveLength(1);
    expect(refused[0]!.data["ledger_seq"]).toBe(bad.seq);
  });

  it("on a non-loopback bind a witness is required unless it is waived in so many words, and the waiver is recorded once", async () => {
    delete process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_URL;
    delete process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY;
    // Loopback: today's behaviour, no witness needed.
    const lo = await mk();
    expect((await get(lo, "/v1/log/checkpoint")).statusCode).toBe(200);
    expect(lo.ledgerKinds(["transparency.witness_waived"])).toHaveLength(0);
    // Non-loopback, nothing set: the feature is held.
    const held = await makeFeatureApp(["transparency"], { host: "0.0.0.0" }); open.push(held);
    expect((await get(held, "/v1/log/checkpoint")).statusCode).toBe(503);
    expect(held.ledgerKinds(["transparency.witness_waived"])).toHaveLength(0);
    // Non-loopback, waived with 0: runs, and says so in the ledger.
    process.env.MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS = "0";
    const waived = await makeFeatureApp(["transparency"], { host: "0.0.0.0" }); open.push(waived);
    expect((await get(waived, "/v1/log/checkpoint")).statusCode).toBe(200);
    expect(waived.ledgerKinds(["transparency.witness_waived"])).toHaveLength(1);
    expect(waived.ledgerKinds(["transparency.witness_waived"])[0]!.data["bind"]).toBe("0.0.0.0");
  });
});
