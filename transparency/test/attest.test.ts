import { readdirSync, readFileSync, existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { b64encode, bytesToHex, canonicalJson } from "../src/bytes.ts";
import { attestRule, bundleDigest, logEntryData, verifyBundle, verifyCertificateSignature, buildStatement, type CertificateLike } from "../src/attest.ts";
import { signDsse, verifyDsse, pae } from "../src/dsse.ts";
import { TransparencyLog } from "../src/log.ts";
import { buildProofPackage, publishRule } from "../src/package.ts";
import { Witness } from "../src/witness.ts";
import { verifyCheckpointConsistency, verifyProofPackage, type TrustedKeys } from "../src/verify.ts";
import { testKey } from "./helpers.ts";
import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256Hex } from "../src/bytes.ts";
import { hexToBytes } from "../src/bytes.ts";
import { utf8ToBytes } from "../src/bytes.ts";

/** A certificate signed by a throwaway key, shaped like the engine's, so these tests never depend on engine/out. */
function makeCert(id: string, tweak: (b: CertificateLike["body"]) => void = () => {}): { cert: CertificateLike; pub: string } {
  const k = testKey(120);
  const yaml = `title: t ${id}\nid: ${id}\n`;
  const body = {
    schema: "mithridate.certificate/1", engine: { name: "mithridate-engine", version: "0.4.2" },
    rule: { id, title: `t ${id}`, sha256: sha256Hex(yaml), yaml },
    incident: { sha256: "a".repeat(64), events: 3, seedEventIds: ["e1"], technique: "T1105", source: "x", derivedFrom: [], policy: "reported" },
    corpus: { files: [{ name: "data/corpus/benign.train.jsonl", sha256: "b".repeat(64) }], rulesetSha256: "c".repeat(64), rulesetRules: 1193, baselineDigest: "d".repeat(64) },
    seeds: { response: 1, trainingSeeds: [1, 2], certificateSeeds: [3], heldOutFamily: "pathalias", trainingFamilies: ["case"] },
    selection: { generations: 8, populationSize: 24, candidatesBorn: 112, destroyedSelf: 0, destroyedInvalid: 0 },
    model: { id: "none", promptSha256: null }, metrics: { holdout: { hits: 0, events: 6313 } },
    gate: { verdict: "shadow", reasons: ["ok"], configSha256: "e".repeat(64) }, time: "2026-11-29T19:38:35.865Z",
  } as CertificateLike["body"];
  tweak(body);
  const canon = canonicalJson(body);
  const cert: CertificateLike = {
    body, bodySha256: sha256Hex(canon), alg: "Ed25519", publicKey: bytesToHex(k.publicKey), keyId: sha256Hex(k.publicKey).slice(0, 16),
    signature: bytesToHex(ed25519.sign(utf8ToBytes(canon), k.secretKey)),
  };
  return { cert, pub: cert.publicKey };
}

describe("DSSE", () => {
  it("PAE matches the spec's example encoding", () => {
    expect(new TextDecoder().decode(pae("http://example.com/HelloWorld", utf8ToBytes("hello world")))).toBe("DSSEv1 29 http://example.com/HelloWorld 11 hello world");
  });
  it("verifies, and fails on a changed payload, type, key or signature", () => {
    const k = testKey(5), other = testKey(6);
    const env = signDsse("application/x", utf8ToBytes("payload"), k.secretKey);
    expect(verifyDsse(env, [k.publicKey]).ok).toBe(true);
    expect(verifyDsse({ ...env, payload: b64encode(utf8ToBytes("payloae")) }, [k.publicKey]).ok).toBe(false);
    expect(verifyDsse({ ...env, payloadType: "application/y" }, [k.publicKey]).ok).toBe(false);
    expect(verifyDsse(env, [other.publicKey]).ok).toBe(false);
    expect(verifyDsse({ ...env, signatures: [] }, [k.publicKey]).ok).toBe(false);
  });
});

describe("attestation bundle", () => {
  const approvals = [{ role: "approver", by: "analyst-1", action: "promote canary->enforce", time: "2026-11-30T09:00:00Z", ticket: "SEC-1" }];
  it("is an in-toto Statement v1 with SLSA Provenance v1, model provenance, metrics digest and approvals", () => {
    const { cert } = makeCert("11111111-1111-4111-8111-111111111111");
    const st = buildStatement(cert, approvals);
    expect(st._type).toBe("https://in-toto.io/Statement/v1");
    expect(st.predicateType).toBe("https://slsa.dev/provenance/v1");
    expect(st.subject.map((s) => s.name)).toEqual([`sigma-rule/${cert.body.rule.id}`, `mithridate-certificate/${cert.body.rule.id}`]);
    expect(st.predicate.buildDefinition.externalParameters["approvals"]).toEqual(approvals);
    expect(st.predicate.buildDefinition.internalParameters["model"]).toEqual({ id: "none", promptSha256: null });
    expect(st.predicate.runDetails.byproducts.find((b) => b.name === "experiment-metrics")!.digest.sha256).toBe(sha256Hex(canonicalJson(cert.body.metrics)));
    const withModel = makeCert("22222222-2222-4222-8222-222222222222", (b) => { b.model = { id: "claude-test", promptSha256: "f".repeat(64) }; }).cert;
    const deps = buildStatement(withModel).predicate.buildDefinition.resolvedDependencies;
    expect(deps.find((d) => d.name === "model/claude-test")!.digest.sha256).toBe("f".repeat(64));
  });
  it("verifies, and each tamper (certificate, rule text, statement, wrong key) is caught", () => {
    const { cert, pub } = makeCert("33333333-3333-4333-8333-333333333333");
    const a = testKey(70);
    const bundle = attestRule(cert, { secretKey: a.secretKey, approvals });
    const ok = verifyBundle(bundle, a.publicKey, undefined, pub);
    expect(ok.every((c) => c.ok), JSON.stringify(ok)).toBe(true);
    // One changed byte in the certificate's body.
    const t1 = structuredClone(cert); t1.body.gate.verdict = "shadox";
    expect(verifyBundle(bundle, a.publicKey, t1, pub).some((c) => !c.ok)).toBe(true);
    // One changed byte of the signature.
    const t2 = structuredClone(cert); t2.signature = (t2.signature[0] === "a" ? "b" : "a") + t2.signature.slice(1);
    expect(verifyCertificateSignature(t2, pub).ok).toBe(false);
    // Rule text changed with everything re-hashed except the signed statement: binding fails.
    const t3 = makeCert(cert.body.rule.id, (b) => { b.rule.yaml += " "; b.rule.sha256 = sha256Hex(b.rule.yaml); }).cert;
    expect(verifyBundle(bundle, a.publicKey, t3, pub).some((c) => c.name === "certificate binding" && !c.ok)).toBe(true);
    // Envelope payload altered.
    const t4 = structuredClone(bundle); t4.envelope.payload = b64encode(utf8ToBytes("{}"));
    expect(verifyBundle(t4, a.publicKey, cert, pub)[0]!.ok).toBe(false);
    // Wrong attestation key.
    expect(verifyBundle(bundle, testKey(71).publicKey, cert, pub)[0]!.ok).toBe(false);
    // The digest ignores the embedded certificate but covers the envelope.
    expect(bundleDigest(bundle)).toBe(bundleDigest({ envelope: bundle.envelope }));
    expect(bundleDigest(t4)).not.toBe(bundleDigest(bundle));
  });
});

describe("end to end: log, witness, proof package, verifier", () => {
  function world() {
    const logKey = testKey(1), attKey = testKey(70);
    const log = new TransparencyLog({ origin: "mithridate.example/log", secretKey: logKey.secretKey });
    const w = new Witness({ name: "mithridate.example/witness-1", secretKey: testKey(50).secretKey, logs: [{ origin: log.origin, vkey: log.vkey }], now: () => 1_700_000_000 });
    const certs = Array.from({ length: 5 }, (_, i) => makeCert(`4444444${i}-4444-4444-8444-444444444444`));
    const published = certs.map(({ cert }) => publishRule(log, cert, { secretKey: attKey.secretKey }));
    const note = w.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 0, proof: [] }).note;
    const keys: TrustedKeys = { log: log.vkey, witnesses: [w.vkey], witnessQuorum: 1, attestation: bytesToHex(attKey.publicKey), certificate: certs[0]!.pub, origin: log.origin };
    return { log, w, certs, published, note, keys, attKey };
  }
  it("verifies every entry, offline, from the package and the trusted keys alone", () => {
    const { log, published, note, keys } = world();
    for (const p of published) {
      const pkg = buildProofPackage(log, p.bundle, p.index, note, log.size);
      const r = verifyProofPackage(JSON.parse(JSON.stringify(pkg)), keys);
      expect(r.ok, JSON.stringify(r.checks.filter((c) => !c.ok))).toBe(true);
    }
  });
  it("fails closed: tampered bundle, certificate, proof, checkpoint, missing witness, wrong keys", () => {
    const { log, published, note, keys, certs } = world();
    const p = published[2]!;
    const pkg = buildProofPackage(log, p.bundle, p.index, note, log.size);
    const j = () => JSON.parse(JSON.stringify(pkg)) as typeof pkg;
    expect(verifyProofPackage(pkg, keys).ok).toBe(true);
    const a = j(); a.bundle.envelope.payload = a.bundle.envelope.payload.slice(0, -4) + "AAAA";
    expect(verifyProofPackage(a, keys).ok).toBe(false);
    const b = j(); b.bundle.certificate!.body.gate.verdict = "enforce";
    expect(verifyProofPackage(b, keys).ok).toBe(false);
    const c = j(); c.inclusion.hashes[0] = b64encode(new Uint8Array(32));
    expect(verifyProofPackage(c, keys).ok).toBe(false);
    const d = j(); d.checkpoint = d.checkpoint.replace(/\n\d+\n/, "\n999\n");
    expect(verifyProofPackage(d, keys).ok).toBe(false);
    const e = j(); e.inclusion.index = 3;
    expect(verifyProofPackage(e, keys).ok).toBe(false);
    // The log signed it but no witness did: quorum fails.
    expect(verifyProofPackage({ ...j(), checkpoint: log.signedCheckpoint() }, keys).ok).toBe(false);
    expect(verifyProofPackage({ ...j(), checkpoint: log.signedCheckpoint() }, { ...keys, witnessQuorum: 0 }).ok).toBe(true);
    // Wrong keys.
    expect(verifyProofPackage(j(), { ...keys, attestation: bytesToHex(testKey(9).publicKey) }).ok).toBe(false);
    expect(verifyProofPackage(j(), { ...keys, origin: "evil/log" }).ok).toBe(false);
    // A bundle in a log that was never given it: leaf not in tree.
    const stranger = makeCert("55555555-5555-4555-8555-555555555555").cert;
    const strangerBundle = attestRule(stranger, { secretKey: testKey(70).secretKey });
    const s = { ...j(), bundle: strangerBundle };
    expect(verifyProofPackage(s, keys).checks.find((x) => x.name === "inclusion proof")!.ok).toBe(false);
    expect(logEntryData(strangerBundle)).not.toEqual(logEntryData(p.bundle));
    expect(certs.length).toBe(5);
  });
  it("proves append-only growth between two checkpoints and catches a rewrite", () => {
    const { log, published, note, keys, attKey } = world();
    const old = note, oldSize = log.size;
    publishRule(log, makeCert("66666666-6666-4666-8666-666666666666").cert, { secretKey: attKey.secretKey });
    const now = log.signedCheckpoint();
    expect(verifyCheckpointConsistency(old, now, log.consistencyProof(oldSize), keys.log).ok).toBe(true);
    // A rewritten log (entry 1 replaced) cannot produce a proof from the old checkpoint.
    const rewritten = new TransparencyLog({ origin: log.origin, secretKey: testKey(1).secretKey });
    log.entries().forEach((e, i) => rewritten.append(i === 1 ? utf8ToBytes("replaced") : e));
    expect(verifyCheckpointConsistency(old, rewritten.signedCheckpoint(), rewritten.consistencyProof(oldSize), keys.log).ok).toBe(false);
    expect(published.length).toBe(5);
  });
});

const certDir = fileURLToPath(new URL("../../engine/out/certificates/", import.meta.url));
describe.skipIf(!existsSync(certDir))("the engine's real certificates", () => {
  it("attest, log and verify (certificate signature checked against the key the engine published)", () => {
    const files = readdirSync(certDir).filter((f) => f.endsWith(".json"));
    expect(files.length).toBeGreaterThan(0);
    const log = new TransparencyLog({ origin: "mithridate.example/log", secretKey: testKey(1).secretKey });
    const att = testKey(70);
    const pubs: Record<string, string> = {};
    const items = files.map((f) => {
      const cert = JSON.parse(readFileSync(certDir + f, "utf8")) as CertificateLike;
      pubs[f] = cert.publicKey;
      return { cert, ...publishRule(log, cert, { secretKey: att.secretKey }) };
    });
    const note = log.signedCheckpoint();
    for (const it of items) {
      const pkg = buildProofPackage(log, it.bundle, it.index, note, log.size);
      const r = verifyProofPackage(pkg, { log: log.vkey, attestation: bytesToHex(att.publicKey), certificate: it.cert.publicKey });
      expect(r.ok, JSON.stringify(r.checks)).toBe(true);
      expect(hexToBytes(it.cert.signature).length).toBe(64);
    }
  });
});
