import { describe, expect, it } from "vitest";
import { generateKeyPair, signCertificate, verifyCertificate, verifyCertificateDetailed } from "../src/cert/index.ts";
import { appendLedger, verifyLedger, verifyLedgerDetailed } from "../src/cert/ledger.ts";
import type { CertificateBody, LedgerEntry } from "../src/types.ts";
import { canonicalJson, sha256Hex } from "../src/util/hash.ts";

function fixtureBody(): CertificateBody {
  const yaml = "title: fixture\n";
  return JSON.parse(JSON.stringify({
    schema: "mithridate.certificate/1",
    engine: { name: "mithridate-engine", version: "test" },
    rule: { id: "00000000-0000-4000-8000-000000000001", title: "fixture", sha256: sha256Hex(yaml), yaml },
    incident: { sha256: "ab", events: 1, seedEventIds: ["fixture-1"], technique: null, source: "fixture", derivedFrom: [], policy: "reported" },
    corpus: { files: [{ name: "fixture", sha256: "cd", events: 3 }], rulesetSha256: "ef", rulesetRules: 1, baselineDigest: "01" },
    seeds: { response: 1, trainingSeeds: [1], certificateSeeds: [2], heldOutFamily: "case", trainingFamilies: ["rename"] },
    selection: { generations: 1, populationSize: 1, candidatesBorn: 1, destroyedSelf: 0, destroyedInvalid: 0 },
    model: { id: "none", promptSha256: null },
    metrics: { seedEvents: { total: 1, caught: 1, recall: 1, ids: ["fixture-1"] }, holdout: { events: 100, hits: 0 } },
    gate: { verdict: "shadow", reasons: [], checks: [], configSha256: "00" },
    time: "2026-01-01T00:00:00.000Z",
  })) as CertificateBody;
}

describe("certificates", () => {
  it("sign and verify over canonical JSON", () => {
    const kp = generateKeyPair();
    const c = signCertificate(fixtureBody(), kp.secretKey);
    expect(verifyCertificate(c, kp.publicKey)).toBe(true);
    expect(c.bodySha256).toBe(sha256Hex(canonicalJson(c.body)));
  });

  it("detect tampering with a metric, the rule text, or the key", () => {
    const kp = generateKeyPair();
    const c = signCertificate(fixtureBody(), kp.secretKey);
    const metric = structuredClone(c);
    (metric.body.metrics as unknown as { holdout: { hits: number } }).holdout.hits = 0.5;
    expect(verifyCertificateDetailed(metric, kp.publicKey)).toMatchObject({ ok: false });
    const rule = structuredClone(c);
    rule.body.rule.yaml = "title: changed\n";
    expect(verifyCertificate(rule, kp.publicKey)).toBe(false);
    const forged = structuredClone(c);
    forged.body.gate.verdict = "reject";
    forged.bodySha256 = sha256Hex(canonicalJson(forged.body));
    expect(verifyCertificate(forged, kp.publicKey)).toBe(false);
    expect(verifyCertificate(c, generateKeyPair().publicKey)).toBe(false);
  });

  it("canonical JSON ignores key order and rejects non-finite numbers", () => {
    expect(canonicalJson({ b: 1, a: [2, { d: 3, c: 4 }] })).toBe(canonicalJson({ a: [2, { c: 4, d: 3 }], b: 1 }));
    expect(() => canonicalJson({ x: NaN })).toThrow();
  });
});

describe("ledger", () => {
  const build = () => {
    const log: LedgerEntry[] = [];
    for (let i = 0; i < 5; i++) appendLedger(log, { kind: "event", data: { i }, time: `2026-01-01T00:00:0${i}.000Z` });
    return log;
  };

  it("verifies an intact chain", () => {
    expect(verifyLedger(build())).toBe(true);
  });

  it("detects edits, deletions and reordering", () => {
    const edited = build();
    edited[2] = { ...edited[2]!, data: { i: 99 } };
    expect(verifyLedgerDetailed(edited)).toMatchObject({ ok: false, firstBad: 2 });
    const deleted = build();
    deleted.splice(1, 1);
    expect(verifyLedger(deleted)).toBe(false);
    const swapped = build();
    [swapped[1], swapped[2]] = [swapped[2]!, swapped[1]!];
    expect(verifyLedger(swapped)).toBe(false);
    const rehashed = build();
    rehashed[3] = { ...rehashed[3]!, data: { i: 7 } };
    rehashed[3].hash = sha256Hex(canonicalJson({ seq: 3, time: rehashed[3].time, kind: "event", data: { i: 7 }, prevHash: rehashed[3].prevHash }));
    expect(verifyLedgerDetailed(rehashed)).toMatchObject({ ok: false, firstBad: 4 });
  });
});
