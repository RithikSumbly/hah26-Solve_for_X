// Round 7: Summiting the Pyramid levels, the base-rate projection, and old certificates. The rules
// here are hand-written fixtures, one per level the mapping table assigns.
import { describe, expect, it } from "vitest";
import { toADS } from "../src/cert/ads.ts";
import { generateKeyPair, signCertificate, verifyCertificate } from "../src/cert/index.ts";
import { createContext } from "../src/context.ts";
import { BASE_RATE_VOLUMES, baseRateOf, projectBaseRate } from "../src/baserate.ts";
import { respond, type ImmuneContext, type ResponseSummary } from "../src/respond.ts";
import { parseSigma } from "../src/sigma/parse.ts";
import { STP_FIELD_TABLE, scoreStp, stpSummary } from "../src/stp.ts";
import type { ProcEvent } from "../src/types.ts";
import { fixtureBenign, fixtureIncident } from "./fixtures/corpus.ts";

const rule = (detection: string) =>
  `title: Fixture\nid: 00000000-0000-4000-8000-000000000071\nlevel: medium\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n${detection}`;
const score = (detection: string) => scoreStp(parseSigma(rule(detection)));

describe("STP scoring on hand-made rules", () => {
  it("Level 1: Image, ParentImage, User, Hashes, ProcessId", () => {
    for (const f of ["Image|endswith: '\\a.exe'", "ParentImage|endswith: '\\a.exe'", "User: bob", "Hashes|contains: 'MD5=AA'", "ProcessId: 4"]) {
      const s = score(`  sel:\n    ${f}\n  condition: sel\n`);
      expect([s.level, s.levelMax]).toEqual([1, 1]);
      expect(s.ambiguous).toEqual([]);
    }
  });

  it("Level 2 to 3 interval: CommandLine, ParentCommandLine, OriginalFileName, IntegrityLevel (the STP pages disagree)", () => {
    for (const f of ["CommandLine|contains: ' -x '", "ParentCommandLine|contains: 'q'", "OriginalFileName: 'cmd.exe'", "IntegrityLevel: High"]) {
      const s = score(`  sel:\n    ${f}\n  condition: sel\n`);
      expect([s.level, s.levelMax]).toEqual([2, 3]);
      expect(s.ambiguous.map((a) => a.status)).toEqual(["ambiguous"]);
      expect(s.limiter.field).toBe(f.split(/[|:]/)[0]);
    }
  });

  it("unmapped fields (Company, Description) score the whole interval 1 to 5 and say so", () => {
    const s = score("  sel:\n    Company: Microsoft\n  condition: sel\n");
    expect([s.level, s.levelMax]).toEqual([1, 5]);
    expect(s.ambiguous[0]).toMatchObject({ field: "Company", status: "unmapped" });
    expect(STP_FIELD_TABLE.find((r) => r.field === "Company")!.cite).toEqual([]);
  });

  it("AND takes the minimum and names the limiting observable", () => {
    const s = score("  sel:\n    CommandLine|contains: ' -enc '\n    Image|endswith: '\\powershell.exe'\n  condition: sel\n");
    expect([s.level, s.levelMax]).toEqual([1, 1]);
    expect(s.limiter).toMatchObject({ field: "Image", item: "Image|endswith", value: "*\\powershell.exe" });
    expect(stpSummary(s)).toContain("Image|endswith");
  });

  it("OR takes the maximum", () => {
    const s = score("  a:\n    Image|endswith: '\\a.exe'\n  b:\n    CommandLine|contains: 'zz'\n  condition: a or b\n");
    expect([s.level, s.levelMax]).toEqual([2, 3]);
    expect(s.limiter.field).toBe("CommandLine");
    const l = score("  s:\n    - Image|endswith: '\\a.exe'\n    - CommandLine|contains: 'zz'\n  condition: s\n");
    expect(l.level).toBe(2);
    const o = score("  a1:\n    Image|endswith: '\\a.exe'\n  a2:\n    CommandLine|contains: 'zz'\n  condition: 1 of a*\n");
    expect(o.level).toBe(2);
    const all = score("  a1:\n    Image|endswith: '\\a.exe'\n  a2:\n    CommandLine|contains: 'zz'\n  condition: all of a*\n");
    expect(all.level).toBe(1);
  });

  it("NOT keeps the observable's level, and a negated AND becomes an OR", () => {
    const n = score("  sel:\n    CommandLine|contains: 'zz'\n  f:\n    Image|endswith: '\\a.exe'\n  condition: sel and not f\n");
    expect(n.level).toBe(1); // sel (2) AND not f (1)
    const ab = score("  sel:\n    CommandLine|contains: 'zz'\n  c:\n    Image|endswith: '\\a.exe'\n  d:\n    ParentCommandLine|contains: 'q'\n  condition: sel and not (c and d)\n");
    // not (c and d) = not c or not d = max(1, 2) = 2; AND with sel (2) = 2
    expect(ab.level).toBe(2);
    const direct = score("  sel:\n    CommandLine|contains: 'zz'\n  f:\n    Image|endswith: '\\a.exe'\n    ParentImage|endswith: '\\b.exe'\n  condition: sel and not f\n");
    expect(direct.level).toBe(1);
  });

  it("fieldref takes the lower of the two fields; a field outside the schema is unmapped", () => {
    const r = score("  sel:\n    OriginalFileName|fieldref: Image\n  condition: sel\n");
    expect(r.level).toBe(1);
    const u = score("  sel:\n    FooBar: x\n  condition: sel\n");
    expect(u.ambiguous[0]!.status).toBe("unmapped");
  });

  it("every row of the table cites a source or says it is unmapped", () => {
    for (const r of STP_FIELD_TABLE) {
      if (r.status === "unmapped") expect(r.cite).toEqual([]);
      else for (const c of r.cite) expect(c).toMatch(/^https:\/\/center-for-threat-informed-defense\.github\.io\/summiting-the-pyramid\//);
      expect(r.lo).toBeLessThanOrEqual(r.hi);
    }
  });
});

describe("base-rate bound", () => {
  it("k = 0 is the rule of three", () => {
    const p = projectBaseRate(0, 3000, 1_000_000);
    expect(p.upper95Method).toBe("rule-of-three");
    expect(p.upper95).toBeCloseTo(0.001, 12);
    expect(p.falseAlertsPerDayUpper).toBeCloseTo(1000, 6);
  });

  it("k > 0 is the exact Clopper-Pearson bound (values from scipy.stats.beta.ppf(0.95, k+1, n-k))", () => {
    const known: [number, number, number][] = [
      [1, 10, 0.39416330243650466],
      [5, 100, 0.1022533776432745],
      [2, 50, 0.12061415542204412],
      [1, 1000, 0.004734993575499777],
    ];
    for (const [k, n, want] of known) {
      const p = projectBaseRate(k, n, 100_000);
      expect(p.upper95Method).toBe("clopper-pearson");
      expect(p.upper95!).toBeCloseTo(want, 9);
      expect(p.falseAlertsPerDayUpper!).toBeCloseTo(want * 100_000, 4);
    }
  });

  it("is linear in events per day, rejects bad input, gives no bound for an empty holdout", () => {
    expect(projectBaseRate(2, 50, 2000).falseAlertsPerDayUpper!).toBeCloseTo(2 * projectBaseRate(2, 50, 1000).falseAlertsPerDayUpper!, 9);
    expect(() => projectBaseRate(0, 10, -1)).toThrow(RangeError);
    expect(() => projectBaseRate(11, 10, 5)).toThrow(RangeError);
    expect(projectBaseRate(0, 0, 1000).falseAlertsPerDayUpper).toBeNull();
    expect(baseRateOf({ hits: 0, events: 0 }).upper95).toBeNull();
    expect(baseRateOf({ hits: 1, events: 10 }).projections.map((x) => x.eventsPerDay)).toEqual([...BASE_RATE_VOLUMES]);
  });
});

const GATE = { seedRecallMin: 1, mutantRecallMin: 0.7, minMutantsTested: 10, requireEveryFamilyReported: true, holdoutHitsMax: 0, holdoutMinEvents: 50, requireNewCoverage: true, runtimeShareMax: 1000 };
async function run(incident: ProcEvent[], ctx: ImmuneContext): Promise<ResponseSummary> {
  const gen = respond(incident, ctx);
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

describe("certificate fields and ADS sections", () => {
  it("new certificates carry stp and baseRate, the ADS shows both, and old certificates still verify", async () => {
    const kp = generateKeyPair();
    const ctx = createContext({ seed: 1, benignTrain: fixtureBenign(180, "train"), benignHoldout: fixtureBenign(90, "holdout", 3), rules: [], signingKey: kp.secretKey, gate: GATE });
    const s = await run(fixtureIncident(), ctx);
    const body = s.body!;
    expect(body.stp).toMatchObject({ method: "stp-levels-v1" });
    expect(body.stp!.level).toBe(scoreStp(parseSigma(body.rule.yaml)).level);
    expect(body.baseRate).toMatchObject({ events: 90, hits: body.metrics.holdout.hits });
    const cert = signCertificate(body, kp.secretKey);
    expect(verifyCertificate(cert, kp.publicKey)).toBe(true);
    const ads = toADS(body.rule.yaml, cert);
    expect(ads).toContain("## What the holdout result means at your volume");
    expect(ads).toContain("upper bound from lab data");
    expect(ads).toContain("Shadow mode on your own events");
    expect(ads).toContain("## Robustness (Summiting the Pyramid)");
    expect(ads).toContain("Limiting observable:");
    expect(ads).not.toContain("signed before the score");

    // An old certificate: the same body without the new fields, signed. It verifies, and the ADS computes both sections at render time and says so.
    const old = structuredClone(body);
    delete old.stp;
    delete old.baseRate;
    const oldCert = signCertificate(old, kp.secretKey);
    expect(verifyCertificate(oldCert, kp.publicKey)).toBe(true);
    const oldAds = toADS(old.rule.yaml, oldCert);
    expect(oldAds).toContain("## What the holdout result means at your volume");
    expect(oldAds).toContain("signed before the projection was part of it");
    expect(oldAds).toContain("signed before the score was part of it");
    // The new fields are inside the signature: tampering is detected.
    const tampered = structuredClone(cert);
    tampered.body.stp!.level = 5;
    expect(verifyCertificate(tampered, kp.publicKey)).toBe(false);
  });
});
