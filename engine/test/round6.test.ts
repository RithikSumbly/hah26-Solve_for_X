// Round 6: field-comparison genes (renamed binaries), per-family recall and blind-family warnings
// in the certificate, the certificate scope section of the ADS, and ATT&CK technique tags. Events
// and rules here are hand-written fixtures, labelled as such.
import { describe, expect, it } from "vitest";
import { attackTags } from "../src/attack.ts";
import { toADS } from "../src/cert/ads.ts";
import { generateKeyPair, signCertificate, verifyCertificate } from "../src/cert/index.ts";
import { createContext } from "../src/context.ts";
import { familyRecallOf, respond, type ImmuneContext, type ResponseSummary } from "../src/respond.ts";
import { compileRule } from "../src/sigma/compile.ts";
import { genomeFromYaml } from "../src/sigma/genome.ts";
import { parseSigma } from "../src/sigma/parse.ts";
import { loadRuleset } from "../src/sigma/ruleset.ts";
import { canonicalGenomeKey, renderRule } from "../src/sigma/render.ts";
import type { CertificateBody, Genome, ProcEvent } from "../src/types.ts";
import { fixtureBenign, fixtureIncident, FIXTURE_RULES } from "./fixtures/corpus.ts";

const GATE = { seedRecallMin: 1, mutantRecallMin: 0.7, minMutantsTested: 10, requireEveryFamilyReported: true, holdoutHitsMax: 0, holdoutMinEvents: 50, requireNewCoverage: true, runtimeShareMax: 1000 };
const train = fixtureBenign(180, "train");
const holdout = fixtureBenign(90, "holdout", 3);
const META = { id: "00000000-0000-4000-8000-000000000042", title: "t", description: "d", author: "a", tags: [] as string[], level: "medium" as const, falsepositives: [] as string[] };

async function run(incident: ProcEvent[], ctx: ImmuneContext): Promise<ResponseSummary> {
  const gen = respond(incident, ctx);
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

/** Fixture: cmd.exe copied to a user folder under another name. Its command line carries no behaviour of its own. */
function renamed(): ProcEvent[] {
  return ["notepad.exe", "svchost.exe"].map((name, i) => ({
    id: `fixture-renamed-${i}`,
    UtcTime: "2026-01-01 00:00:01.000",
    Computer: "FIXTURE-HOST-A",
    User: "FIXTURE\\alice",
    Image: `C:\\Users\\Public\\${name}`,
    OriginalFileName: "Cmd.Exe",
    CommandLine: `C:\\Users\\Public\\${name} /B`,
    ParentImage: "C:\\Windows\\explorer.exe",
    _source: "fixture",
    _label: "attack" as const,
    _technique: null,
  }));
}

describe("field-comparison gene (renamed binary)", () => {
  const genome: Genome = { clauses: [{ genes: [{ field: "OriginalFileName", modifiers: ["mismatch"], values: ["Cmd.Exe", "wscript.exe"] }] }, { genes: [{ field: "CommandLine", modifiers: ["contains"], values: ["/B"] }] }] };

  it("renders as plain Sigma (selection and not filter), evaluates correctly and round-trips", () => {
    const yaml = renderRule(META, genome);
    expect(yaml).toContain("OriginalFileName: 'Cmd.Exe'");
    expect(yaml).toContain("Image|endswith: '\\wscript.exe'");
    expect(yaml).not.toContain("fieldref");
    expect(yaml).toMatch(/condition: .*\(\(mismatch1 and not filter_mismatch1\) or \(mismatch2 and not filter_mismatch2\)\)/);
    const rule = compileRule(parseSigma(yaml));
    const base = { id: "x", UtcTime: "", Image: "", CommandLine: "x /B", _source: "fixture", _label: "attack" as const };
    expect(rule.test({ ...base, Image: "C:\\Temp\\lsass.exe", OriginalFileName: "CMD.EXE" })).toBe(true);
    expect(rule.test({ ...base, Image: "C:\\Temp\\x.exe", OriginalFileName: "wscript.exe" })).toBe(true);
    expect(rule.test({ ...base, Image: "C:\\Windows\\System32\\cmd.exe", OriginalFileName: "Cmd.Exe" })).toBe(false);
    expect(rule.test({ ...base, Image: "C:\\WINDOWS\\SYSTEM32\\CMD.EXE", OriginalFileName: "Cmd.Exe" })).toBe(false);
    expect(rule.test({ ...base, Image: "C:\\Temp\\x.exe", OriginalFileName: "reg.exe" })).toBe(false);
    expect(rule.test({ ...base, Image: "C:\\Temp\\x.exe", OriginalFileName: "Cmd.Exe", CommandLine: "other" })).toBe(false);
    // Read back, a multi-value gene is one gene per value (the same OR); the order of clauses is the rule's.
    const split: Genome = { clauses: [{ genes: [{ field: "OriginalFileName", modifiers: ["mismatch"], values: ["Cmd.Exe"] }, { field: "OriginalFileName", modifiers: ["mismatch"], values: ["wscript.exe"] }] }, genome.clauses[1]!] };
    expect(canonicalGenomeKey(genomeFromYaml(yaml))).toBe(canonicalGenomeKey(split));
    const single: Genome = { clauses: [{ genes: [{ field: "OriginalFileName", modifiers: ["mismatch"], values: ["Cmd.Exe"] }] }] };
    expect(genomeFromYaml(renderRule(META, single))).toEqual(single);
  });

  it("breeds a rule for a renamed binary that no command-line behaviour could anchor, and the rule survives the held-out family", async () => {
    const kp = generateKeyPair();
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, signingKey: kp.secretKey, gate: GATE });
    const s = await run(renamed(), ctx);
    expect(s.yaml).not.toBeNull();
    expect(s.yaml).toContain("OriginalFileName: 'Cmd.Exe'");
    expect(s.yaml).toContain("Image|endswith: '\\Cmd.Exe'");
    expect(s.metrics!.seedEvents.caught).toBe(2);
    expect(s.metrics!.mutants.all.recall).toBe(1);
    expect(s.metrics!.mutants.heldOutFamily).not.toBeNull();
    expect(s.metrics!.holdout.hits).toBe(0);
    expect(s.verdict).toBe("shadow");
    expect(verifyCertificate(s.certificate!, kp.publicKey)).toBe(true);
    // The same rule does not fire on the benign cmd.exe of the fixture corpus.
    expect([...train, ...holdout].some((e) => s.rule!.test(e))).toBe(false);
  });

  it("is destroyed by negative selection when self runs a program under a name that differs from its PE name", async () => {
    // Self also holds a benign renamed cmd.exe: the mismatch gene fires on it and dies; nothing else anchors the seeds.
    const selfWithRename = [...train, ...renamed().map((e, i) => ({ ...e, id: `fixture-self-${i}`, _label: "benign" as const, _source: "fixture", Image: "C:\\Tools\\mycmd.exe", CommandLine: "C:\\Tools\\mycmd.exe /B" }))];
    const ctx = createContext({ seed: 1, benignTrain: selfWithRename, benignHoldout: holdout, rules: FIXTURE_RULES, gate: GATE });
    const s = await run(renamed(), ctx);
    expect(s.yaml === null || !s.yaml.includes("mismatch")).toBe(true);
  });
});

describe("per-family recall in the certificate", () => {
  it("is present, additive, and an old certificate (without the new fields) still verifies and renders", async () => {
    const kp = generateKeyPair();
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, signingKey: kp.secretKey, gate: GATE });
    const s = await run(fixtureIncident(), ctx);
    const b = s.body!;
    expect(b.familyRecall!.perFamily.length).toBeGreaterThan(0);
    for (const f of b.familyRecall!.perFamily) {
      expect(f.tested).toBeGreaterThan(0);
      expect(f.recall).toBe(f.caught / f.tested);
    }
    expect(b.familyRecall!.perFamily.map((f) => f.family).sort()).toEqual(b.metrics.mutants.perFamily.filter((f) => f.tested > 0).map((f) => f.family).sort());
    expect(verifyCertificate(s.certificate!, kp.publicKey)).toBe(true);
    // An older certificate: same body without the round 6 fields, signed the way it always was.
    const { familyRecall: _f, scope: _s, attack: _a, ...old } = b;
    void _f; void _s; void _a;
    const oldCert = signCertificate(old as CertificateBody, kp.secretKey);
    expect(verifyCertificate(oldCert, kp.publicKey)).toBe(true);
    const ads = toADS(old.rule.yaml, oldCert);
    expect(ads).toContain("## When this certificate stops applying");
    expect(ads).toContain("written before host lists were recorded");
    expect(ads).not.toContain("WARNING blind family");
  });

  it("names a blind family in the certificate and the ADS and leaves the verdict alone", async () => {
    const kp = generateKeyPair();
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, signingKey: kp.secretKey, gate: GATE });
    const s = await run(fixtureIncident(), ctx);
    const body = structuredClone(s.body!);
    const fam = body.metrics.mutants.perFamily.find((f) => f.tested > 0)!;
    fam.caught = 0;
    fam.recall = 0;
    body.familyRecall = familyRecallOf(body.metrics);
    expect(body.familyRecall.blindFamilies).toEqual([fam.family]);
    expect(body.familyRecall.warnings[0]).toContain(`blind family: ${fam.family}`);
    const cert = signCertificate(body, kp.secretKey);
    expect(cert.body.gate.verdict).toBe(s.body!.gate.verdict);
    const ads = toADS(body.rule.yaml, cert);
    expect(ads).toContain(`WARNING blind family: ${fam.family}`);
    expect(ads).toContain("Blind: blind family:");
    expect(s.body!.familyRecall!.blindFamilies).toEqual([]);
  });
});

describe("certificate scope section", () => {
  it("is generated from the run's own data, with no number that is not in the certificate", async () => {
    const kp = generateKeyPair();
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, signingKey: kp.secretKey, gate: GATE });
    const s = await run(fixtureIncident(), ctx);
    const ads = toADS(s.body!.rule.yaml, s.certificate!);
    const section = ads.slice(ads.indexOf("## When this certificate stops applying"), ads.indexOf("## Validation"));
    const raw = (xs: ProcEvent[]) => xs.reduce((n, e) => n + (e._count ?? 1), 0);
    expect(section).toContain("Sysmon EID 1, Windows");
    expect(section).toContain(`270 unique events, split 180 training (${raw(train)} raw occurrences, 1 host) and 90 holdout (${raw(holdout)} raw occurrences, 1 host, none of them in training)`);
    expect(section).toContain("Training hosts: FIXTURE-HOST-A. Holdout hosts: FIXTURE-HOST-B.");
    expect(section).toContain(`Engine: mithridate-engine ${s.body!.engine.version}`);
    expect(section).toContain("The telemetry is not Sysmon EID 1 on Windows");
    expect(section).toContain("benign baseline is materially different");
    expect(section).toContain("matching semantics change");
    expect(section).toContain("recall is lower than in the Validation table");
    for (const f of s.body!.scope!.familiesTested) expect(section).toContain(f);
    expect(s.body!.scope!.baseline.train.hosts).toEqual(["FIXTURE-HOST-A"]);
    expect(s.body!.scope!.baseline.holdout.hosts).toEqual(["FIXTURE-HOST-B"]);
  });
});

describe("ATT&CK technique tags", () => {
  const unlabelled = (): ProcEvent[] => fixtureIncident().map((e) => ({ ...e, _technique: null }));

  it("intel runs take the technique ids of the report's TDO, and the certificate says so", async () => {
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, gate: GATE });
    const s = await run(unlabelled(), { ...ctx, attackTechniques: ["T1087.001", "T1018"] });
    expect(s.yaml).toContain("  - attack.t1087.001\n  - attack.t1018\n");
    expect(s.body!.attack).toEqual({ techniques: ["T1087.001", "T1018"], source: "intel-tdo" });
    const ads = toADS(s.body!.rule.yaml, { body: s.body!, bodySha256: "", keyId: "", alg: "Ed25519" as const, publicKey: "", signature: "" });
    expect(ads).toContain("taken from the threat report's own text");
  });

  it("other runs take the tags of the SigmaHQ rules that fire on the seed events", async () => {
    const tagged = (id: string, tags: string[], img: string) => ({
      path: `fixture_${id}.yml`,
      text: `title: Fixture ${id}\nid: 00000000-0000-4000-8000-0000000000${id}\nlevel: medium\ntags:\n${tags.map((t) => `  - ${t}`).join("\n")}\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  selection:\n    Image|endswith: '${img}'\n  condition: selection\n`,
    });
    const rules = [
      tagged("c1", ["attack.execution", "attack.t1059.001"], "\\powershell.exe"),
      tagged("c2", ["attack.t1059.001", "attack.t1027"], "\\powershell.exe"),
      tagged("c3", ["attack.t1218"], "\\mshta.exe"),
    ];
    const rs = loadRuleset(rules);
    const t = attackTags(unlabelledSeeds(), rs);
    expect(t).toEqual({ techniques: ["T1059.001", "T1027"], source: "sigmahq", viaRules: ["00000000-0000-4000-8000-0000000000c1", "00000000-0000-4000-8000-0000000000c2"] });
    // Through respond() (benchmarkKnown breeds a comparison rule although the ruleset already catches the incident).
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules, gate: GATE });
    const s = await run(unlabelledSeeds(), { ...ctx, benchmarkKnown: true });
    expect(s.yaml).toContain("  - attack.t1059.001\n  - attack.t1027\n");
    expect(s.body!.attack).toMatchObject({ source: "sigmahq", techniques: ["T1059.001", "T1027"] });
    expect(s.body!.attack!.viaRules).toEqual(["00000000-0000-4000-8000-0000000000c1", "00000000-0000-4000-8000-0000000000c2"]);
    // No label, no TDO, no firing rule: no tag.
    expect(attackTags(unlabelledSeeds(), loadRuleset([rules[2]!]))).toBeNull();
  });

  it("a dataset label keeps working as before, and tags never change the rule id", async () => {
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, gate: GATE });
    const labelled = await run(fixtureIncident(), ctx);
    expect(labelled.body!.attack).toEqual({ techniques: ["T1059.001"], source: "incident-label" });
    expect(labelled.yaml).toContain("  - attack.t1059.001\n");
    const none = await run(unlabelled(), ctx);
    const intel = await run(unlabelled(), { ...ctx, attackTechniques: ["T1059.001"] });
    expect(none.yaml).not.toContain("tags:");
    expect(intel.yaml).toContain("tags:");
    expect(none.ruleId).toBe(intel.ruleId);
    expect(none.body!.rule.sha256).not.toBe(intel.body!.rule.sha256);
    // Same detection: only the tags block differs.
    expect(intel.yaml!.replace(/tags:\n(  - .*\n)+/, "")).toBe(none.yaml);
  });
});

function unlabelledSeeds(): ProcEvent[] {
  return fixtureIncident().map((e) => ({ ...e, _technique: null }));
}
