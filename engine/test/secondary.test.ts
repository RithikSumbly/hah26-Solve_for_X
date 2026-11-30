// Secondary immune response, the visitor's dose path, memory genomes, and the worker messages.
// Fixture data only (test/fixtures), labelled as fixtures.
import { describe, expect, it } from "vitest";
import { createContext } from "../src/context.ts";
import { respond, type ImmuneContext } from "../src/respond.ts";
import { evaluateVariant, memoryFromSummary, qualityPass, respondSecondary, variantEvent, type MemoryAntibody, type SecondarySummary } from "../src/secondary.ts";
import { genomeFromYaml } from "../src/sigma/genome.ts";
import { compileRule } from "../src/sigma/compile.ts";
import { parseSigma } from "../src/sigma/parse.ts";
import { canonicalGenomeKey, renderRule, type RuleMeta } from "../src/sigma/render.ts";
import { generateKeyPair, verifyCertificate } from "../src/cert/index.ts";
import type { Genome, ImmuneEvent, ProcEvent } from "../src/types.ts";
import { fixtureBenign, fixtureIncident, FIXTURE_RULES, FIXTURE_SCRIPT } from "./fixtures/corpus.ts";
import { psEncode } from "../src/util/encoding.ts";

const train = fixtureBenign(180, "train");
const holdout = fixtureBenign(90, "holdout", 3);
// runtimeShareMax is loose because the fixture ruleset has a single rule: any regex candidate costs
// several times that one rule, and since round 3 only a rule the gate releases is signed.
const GATE = { seedRecallMin: 1, mutantRecallMin: 0.7, minMutantsTested: 10, requireEveryFamilyReported: true, holdoutHitsMax: 0, holdoutMinEvents: 50, requireNewCoverage: true, runtimeShareMax: 1000 };

const META: RuleMeta = { id: "00000000-0000-4000-8000-0000000000cc", title: "fixture memory", description: "fixture", author: "fixture", tags: [], level: "medium", falsepositives: [] };

/** A memory antibody that binds the fixture incident but not its "-e" spelling. */
function fixtureMemory(): MemoryAntibody {
  const genome: Genome = {
    clauses: [
      { genes: [{ field: "CommandLine", modifiers: ["contains"], values: ["-enc"] }] },
      { genes: [{ field: "ParentImage", modifiers: ["endswith"], values: ["\\WINWORD.EXE"] }] },
    ],
  };
  return { yaml: renderRule(META, genome), seeds: fixtureIncident(), ruleId: META.id, genome, certificateSha256: null, exposures: 1 };
}

function escapedVariant(): ProcEvent {
  const base = fixtureIncident()[0]!;
  return variantEvent(base, `powershell.exe -nop -w hidden -e ${psEncode(FIXTURE_SCRIPT)}`);
}

async function collect<T>(gen: AsyncGenerator<ImmuneEvent, T>): Promise<{ events: ImmuneEvent[]; summary: T }> {
  const events: ImmuneEvent[] = [];
  for (;;) {
    const r = await gen.next();
    if (r.done) return { events, summary: r.value };
    events.push(r.value);
  }
}

describe("memory genomes", () => {
  it("reads back every shape renderRule writes (merged |all, alternatives, re, windash, base64offset)", () => {
    const genomes: Genome[] = [
      { clauses: [{ genes: [{ field: "CommandLine", modifiers: ["contains"], values: ["a"] }] }, { genes: [{ field: "CommandLine", modifiers: ["contains"], values: ["b*c?"] }] }] },
      {
        clauses: [
          { genes: [{ field: "Image", modifiers: ["endswith"], values: ["\\x.exe"] }, { field: "OriginalFileName", modifiers: [], values: ["x.exe"] }] },
          { genes: [{ field: "CommandLine", modifiers: ["re", "i"], values: ["a\\^?b"] }] },
          { genes: [{ field: "CommandLine", modifiers: ["windash", "contains"], values: ["-enc"] }, { field: "CommandLine", modifiers: ["wide", "base64offset", "contains"], values: ["DownloadString"] }] },
        ],
      },
      { clauses: [{ genes: [{ field: "ParentImage", modifiers: ["endswith"], values: ["\\a.exe", "\\b.exe"] }] }, { genes: [{ field: "CommandLine", modifiers: ["contains"], values: ["back\\slash"] }] }] },
    ];
    for (const g of genomes) {
      const back = genomeFromYaml(renderRule(META, g));
      expect(canonicalGenomeKey(back)).toBe(canonicalGenomeKey(g));
    }
  });
});

describe("the visitor's dose", () => {
  it("builds the variant event from the real source event, changing only CommandLine, and marks it", () => {
    const src: ProcEvent = { ...fixtureIncident()[0]!, _split: "train", _count: 3 };
    const v = variantEvent(src, "powershell.exe -e AAAA");
    expect(v.CommandLine).toBe("powershell.exe -e AAAA");
    expect(v._visitor).toEqual({ sourceId: src.id, fields: ["CommandLine"] });
    expect(v._label).toBe("unknown");
    expect(v.id).not.toBe(src.id);
    expect(variantEvent(src, "powershell.exe -e AAAA").id).toBe(v.id);
    for (const k of ["Image", "OriginalFileName", "ParentImage", "User", "Computer", "UtcTime", "_technique"] as const) expect(v[k]).toEqual(src[k]);
    expect(v._split).toBeUndefined();
    expect(v._count).toBeUndefined();
  });

  it("says whether the antibody binds the variant, clause by clause, in well under 100 ms", () => {
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES });
    const mem = fixtureMemory();
    const src = fixtureIncident()[0]!;
    // Cold (the antibody is compiled on first use): best of up to three distinct antibodies, since a
    // single timing can land on a garbage-collection pause while other test files run in parallel.
    let coldMs = Infinity;
    for (let k = 0; k < 3 && coldMs >= 100; k++) {
      const other: MemoryAntibody = { ...mem, yaml: mem.yaml.replace("fixture memory", `fixture memory ${k}`) };
      const t0 = performance.now();
      evaluateVariant(other, src, src.CommandLine.replace("-nop", "-NoProfile"), { ruleset: ctx.ruleset, baseline: ctx.baseline });
      coldMs = Math.min(coldMs, performance.now() - t0);
    }
    const hit = evaluateVariant(mem, src, src.CommandLine.replace("-nop", "-NoProfile"), { ruleset: ctx.ruleset, baseline: ctx.baseline });
    expect(coldMs).toBeLessThan(100);
    expect(hit.bound).toBe(true);
    expect(hit.clauses).toEqual([true, true]);
    expect(hit.conditions.map((c) => c.bound)).toEqual([true, true]);
    const miss = evaluateVariant(mem, src, escapedVariant().CommandLine, { ruleset: ctx.ruleset, baseline: ctx.baseline });
    expect(miss.bound).toBe(false);
    expect(miss.clauses).toEqual([false, true]);
    expect(miss.knownBy).toEqual([]);
    expect(miss.novelty?.reasons.length).toBeGreaterThan(0);
    expect(miss.ms).toBeLessThan(100);
    // The verdict equals the compiled rule on the same event.
    expect(compileRule(parseSigma(mem.yaml)).test(miss.event)).toBe(false);
  });
});

describe("respondSecondary()", () => {
  const mk = (seed = 5): ImmuneContext => createContext({ seed, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, gate: GATE });

  it("matures the memory antibody to bind the old and the new incident, with zero self hits and lineage in a signed certificate", async () => {
    const kp = generateKeyPair();
    const ctx = { ...mk(), signingKey: kp.secretKey };
    const mem = fixtureMemory();
    const variant = escapedVariant();
    const { events, summary } = await collect<SecondarySummary>(respondSecondary(mem, [variant], ctx));
    const types = events.map((e) => e.type);
    expect(types).toContain("memory_recall");
    const recall = events.find((e) => e.type === "memory_recall")!;
    expect(recall).toMatchObject({ memoryRuleId: META.id, bound: [], escaped: [variant.id], memorySeeds: 1 });
    expect(summary.secondary.newSeeds).toEqual([variant.id]);
    expect(summary.secondary.matured).toBe(true);
    const rule = summary.rule!;
    for (const e of [...mem.seeds, variant]) expect(rule.test(e)).toBe(true);
    for (const e of train) expect(rule.test(e)).toBe(false);
    const matured = events.find((e) => e.type === "memory_matured")!;
    expect(matured).toMatchObject({ fromRuleId: META.id, coveredOld: { caught: 1, total: 1 }, coveredNew: { caught: 1, total: 1 }, naive: false });
    expect(types.indexOf("memory_recall")).toBeLessThan(types.indexOf("winner"));
    expect(types.indexOf("winner")).toBeLessThan(types.indexOf("memory_matured"));
    expect(types.indexOf("memory_matured")).toBeLessThan(types.indexOf("experiment"));
    expect(summary.body?.lineage).toMatchObject({ response: "secondary", memoryRuleId: META.id, memorySeedIds: [mem.seeds[0]!.id], newSeedIds: [variant.id] });
    expect(summary.body?.incident.visitorDerived).toEqual([{ eventId: variant.id, sourceId: mem.seeds[0]!.id, fields: ["CommandLine"] }]);
    expect(verifyCertificate(summary.certificate!, kp.publicKey)).toBe(true);
    expect(summary.memory?.seeds.map((e) => e.id)).toEqual([mem.seeds[0]!.id, variant.id]);
    expect(summary.memory?.exposures).toBe(2);
    expect(summary.secondary.qualityPass).toBe(qualityPass(summary));
  });

  it("is deterministic given the seed", async () => {
    const a = await collect<SecondarySummary>(respondSecondary(fixtureMemory(), [escapedVariant()], mk(9)));
    const b = await collect<SecondarySummary>(respondSecondary(fixtureMemory(), [escapedVariant()], mk(9)));
    expect(a.summary.yaml).toBe(b.summary.yaml);
    expect(a.summary.secondary.generations).toBe(b.summary.secondary.generations);
    expect(a.events.filter((e) => e.type === "candidate_born").map((e) => (e as { yaml: string }).yaml)).toEqual(b.events.filter((e) => e.type === "candidate_born").map((e) => (e as { yaml: string }).yaml));
  });

  it("re-enters from memory (memory proposals) while the control breeds from the naive repertoire only", async () => {
    const sec = await collect<SecondarySummary>(respondSecondary(fixtureMemory(), [escapedVariant()], mk()));
    const ctl = await collect<SecondarySummary>(respondSecondary(fixtureMemory(), [escapedVariant()], mk(), { naive: true }));
    const proposers = (evs: ImmuneEvent[]) => new Set(evs.filter((e) => e.type === "candidate_born").map((e) => (e as { proposer: string }).proposer));
    expect(proposers(sec.events).has("memory")).toBe(true);
    expect(proposers(ctl.events).has("memory")).toBe(false);
    expect(ctl.summary.secondary.naive).toBe(true);
    expect(ctl.summary.seeds.map((e) => e.id)).toEqual(sec.summary.seeds.map((e) => e.id));
    expect(sec.summary.secondary.firstCompleteGeneration === null || sec.summary.secondary.firstCompleteGeneration >= 0).toBe(true);
  });

  it("says memory and deploys nothing when the memory antibody already binds the incident", async () => {
    const src = fixtureIncident()[0]!;
    const sameShape = variantEvent(src, src.CommandLine.replace("-nop", "-NoProfile"));
    const { events, summary } = await collect<SecondarySummary>(respondSecondary(fixtureMemory(), [sameShape], mk()));
    expect(summary.verdict).toBe("known");
    expect(summary.reasons[0]).toMatch(/^Memory\./);
    expect(events.some((e) => e.type === "winner" || e.type === "ring")).toBe(false);
    expect(events.find((e) => e.type === "bound")).toMatchObject({ by: "memory", eventId: sameShape.id });
  });

  it("chains: a primary response's memory feeds a secondary response", async () => {
    const ctx = mk(3);
    const p = await collect(respond(fixtureIncident(), ctx));
    const mem = memoryFromSummary(p.summary);
    expect(mem).not.toBeNull();
    expect(mem!.exposures).toBe(1);
    const s = await collect<SecondarySummary>(respondSecondary(mem!, [escapedVariant()], ctx));
    expect(["known", "shadow", "reject"]).toContain(s.summary.verdict);
    if (s.summary.secondary.escaped.length > 0 && s.summary.secondary.matured) {
      for (const e of [...mem!.seeds, ...s.summary.seeds]) expect(s.summary.rule!.test(e)).toBe(true);
    }
  });
});

describe("worker messages (Node simulation of the Web Worker)", () => {
  it("handles init, respond, evaluate, respondSecondary and dose", async () => {
    const sent: { type: string; [k: string]: unknown }[] = [];
    let handler: ((ev: { data: unknown }) => Promise<void>) | null = null;
    (globalThis as unknown as { self: unknown }).self = {
      addEventListener: (_t: string, fn: (ev: { data: unknown }) => Promise<void>) => (handler = fn),
      postMessage: (m: { type: string }) => sent.push(m),
    };
    await import("../src/worker.ts");
    const send = async (data: unknown) => handler!({ data });
    await send({ type: "init", benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, seed: 2 });
    expect(sent.at(-1)?.type).toBe("ready");
    await send({ type: "memory", memory: fixtureMemory() });
    await send({ type: "evaluate", reqId: 7, commandLine: escapedVariant().CommandLine });
    const ev = sent.find((m) => m.type === "evaluated") as unknown as { reqId: number; verdict: { bound: boolean; event: ProcEvent } };
    expect(ev.reqId).toBe(7);
    expect(ev.verdict.bound).toBe(false);
    expect(ev.verdict.event._visitor?.fields).toEqual(["CommandLine"]);
    const before = sent.length;
    await send({ type: "respondSecondary", incident: [escapedVariant()] });
    const after = sent.slice(before);
    expect(after.some((m) => m.type === "event" && (m.event as ImmuneEvent).type === "memory_recall")).toBe(true);
    const done = after.find((m) => m.type === "done") as unknown as { secondary: { matured: boolean }; memory: MemoryAntibody | null };
    expect(done.secondary.matured).toBe(true);
    const n = sent.length;
    await send({ type: "dose", reqId: 8, commandLine: fixtureIncident()[0]!.CommandLine });
    expect(sent.slice(n).map((m) => m.type)).toEqual(["evaluated"]);
    await send({ type: "respond", incident: [] });
    expect(sent.at(-1)?.type).toBe("error");
  });
});
