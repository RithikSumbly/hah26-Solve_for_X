import { describe, expect, it } from "vitest";
import { fitBaseline } from "../src/baseline/index.ts";
import { createContext } from "../src/context.ts";
import { respond, type ImmuneContext } from "../src/respond.ts";
import { generateKeyPair, verifyCertificate } from "../src/cert/index.ts";
import type { ImmuneEvent, ProcEvent } from "../src/types.ts";
import { fixtureBenign, fixtureIncident, FIXTURE_RULES } from "./fixtures/corpus.ts";

async function collect(incident: ProcEvent[], ctx: ImmuneContext) {
  const events: ImmuneEvent[] = [];
  const gen = respond(incident, ctx);
  for (;;) {
    const r = await gen.next();
    if (r.done) return { events, summary: r.value };
    events.push(r.value);
  }
}

/** Strip what is allowed to vary between runs: time stamps and measured run times. */
function stable(events: ImmuneEvent[]): unknown[] {
  return events.map((e) => {
    const { t: _t, ...rest } = e as ImmuneEvent & { t: number };
    void _t;
    if (rest.type === "experiment") return { ...rest, metrics: { ...rest.metrics, cost: null } };
    if (rest.type === "certificate") return { type: "certificate" };
    if (rest.type === "gate") return { ...rest, checks: rest.checks.map((c) => (c.name === "runtime" ? { name: c.name } : c)), reasons: rest.reasons.filter((r) => !r.includes("runtime")) };
    return rest;
  });
}

const train = fixtureBenign(180, "train");
const holdout = fixtureBenign(90, "holdout", 3);

describe("respond()", () => {
  it("is deterministic given the seed", async () => {
    // The fixture ruleset has one rule, so the measured runtime share swings around 100% with
    // machine load and would make the verdict a timing measurement; it is not what this test pins.
    const mk = () => createContext({ seed: 7, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, gate: { seedRecallMin: 1, mutantRecallMin: 0.7, minMutantsTested: 10, requireEveryFamilyReported: true, holdoutHitsMax: 0, holdoutMinEvents: 50, requireNewCoverage: true, runtimeShareMax: 1000 } });
    const a = await collect(fixtureIncident(), mk());
    const b = await collect(fixtureIncident(), mk());
    expect(stable(a.events)).toEqual(stable(b.events));
    expect(a.summary.yaml).toBe(b.summary.yaml);
    expect(a.events.some((e) => e.type === "winner")).toBe(true);
  });

  it("emits the CONTRACT event types in order and signs a certificate that verifies", async () => {
    const kp = generateKeyPair();
    // Since round 3 only a rule released to shadow is signed, so the gate must not hinge on the
    // runtime share, which swings with machine load against a one-rule fixture ruleset.
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES, signingKey: kp.secretKey, gate: { seedRecallMin: 1, mutantRecallMin: 0.7, minMutantsTested: 10, requireEveryFamilyReported: true, holdoutHitsMax: 0, holdoutMinEvents: 50, requireNewCoverage: true, runtimeShareMax: 1000 } });
    const { events, summary } = await collect(fixtureIncident(), ctx);
    const order = events.map((e) => e.type).filter((t) => t !== "trace" && t !== "candidate_born" && t !== "candidate_destroyed" && t !== "dose_round" && t !== "generation");
    expect(order.slice(0, 3)).toEqual(["detected", "antigen", "winner"]);
    expect(order).toContain("experiment");
    expect(order.indexOf("certificate")).toBeLessThan(order.indexOf("gate"));
    expect(summary.certificate).not.toBeNull();
    expect(verifyCertificate(summary.certificate!, kp.publicKey)).toBe(true);
    if (summary.verdict === "shadow") expect(events.some((e) => e.type === "ring" && e.to === "shadow" && !e.needsHuman)).toBe(true);
  });

  it("says known and deploys nothing when the existing rules already catch the incident", async () => {
    const catching = [{ path: "fixture_ps.yml", text: FIXTURE_RULES[0]!.text.replace("certutil.exe", "powershell.exe").replace("urlcache", "-enc").replace("0000000000aa", "0000000000bb") }];
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: catching });
    const { events, summary } = await collect(fixtureIncident(), ctx);
    expect(summary.verdict).toBe("known");
    expect(events.some((e) => e.type === "winner" || e.type === "ring")).toBe(false);
    expect(events.find((e) => e.type === "bound")).toMatchObject({ by: "existing" });
  });

  it("never reads the holdout before the experiment (instrumented)", async () => {
    const touched: { stage: string; afterWinner: boolean }[] = [];
    let winnerSeen = false;
    // Every holdout event is a Proxy that records any property read, with the pipeline stage.
    const spied = holdout.map((e) => new Proxy(e, {
      get(target, prop, recv) {
        if (typeof prop === "string") touched.push({ stage: "property", afterWinner: winnerSeen });
        return Reflect.get(target, prop, recv);
      },
    }));
    const reads: { stage: string; afterWinner: boolean }[] = [];
    const ctx = createContext({ seed: 3, benignTrain: train, benignHoldout: spied, rules: FIXTURE_RULES, onHoldoutRead: (stage) => reads.push({ stage, afterWinner: winnerSeen }) });
    expect(() => fitBaseline(holdout)).toThrow(/holdout/);
    expect(touched).toHaveLength(0);
    const gen = respond(fixtureIncident(), ctx);
    for (;;) {
      const r = await gen.next();
      if (r.done) break;
      if (r.value.type === "winner") winnerSeen = true;
    }
    expect(reads.length).toBeGreaterThan(0);
    expect(reads.every((r) => r.stage === "experiment" && r.afterWinner)).toBe(true);
    expect(touched.length).toBeGreaterThan(0);
    expect(touched.every((t) => t.afterWinner)).toBe(true);
    expect(() => ctx.holdout.read("selection")).toThrow(/only the experiment/);
  });

  it("records the real event a mutant incident was derived from", async () => {
    const ctx = createContext({ seed: 1, benignTrain: train, benignHoldout: holdout, rules: FIXTURE_RULES });
    const base = fixtureIncident()[0]!;
    const variant: ProcEvent = { ...base, id: "fixture-variant-01", CommandLine: base.CommandLine.replace("-nop", "-NoProfile"), _mutation: { parentId: base.id, family: "psparam", seed: 5 } };
    const { summary } = await collect([variant], ctx);
    expect(summary.body?.incident.derivedFrom).toEqual([{ eventId: "fixture-variant-01", parentId: base.id, family: "psparam", seed: 5 }]);
  });
});
