import { describe, expect, it } from "vitest";
import { conformalP, fitBaseline, noveltyScore } from "../src/baseline/index.ts";
import { fitForest, isolationScore } from "../src/baseline/iforest.ts";
import { fixtureBenign, fixtureIncident } from "./fixtures/corpus.ts";

describe("baseline and novelty", () => {
  const train = fixtureBenign(200, "train");

  it("is deterministic given its seed", () => {
    const a = fitBaseline(train, { seed: 3 });
    const b = fitBaseline(train, { seed: 3 });
    expect(a.threshold).toBe(b.threshold);
    expect(a.oof.total).toEqual(b.oof.total);
  });

  it("scores the fixture incident as more foreign than benign events, with reasons", () => {
    const b = fitBaseline(train, { seed: 1 });
    const inc = noveltyScore(b, fixtureIncident()[0]!);
    const benign = noveltyScore(b, fixtureBenign(1, "holdout", 0)[0]!);
    expect(inc.score).toBeGreaterThan(benign.score);
    expect(inc.reasons.length).toBeGreaterThan(1);
    // Model v3 (default) keeps the four v2 components first, in the same order, then adds three.
    expect(inc.components.map((c) => c.name).slice(0, 4)).toEqual(["image", "pair", "tokens", "shape"]);
  });

  it("keeps model v2 available with exactly its four components", () => {
    const b = fitBaseline(train, { seed: 1, model: "v2" });
    const inc = noveltyScore(b, fixtureIncident()[0]!);
    expect(b.version).toBe(2);
    expect(inc.model).toBe("v2");
    expect(inc.components.map((c) => c.name)).toEqual(["image", "pair", "tokens", "shape"]);
  });

  it("calibrates the threshold to roughly alpha of out-of-fold benign scores", () => {
    const b = fitBaseline(train, { seed: 1, alpha: 0.05 });
    const above = b.oof.total.filter((x) => x > b.threshold).length / b.oof.total.length;
    expect(above).toBeLessThanOrEqual(0.05 + 1e-9);
  });

  it("refuses holdout events", () => {
    expect(() => fitBaseline(fixtureBenign(60, "holdout"))).toThrow(/holdout/);
  });

  it("conformal p-values are (1 + #>=) / (1 + n)", () => {
    expect(conformalP([1, 2, 3, 4], 3)).toBeCloseTo(3 / 5);
    expect(conformalP([1, 2, 3, 4], 10)).toBeCloseTo(1 / 5);
  });

  it("the isolation forest isolates an outlier and is seeded", () => {
    const data = Array.from({ length: 300 }, (_, i) => [((i * 37) % 100) / 1000, ((i * 61) % 100) / 1000]);
    const f1 = fitForest(data, { seed: 9 });
    const f2 = fitForest(data, { seed: 9 });
    expect(f1).toEqual(f2);
    expect(isolationScore(f1, [5, 5])).toBeGreaterThan(0.6);
    expect(isolationScore(f1, [5, 5])).toBeGreaterThan(isolationScore(f1, [0.05, 0.05]));
  });
});
