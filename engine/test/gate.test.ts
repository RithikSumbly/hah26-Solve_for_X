import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { DEFAULT_GATE } from "../src/gate.ts";
import { upperBound95 } from "../src/util/stats.ts";

describe("gate", () => {
  it("DEFAULT_GATE mirrors engine/gate.config.json", () => {
    const file = JSON.parse(readFileSync(new URL("../gate.config.json", import.meta.url), "utf8")) as Record<string, unknown>;
    delete file["_source"];
    expect(file).toEqual(DEFAULT_GATE);
  });

  it("zero hits print the rule-of-three bound; hits use the exact Clopper-Pearson bound", () => {
    expect(upperBound95(0, 6313)).toEqual({ bound: 3 / 6313, method: "rule-of-three" });
    const one = upperBound95(1, 6313);
    expect(one.method).toBe("clopper-pearson");
    // Exact one-sided 95% bound for 1 of n is about 4.74/n.
    expect(one.bound! * 6313).toBeGreaterThan(4.6);
    expect(one.bound! * 6313).toBeLessThan(4.9);
  });
});
