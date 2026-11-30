// Innate layer, baseline model v3: behaviour signals, explanations, combination rules, and the
// technique split that keeps tuning off the report half. Fixture data only.
import { describe, expect, it } from "vitest";
import { combineP, fitBaseline, noveltyScore, V3_COMPONENTS } from "../src/baseline/index.ts";
import { accountClass, cmdTokensV3, contextKey, dirClass, indicators, programRole } from "../src/baseline/signals.ts";
import { replaceVersions, trimDotsColons } from "../src/baseline/features.ts";
import { techniqueHalves } from "../src/cli/innate.ts";
import type { ProcEvent } from "../src/types.ts";
import { psEncode } from "../src/util/encoding.ts";
import { fixtureBenign, fixtureIncident } from "./fixtures/corpus.ts";

const ev = (p: Partial<ProcEvent> & { CommandLine: string }): ProcEvent => ({
  id: `fixture-innate-${p.CommandLine.length}-${p.Image ?? ""}`,
  UtcTime: "2026-01-01 00:00:00.000",
  Image: "C:\\Windows\\System32\\cmd.exe",
  _source: "fixture",
  _label: "unknown",
  ...p,
});

describe("behaviour signals (model v3)", () => {
  it("classes folders without host or user names", () => {
    expect(dirClass("C:\\Windows\\System32\\svchost.exe")).toBe("system32");
    expect(dirClass("C:\\Windows\\SysWOW64\\cmd.exe")).toBe("syswow64");
    expect(dirClass("C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe")).toBe("system32-sub");
    expect(dirClass("C:\\Users\\alice\\AppData\\Roaming\\svchost.exe")).toBe("appdata");
    expect(dirClass("C:\\Users\\ADMINI~1\\AppData\\Local\\Temp\\svchost.exe")).toBe("user-temp");
    expect(dirClass("C:\\Windows\\Temp\\lsass.exe")).toBe("windows-temp");
    expect(dirClass("C:\\lsm.exe")).toBe("drive-root");
    expect(dirClass("\\\\server\\share\\x.exe")).toBe("unc");
    expect(dirClass("C:\\Program Files (x86)\\App\\app.exe")).toBe("program-files");
  });

  it("reduces the account to its class, in any display language", () => {
    expect(accountClass("NT AUTHORITY\\SYSTEM")).toBe("system");
    expect(accountClass("AUTORITE NT\\Syst\u00e8me")).toBe("system");
    expect(accountClass("NT AUTHORITY\\NETWORK SERVICE")).toBe("service");
    expect(accountClass("AUTORITE NT\\SERVICE R\u00c9SEAU")).toBe("service");
    expect(accountClass("Font Driver Host\\UMFD-0")).toBe("service");
    expect(accountClass("CONTOSO\\alice")).toBe("user");
    expect(accountClass(undefined)).toBe("none");
    expect(contextKey(ev({ CommandLine: "x", User: "CONTOSO\\alice", IntegrityLevel: "High" }))).toBe("user/high");
  });

  it("detects the four generic indicator classes", () => {
    const ps = "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe";
    expect(indicators(ev({ CommandLine: "certutil -urlcache -f https://example.invalid/a.txt a.txt", Image: "C:\\Windows\\System32\\certutil.exe" }))).toEqual(["url"]);
    expect(indicators(ev({ CommandLine: `powershell -e ${psEncode("Write-Host hi")}`, Image: ps }))).toContain("encoded");
    expect(indicators(ev({ CommandLine: "cmd /c p^o^w^e^r^s^h^e^l^l -c x" }))).toContain("obfuscation");
    expect(indicators(ev({ CommandLine: "powershell -c I`E`X ('a'+'b')", Image: ps }))).toContain("obfuscation");
    expect(indicators(ev({ CommandLine: "powershell -w hidden -ep bypass -c x", Image: ps }))).toContain("hidden");
    expect(indicators(ev({ CommandLine: "C:\\Windows\\system32\\svchost.exe -k netsvcs -p" }))).toEqual([]);
  });

  it("tokenises arguments, dropping the program token and reducing data files to their type", () => {
    const t = cmdTokensV3(ev({ CommandLine: '"C:\\Windows\\system32\\cmd.exe" /c bitsadmin.exe /transfer x https://host.invalid/a/b.txt C:\\Temp\\Atomic-license.txt', Image: "C:\\Windows\\System32\\cmd.exe" }));
    expect(t).not.toContain("cmd.exe");
    expect(t).toContain("bitsadmin.exe");
    // Known limitation kept from v2 (the v3 model was frozen with it): "/transfer" is read as a path, so its token is "transfer".
    expect(t).toContain("transfer");
    expect(t).toContain("https://host.invalid");
    expect(t).toContain("<.txt>");
    expect(programRole("certutil.exe")).toMatch(/LOLBAS/);
    expect(programRole("notepad++.exe")).toBeNull();
  });

  it("linear replacements equal the regexes they replace", () => {
    for (const s of ["..a..", "a", "1.2.3", "v1.2.3.4x", "1.2", "11111-", "a1.2.3b4.5.6", ":.:x:.:", "", "1..2.3", "1.2.3."]) {
      expect(trimDotsColons(s)).toBe(s.replace(/^[.:]+|[.:]+$/g, ""));
      expect(replaceVersions(s)).toBe(s.replace(/\d+(?:\.\d+){2,}/g, "<ver>"));
    }
  });
});

describe("baseline model v3", () => {
  const train = fixtureBenign(240, "train");

  it("is deterministic and keeps the four v2 components first", () => {
    const a = fitBaseline(train, { seed: 4 });
    const b = fitBaseline(train, { seed: 4 });
    expect(a.version).toBe(3);
    expect(a.oof.total).toEqual(b.oof.total);
    expect(a.threshold).toBe(b.threshold);
    const n = noveltyScore(a, fixtureIncident()[0]!);
    expect(n.components.map((c) => c.name)).toEqual(V3_COMPONENTS);
    expect(n.model).toBe("v3");
    expect(n.benignShare).toBeGreaterThan(0);
    expect(n.benignShare).toBeLessThanOrEqual(1);
  });

  it("is plain data: a fitted baseline survives JSON and scores identically", () => {
    const b = fitBaseline(train, { seed: 2 });
    const copy = JSON.parse(JSON.stringify(b)) as typeof b;
    for (const e of [...fixtureIncident(), ...fixtureBenign(20, "holdout", 1)]) {
      const x = noveltyScore(b, e);
      const y = noveltyScore(copy, e);
      expect(y.score).toBe(x.score);
      expect(y.reasons).toEqual(x.reasons);
    }
  });

  it("explains a system binary running from the wrong folder and under the wrong identity", () => {
    const b = fitBaseline(train, { seed: 1 });
    const svchost = ev({ CommandLine: "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", Image: "C:\\Users\\alice\\AppData\\Roaming\\svchost.exe", OriginalFileName: "Cmd.Exe", ParentImage: "C:\\Windows\\System32\\cmd.exe" });
    const n = noveltyScore(b, svchost);
    const loc = n.components.find((c) => c.name === "location")!;
    const img = n.components.find((c) => c.name === "image")!;
    expect(loc.detail).toMatch(/svchost\.exe ran from a user's AppData folder; in .* it ran from C:\\Windows\\System32/);
    expect(img.detail).toMatch(/OriginalFileName is Cmd\.Exe/);
    expect(loc.p).toBeLessThan(0.05);
    // Strongest evidence first; the verdict line is always last.
    const evidence = n.reasons.slice(0, -1);
    expect(n.reasons.at(-1)).toMatch(/^(Foreign|Within self):/);
    const ps = evidence.map((r) => Number(/\((<0\.1|[\d.]+)% of benign/.exec(r)![1]!.replace("<", "")));
    for (let i = 1; i < ps.length; i++) expect(ps[i]!).toBeGreaterThanOrEqual(ps[i - 1]!);
  });

  it("calibrates the threshold to alpha out of fold for every combination rule", () => {
    for (const combine of ["fisher", "cauchy", "tippett", "surprisal"] as const) {
      const b = fitBaseline(train, { seed: 1, alpha: 0.05, combine });
      const above = b.oof.total.filter((x) => x > b.threshold).length / b.oof.total.length;
      expect(above, combine).toBeLessThanOrEqual(0.05 + 1e-9);
    }
  });

  it("supports ablations: excluded components are reported but do not count", () => {
    const b = fitBaseline(train, { seed: 1, components: ["image", "pair", "tokens", "shape"] });
    const n = noveltyScore(b, fixtureIncident()[0]!);
    expect(n.components.filter((c) => c.included === false).map((c) => c.name)).toEqual(["location", "indicators", "context"]);
    expect(() => fitBaseline(train, { seed: 1, components: ["nonsense" as never] })).toThrow(/unknown component/);
  });

  it("combination rules behave as documented", () => {
    expect(combineP([0.5, 0.25], "fisher")).toBeCloseTo(3);
    expect(combineP([0.5, 0.25], "tippett")).toBeCloseTo(2);
    expect(combineP([0.9, 0.9], "cauchy")).toBeCloseTo(1); // p >= 0.5 adds no evidence: T = 0, score = -log2(1/2)
    expect(combineP([0.01, 0.9], "cauchy")).toBeGreaterThan(combineP([0.2, 0.9], "cauchy"));
    expect(() => combineP([0.1], "surprisal")).toThrow(/bits/);
    expect(combineP([0.1, 0.2], "surprisal", [3, -1])).toBe(3);
  });
});

describe("tuning discipline", () => {
  it("splits the 16 techniques into fixed halves by a salted hash (half A tunes, half B reports)", () => {
    const all = ["T1003.001", "T1036.003", "T1047", "T1053.005", "T1059.001", "T1070.001", "T1105", "T1140", "T1197", "T1218.003", "T1218.005", "T1218.010", "T1218.011", "T1490", "T1548.002", "T1562.001"];
    const h = techniqueHalves(all);
    expect(h.A).toEqual(["T1218.003", "T1197", "T1490", "T1036.003", "T1047", "T1140", "T1548.002", "T1105"]);
    expect(h.B).toEqual(["T1218.010", "T1003.001", "T1053.005", "T1070.001", "T1059.001", "T1218.005", "T1562.001", "T1218.011"]);
    expect(techniqueHalves([...all].reverse())).toEqual(h);
  });
});
