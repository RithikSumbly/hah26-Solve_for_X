// The linear-time regex engine must give exactly the answers Python's re.search gives (round 4,
// security pass N9: pySigma's sqlite backend, the parity reference, evaluates Sigma's re modifier
// with Python re). Differential tests against Python on hand-written edge cases and on every
// SigmaHQ regex. The glob matcher is still checked against the RegExp compilation it replaced.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DATA_DIR, readRuleFiles } from "../src/cli/io.ts";
import { LinearRegex, RegexUnsupported } from "../src/sigma/linre.ts";
import { compileMultiContains, compilePattern, type Pattern } from "../src/sigma/pattern.ts";
import { loadRuleset } from "../src/sigma/ruleset.ts";
import { Rng } from "../src/util/prng.ts";
import { havePython, pythonSearch } from "./pyre.ts";

const ALPHABET = ["\u2028", "\u2029", "\u0085", "\u001e", "\u001c", "\ufeff", "\u0130", "\u0131", "\u212a", "\u0661", "\u02e2", "ı", "\\", "/", "-", " ", "\t", "\n", "\r", "a", "b", "c", "x", "Z", "0", "1", "9", "_", ".", ":", "$", "[", "]", "{", "}", "*", "?", "%", "^", "`", "'", '"',
  "–", "é", "É", "İ", "K", "k", "K", "s", "ſ", "😀", " ", "e", "n", "c", "o", "d", "m", "http://", "://", "PSHome", "-enc ", "1.2.3.4"];

function strings(seed: number, count: number, maxParts: number): string[] {
  const rng = new Rng(seed, "linre-strings");
  const out = ["", "a", "abc", "ab\nc", "\n", " "];
  for (let i = 0; i < count; i++) {
    let s = "";
    const n = rng.int(maxParts + 1);
    for (let j = 0; j < n; j++) s += rng.pick(ALPHABET);
    out.push(s);
  }
  return out;
}

const PATTERNS: [string, string][] = [
  ["abc", ""], ["^abc$", ""], ["^abc$", "m"], ["a.c", ""], ["a.c", "s"], ["\\bab\\b", ""], ["\\Bb\\B", ""], ["(a|ab)(c|bcd)(d*)", ""], ["(a*)*b", ""],
  ["x{2,4}y", ""], ["x{3}", ""], ["x{2,}", ""], ["x{0,1}?z", ""], ["[^\\\\]{1,8}$", ""], ["[\\d\\s]+z", ""], ["[^\\d\\s]", ""], ["[a-f-z]", ""], ["[\\w-]+@", ""],
  ["\\x41\\u0042", ""], ["[\\b]", ""], ["a{,3}", ""], ["a{", ""], ["}", ""], ["]", ""], ["[A-Z]+", "i"], ["k", "i"], ["K", "i"], ["é", "i"], ["s", "i"],
  ["[^a]", "i"], ["\\W", "i"], ["\\w+", "i"], ["^$", ""], ["^", "m"], ["$", "m"], ["", ""], ["(?:)", ""], ["a|", ""], ["|b", ""], ["(?<n>ab)+", ""],
  ["\\$PSHome\\[\\s*\\d{1,3}\\s*\\]", ""], ["[\\u2013-\\u2015]x", ""], ["\\.\\*\\+\\?\\(\\)", ""], ["\\/\\-", ""], ["\\cJ", ""], ["\\0", ""], ["\\t\\n\\v\\f\\r", ""],
  ["a\\^?b\\^?c", ""], ["[-/\\u2013\\u2014\\u2015](?:encodedcommand|enc|e)\\b", "i"], ["I`?E`?X", "i"], ["foo\\s{1,8}bar", "i"], ["://[0-9]{1,3}\\.[0-9]{1,3}", ""],
  ["(?:^|\\s)-c(?:\\s|$)", ""], ["\\s-(?:e|en|enc)\\s", "i"], [".*\\.\\w{2,4}$", ""], ["[\\s\\S]", ""], ["[^]", ""], ["[]", ""], ["a+?b*?c??", ""],
];

/** Every pattern Python rejects must be refused; every pattern both accept must agree on every text. */
function agreeWithPython(jobs: { source: string; flags: string }[], texts: string[]): { compared: number; refusedBoth: number; refusedOnlyHere: string[] } {
  const py = pythonSearch(jobs.map((j) => ({ ...j, texts })));
  let compared = 0;
  let refusedBoth = 0;
  const refusedOnlyHere: string[] = [];
  jobs.forEach((j, k) => {
    const ref = py[k]!;
    let lin: LinearRegex | null = null;
    try {
      lin = new LinearRegex(j.source, j.flags);
    } catch (e) {
      expect(e, `/${j.source}/${j.flags}`).toBeInstanceOf(RegexUnsupported);
    }
    if ("error" in ref) {
      expect(lin, `/${j.source}/${j.flags}: Python rejects it (${ref.error}), so linre must refuse it`).toBeNull();
      refusedBoth++;
      return;
    }
    if (!lin) {
      refusedOnlyHere.push(`/${j.source}/${j.flags}`);
      return;
    }
    texts.forEach((t, i) => expect(lin!.test(t), `/${j.source}/${j.flags} on ${JSON.stringify(t)}`).toBe(ref.hits[i]));
    compared++;
  });
  return { compared, refusedBoth, refusedOnlyHere };
}

function sigmahqRegexes(): { source: string; flags: string }[] {
  const rs = loadRuleset(readRuleFiles(join(DATA_DIR, "rules", "sigmahq")));
  const res: { source: string; flags: string }[] = [];
  for (const r of rs.rules) {
    for (const sel of Object.values(r.rule.selections)) {
      const walk = (s: typeof sel): void => {
        if (s.kind === "list") return s.maps.forEach(walk);
        for (const it of s.items) for (const alts of it.values) for (const v of alts) if (v.kind === "re") res.push({ source: v.source, flags: v.flags });
      };
      walk(sel);
    }
  }
  return res;
}

describe.skipIf(!havePython)("linear-time regex engine against Python re", () => {
  it("agrees with Python on hand-written edge cases (line separators, Unicode classes, case folding, syntax)", () => {
    const extra: [string, string][] = [
      ["a.b", ""], ["a$", ""], ["a$", "m"], ["^b", "m"], ["\\Aab\\Z", ""], ["(?P<n>ab)+", ""], ["\\a", ""], ["[]a]", ""], ["[^]a]", ""], ["x{,2}y", ""], ["x{,}y", ""],
      ["\\U0001F600", ""], ["[\\w-z]", ""], ["\\e", ""], ["\\x4", ""], ["(?i)a", ""], ["(?<n>ab)", ""], ["\\s-c\\s", ""], ["cmd.{0,5}(?:/c|/r).+powershell", "i"],
    ];
    const r = agreeWithPython([...PATTERNS, ...extra].map(([source, flags]) => ({ source, flags })), strings(11, 3000, 10));
    expect(r.compared).toBeGreaterThan(60);
    // Python accepts these; linre refuses them rather than guess (no silent support).
    expect(r.refusedOnlyHere).toEqual(["/(?i)a/"]);
  });

  it.skipIf(!existsSync(join(DATA_DIR, "rules", "sigmahq")))("agrees with Python on every SigmaHQ regex", () => {
    const res = sigmahqRegexes();
    expect(res.length).toBeGreaterThan(50);
    const r = agreeWithPython(res, strings(12, 1500, 14));
    expect(r.refusedOnlyHere).toEqual([]);
    expect(r.refusedBoth).toBe(0);
  });
});

describe("linear-time regex engine", () => {
  it("throws RegexUnsupported for constructs it cannot run exactly", () => {
    for (const [src, feature] of [["a(?=b)", "re:lookaround"], ["(a)\\1", "re:backreference"], ["\\01", "re:octal"], ["\\u{41}", "re:escape"], ["\\cJ", "re:escape"], ["(?P<n>a)(?P=n)", "re:backreference"], ["a{1,20000}", "re:too-large"]] as const) {
      expect(() => new LinearRegex(src, "")).toThrow(RegexUnsupported);
      try {
        new LinearRegex(src, "");
      } catch (e) {
        expect((e as RegexUnsupported).feature).toBe(feature);
      }
    }
  });
});

// The wildcard compilation of engine 0.1.0, kept here only as the reference the glob matcher must equal.
function referenceGlob(p: Pattern, lower: boolean): (s: string) => boolean {
  const esc = (s: string) => s.replace(/[\\^$.*+?()[\]{}|/]/g, "\\$&");
  const cls = (chars: string) => "[" + [...chars].map((c) => (/[\\\][^-]/.test(c) ? "\\" + c : c)).join("") + "]";
  const parts = lower ? p.map((x) => (x.k === "lit" ? { k: "lit" as const, s: x.s.toLowerCase() } : x.k === "class" ? { k: "class" as const, chars: x.chars.toLowerCase() } : x)) : p;
  let src = "^";
  for (const part of parts) src += part.k === "lit" ? esc(part.s) : part.k === "any" ? "[\\s\\S]*" : part.k === "one" ? "." : cls(part.chars);
  const rx = new RegExp(src + "$", "su");
  return (s) => rx.test(s);
}

describe("linear-time glob matcher", () => {
  const lit = (s: string) => ({ k: "lit" as const, s });
  const any = { k: "any" as const };
  const one = { k: "one" as const };
  const dash = { k: "class" as const, chars: "-/–—―" };
  const pats: Pattern[] = [
    [lit("a"), one, lit("c")], [any, one, any], [one], [one, one], [any, lit("\\\\"), any, lit("\\"), any, lit("$"), any], [lit("ab"), any, lit("ab")],
    [lit("aba"), any, lit("aba")], [any, dash, lit("enc"), any], [lit("😀"), one], [any, one, lit("😀"), any], [any, lit("a"), any, lit("b"), any],
    [lit("x"), any], [any, lit("x")], [lit("ab"), any, one, lit("c"), any, lit("d")], [any, dash, one, one, lit("e"), any], [lit("a"), any, lit("a")],
    [any, lit("abcdefghijklmnopqrstuvwxyz0123456789ab"), any], [any, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, one, lit("z"), any],
  ];
  const xs = strings(13, 4000, 10);

  it("agrees with the RegExp compilation it replaces", () => {
    for (const p of pats) {
      for (const lower of [false, true]) {
        const ref = referenceGlob(p, lower);
        const glob = compilePattern(p, lower);
        for (const s0 of xs) {
          const s = lower ? s0.toLowerCase() : s0;
          expect(glob(s), `${JSON.stringify(p)} on ${JSON.stringify(s)}`).toBe(ref(s));
        }
      }
    }
  });

  it("multi-needle contains agrees with per-needle search on short and long text", () => {
    const needles = ["😀", "abc", "x", "-enc", "PSHome", "–e", "zz"];
    for (const lower of [false, true]) {
      const t = compileMultiContains(needles, lower);
      const ns = lower ? needles.map((n) => n.toLowerCase()) : needles;
      for (const s0 of [...xs, "q".repeat(5000) + "abc", "q".repeat(5000), "q".repeat(4000) + "😀"]) {
        const s = lower ? s0.toLowerCase() : s0;
        expect(t(s), JSON.stringify(s.slice(0, 40))).toBe(ns.some((n) => s.includes(n)));
      }
    }
  });
});
