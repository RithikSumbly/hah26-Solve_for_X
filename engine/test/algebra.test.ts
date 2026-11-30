// Rule algebra (engine/src/algebra): soundness tests.
//   1. Textbook cases with known answers (contains, startswith, endswith, windash, case folding,
//      Python re flag i, exists and null, |all, conditions, fieldref, refusals).
//   2. Randomised differential: random pairs of small rules, the algebra's verdicts against brute
//      force over every event built from a small alphabet (plus the rules' own literals).
//   3. The automata against the matchers they model: every SigmaHQ regex against LinearRegex,
//      random globs against compilePattern, the per-character lowercase model against toLowerCase.
//   4. SigmaHQ: all 1,193 rules modelled, reflexivity, random pairs with a corpus differential, and
//      the time to check one rule against all of them.
// Every witness the algebra produces is run through the engine's compiled rules inside the algebra;
// algebraFaults() must stay empty.
import { existsSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { DATA_DIR, listFiles, readJsonl, readRuleFiles } from "../src/cli/io.ts";
import { compileRule } from "../src/sigma/compile.ts";
import { LinearRegex } from "../src/sigma/linre.ts";
import { parseSigma } from "../src/sigma/parse.ts";
import { compilePattern, parseSigmaString, type Pattern } from "../src/sigma/pattern.ts";
import { loadRuleset } from "../src/sigma/ruleset.ts";
import { EventView } from "../src/sigma/view.ts";
import type { ProcEvent } from "../src/types.ts";
import { Rng } from "../src/util/prng.ts";
import { WORD_SET, globMachine, machineAccepts, regexMachine } from "../src/algebra/automata.ts";
import { has } from "../src/algebra/charset.ts";
import { lowerCodePoints } from "../src/algebra/casemap.ts";
import { LINRE_TYPE, linreCharType } from "../src/sigma/linre.ts";
import {
  algebraFaults,
  benignNarrowings,
  compareRules,
  narrowingDiff,
  prepareRule,
  relateToRuleset,
  ruleSat,
  unionCoverage,
  type PairVerdict,
  type PreparedRule,
} from "../src/algebra/relate.ts";
import { formatReport, reportJson } from "../src/algebra/report.ts";
import { clearSolveCache } from "../src/algebra/solve.ts";
import { rule } from "./fixtures/events.ts";

const SIGMAHQ = join(DATA_DIR, "rules", "sigmahq");
const haveSigmahq = existsSync(SIGMAHQ);
const haveCorpus = existsSync(join(DATA_DIR, "corpus", "benign.holdout.jsonl")) && existsSync(join(DATA_DIR, "corpus", "attacks"));

const prep = (detection: string): PreparedRule => prepareRule(parseSigma(rule(detection)));
const one = (sel: string, cond = "sel") => `  sel:\n${sel}\n  condition: ${cond}`;
const faultCount = () => algebraFaults().length;

function relate(a: string, b: string): PairVerdict {
  const before = faultCount();
  const v = compareRules(prep(a), prep(b));
  expect(faultCount(), "the engine contradicted a witness").toBe(before);
  return v;
}

const witness = (q: PairVerdict["aCoversB"]) => (q.result === "sat" ? q.witness.fields : null);

describe("rule algebra: textbook cases", () => {
  it('contains "ab" strictly subsumes contains "abc", and the witness is engine-checked', () => {
    const v = relate(one("    CommandLine|contains: 'ab'"), one("    CommandLine|contains: 'abc'"));
    expect(v.relation).toBe("subsumes");
    expect(v.aCoversB.result).toBe("unsat");
    // Proof of strictness: fires A ("ab") and not B.
    expect(v.bCoversA.result).toBe("sat");
    const w = witness(v.bCoversA)!;
    expect(String(w["CommandLine"]).toLowerCase()).toContain("ab");
    expect(String(w["CommandLine"]).toLowerCase()).not.toContain("abc");
  });

  it("startswith and endswith sit inside contains; startswith and endswith overlap", () => {
    expect(relate(one("    CommandLine|contains: 'cmd'"), one("    CommandLine|startswith: 'cmd'")).relation).toBe("subsumes");
    expect(relate(one("    Image|endswith: '\\cmd.exe'"), one("    Image|contains: 'cmd.exe'")).relation).toBe("subsumed-by");
    const v = relate(one("    CommandLine|startswith: 'cmd'"), one("    CommandLine|endswith: 'exe'"));
    expect(v.relation).toBe("overlaps");
    expect(String(witness(v.overlap)!["CommandLine"]).toLowerCase()).toMatch(/^cmd.*exe$/);
  });

  it("equality, wildcards and the empty string", () => {
    expect(relate(one("    Image|endswith: '\\cmd.exe'"), one("    Image: 'C:\\Windows\\System32\\cmd.exe'")).relation).toBe("subsumes");
    expect(relate(one("    CommandLine: '*who?mi*'"), one("    CommandLine|contains: 'whoami'")).relation).toBe("subsumes");
    expect(relate(one("    CommandLine: 'a*'"), one("    CommandLine|startswith: 'a'")).relation).toBe("equivalent");
    expect(relate(one("    CommandLine: ''"), one("    CommandLine|contains: 'x'")).relation).toBe("disjoint");
    expect(relate(one("    CommandLine: '?'"), one("    CommandLine: '??'")).relation).toBe("disjoint");
  });

  it("windash: the five dash forms are one class, and only where pySigma's windash applies", () => {
    const wd = one("    CommandLine|contains|windash: ' -enc'");
    expect(relate(wd, one("    CommandLine|contains: ' /enc'")).relation).toBe("subsumes");
    expect(relate(wd, one("    CommandLine|contains: ' \u2013enc'")).relation).toBe("subsumes");
    expect(relate(wd, one("    CommandLine|contains: ' -enc'")).relation).toBe("subsumes");
    expect(relate(wd, one("    CommandLine|contains|windash: ' /enc'")).relation).toBe("equivalent");
    // "a-b": the dash does not start a word, so windash leaves it alone.
    expect(relate(one("    CommandLine|contains|windash: 'a-b'"), one("    CommandLine|contains: 'a-b'")).relation).toBe("equivalent");
  });

  it("case folding is toLowerCase(), exactly: cased values, KELVIN SIGN, U+0130 and the '?' wildcard", () => {
    const v = relate(one("    CommandLine|contains: 'abc'"), one("    CommandLine|contains|cased: 'abc'"));
    expect(v.relation).toBe("subsumes");
    expect(witness(v.bCoversA)!["CommandLine"]).not.toBe("abc");
    expect(relate(one("    CommandLine|cased: 'ABC'"), one("    CommandLine|cased: 'abc'")).relation).toBe("disjoint");
    // toLowerCase(U+212A KELVIN SIGN) is "k", so the case-insensitive value matches it.
    expect(relate(one("    CommandLine: 'k'"), one("    CommandLine|cased: '\u212a'")).relation).toBe("subsumes");
    // toLowerCase(U+0130) is two characters ("i" and U+0307), so a one-character '?' cannot match it.
    expect(relate(one("    CommandLine: '?'"), one("    CommandLine|cased: '\u0130'")).relation).toBe("disjoint");
    expect(relate(one("    CommandLine|contains: 'i'"), one("    CommandLine|cased: '\u0130'")).relation).toBe("subsumes");
    // U+017F LONG S lowercases to itself, so the case-insensitive "s" does not match it.
    expect(relate(one("    CommandLine: 's'"), one("    CommandLine|cased: '\u017f'")).relation).toBe("disjoint");
  });

  it("the re modifier follows Python re: flag i equivalences and $ before a final newline", () => {
    // Python's re with flag i treats U+017F as "s"; toLowerCase does not. And $ matches before a final "\n".
    const v = relate(one("    CommandLine|re: '(?i)^s$'"), one("    CommandLine: 's'"));
    expect(v.relation).toBe("subsumes");
    const extra = String(witness(v.bCoversA)!["CommandLine"]);
    expect(["\u017f", "s\n", "S\n", "\u017f\n"]).toContain(extra);
    expect(relate(one("    CommandLine|re: 'whoami'"), one("    CommandLine|contains|cased: 'whoami'")).relation).toBe("equivalent");
    // Python flag i puts U+0131 (dotless i) with "i"; toLowerCase leaves it alone.
    const w = relate(one("    CommandLine|re: '(?i)whoami'"), one("    CommandLine|contains: 'whoami'"));
    expect(w.relation).toBe("subsumes");
    expect(String(witness(w.bCoversA)!["CommandLine"])).toContain("\u0131");
    // Python: $ also matches before a final "\n", so "\n?$" admits a second final newline that "^a.c$" does not.
    const nl = relate(one("    CommandLine|re: '^a.c$'"), one("    CommandLine|re: '^a[^\\n]c\\n?$'"));
    expect(nl.relation).toBe("subsumed-by");
    expect(String(witness(nl.aCoversB)!["CommandLine"])).toMatch(/^a[^\n]c\n\n$/);
  });

  it("exists, null and the domain (Image is always present, ParentImage may be absent)", () => {
    expect(relate(one("    ParentImage: null"), one("    ParentImage|exists: false")).relation).toBe("equivalent");
    expect(relate(one("    ParentImage: null"), one("    ParentImage|exists: true")).relation).toBe("disjoint");
    const never = prep(one("    Image: null"));
    expect(ruleSat(never).kind).toBe("unsat");
    const v = compareRules(never, prep(one("    CommandLine|contains: 'x'")));
    expect(v.aEmpty).toBe(true);
    expect(v.relation).toBe("subsumed-by");
    // A field outside the Sysmon schema is always absent.
    expect(ruleSat(prep(one("    Provider_Name: 'x'"))).kind).toBe("unsat");
    expect(ruleSat(prep(one("    Provider_Name: null"))).kind).toBe("sat");
  });

  it("|all, lists, 1 of and all of, and not", () => {
    expect(relate(one("    CommandLine|contains|all: ['a', 'b']"), one("    CommandLine|contains: 'a'")).relation).toBe("subsumed-by");
    expect(relate(one("    CommandLine|contains: ['a', 'b']"), one("    CommandLine|contains: 'a'")).relation).toBe("subsumes");
    const two = `  sel1:\n    CommandLine|contains: 'a'\n  sel2:\n    Image|endswith: '\\x.exe'\n  condition: `;
    expect(relate(two + "1 of sel*", two + "all of sel*").relation).toBe("subsumes");
    expect(relate(two + "sel1 and not sel2", two + "sel1").relation).toBe("subsumed-by");
    expect(relate(two + "sel1 and not sel2", two + "sel1 and sel2").relation).toBe("disjoint");
    const list = `  sel:\n    - CommandLine|contains: 'a'\n    - Image|endswith: '\\x.exe'\n  condition: sel`;
    expect(relate(list, two + "1 of sel*").relation).toBe("equivalent");
  });

  it("numbers compare as their decimal string, cased", () => {
    expect(relate(one("    ProcessId: 4"), one("    ProcessId|contains: '4'")).relation).toBe("subsumed-by");
    const v = relate(one("    ProcessId|startswith: '4'"), one("    ProcessId: 4"));
    expect(v.relation).toBe("subsumes");
    // The witness of strictness is a number again (the numeric domain is canonical decimal integers).
    expect(typeof witness(v.bCoversA)!["ProcessId"]).toBe("number");
  });

  it("fieldref: equality of two fields, positive and negated, with engine-checked witnesses", () => {
    const base = `  sel:\n    Image|endswith: '\\x.exe'\n  same:\n    User|fieldref: ParentUser\n  condition: `;
    expect(relate(base + "sel and not same", base + "sel").relation).toBe("subsumed-by");
    expect(relate(base + "sel and same", base + "sel and not same").relation).toBe("disjoint");
    const v = relate(base + "sel and same", base + "sel");
    expect(v.relation).toBe("subsumed-by");
    const w = witness(v.aCoversB)!; // fires "sel", not "sel and same": the users differ or one is absent
    expect(w["User"] === undefined || w["ParentUser"] === undefined || String(w["User"]).toLowerCase() !== String(w["ParentUser"]).toLowerCase()).toBe(true);
    // Equal users with fixed values: forced equal, so "not same" cannot hold.
    const fixed = `  sel:\n    User: 'alice'\n    ParentUser: 'ALICE'\n  same:\n    User|fieldref: ParentUser\n  condition: `;
    expect(ruleSat(prep(fixed + "sel and not same")).kind).toBe("unsat");
    expect(ruleSat(prep(fixed + "sel and same")).kind).toBe("sat");
  });

  it("refuses what it cannot decide exactly, with the reason", () => {
    // toLowerCase picks U+03C2 or U+03C3 for U+03A3 by context; a value telling them apart is refused.
    const sigma = prep(one("    CommandLine|contains: '\u03c3'"));
    expect(sigma.undecided?.code).toBe("final-sigma");
    expect(prep(one("    _source: 'x'")).undecided?.code).toBe("metadata-field");
    expect(prep(one("    constructor: 'x'")).undecided?.code).toBe("prototype-field");
    const v = compareRules(sigma, prep(one("    CommandLine|contains: 'a'")));
    expect(v.relation).toBe("undecided");
    // Greek values that do not separate the two sigmas are decided normally.
    expect(prep(one("    CommandLine|contains: '\u03b1\u03b2'")).undecided).toBeNull();
  });

  it("narrowingDiff names the event a new filter gives up", () => {
    const oldR = prep(`  sel:\n    CommandLine|contains: 'rundll32'\n  condition: sel`);
    const newR = prep(`  sel:\n    CommandLine|contains: 'rundll32'\n  filter_main:\n    ParentImage|endswith: '\\explorer.exe'\n  condition: sel and not filter_main`);
    const d = narrowingDiff(oldR, newR);
    expect(d.gained.result).toBe("unsat");
    expect(d.missed.result).toBe("sat");
    if (d.missed.result === "sat") expect(String(d.missed.witness.fields["ParentImage"]).toLowerCase()).toMatch(/\\explorer\.exe$/);
  });

  it("narrowing from a SigmaHQ-style exclusion: benign witness, overlap removed, incident kept", () => {
    const c = prep(`  sel:\n    Image|endswith: '\\rundll32.exe'\n    CommandLine|contains: 'x'\n  condition: sel`);
    const s = prepareRule(parseSigma(rule(`  selection:\n    Image|endswith: '\\rundll32.exe'\n  filter_main_explorer:\n    ParentImage|endswith: '\\explorer.exe'\n  condition: selection and not 1 of filter_main_*`).replace("00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002")));
    const before = faultCount();
    const ns = benignNarrowings(c, s);
    expect(faultCount()).toBe(before);
    expect(ns.length).toBe(1);
    const n = ns[0]!;
    expect(n.exclusion).toBe("filter_main_explorer");
    expect(n.related).toBe("scope");
    expect(n.size).toBe(1);
    expect(String(n.benignWitness.fields["ParentImage"]).toLowerCase().endsWith("\\explorer.exe")).toBe(true);
    expect(n.removesOverlap).toBe(true);
    expect(n.keeps.result).toBe("sat");
    // A seed launched by Explorer would be lost by that narrowing, so it is not suggested.
    const seed = { id: "s1", UtcTime: "", Image: "C:\\Windows\\System32\\rundll32.exe", CommandLine: "x", ParentImage: "C:\\Windows\\explorer.exe", _source: "fixture", _label: "attack" } as ProcEvent;
    expect(benignNarrowings(c, s, { seeds: [seed] })).toEqual([]);
  });

  it("union coverage: covered by two rules together though by neither alone", () => {
    const c = prep(one("    CommandLine|contains: 'x'"));
    const a = prep(`  sel:\n    CommandLine|contains: 'x'\n    Image|endswith: '.exe'\n  condition: sel`);
    const b = prep(`  sel:\n    CommandLine|contains: 'x'\n  filter:\n    Image|endswith: '.exe'\n  condition: sel and not filter`);
    expect(compareRules(c, a).relation).toBe("subsumes");
    expect(compareRules(c, b).relation).toBe("subsumes");
    const cov = unionCoverage(c, [a, b]);
    expect(cov.status).toBe("covered");
    expect(cov.by!.length).toBe(2);
    const only = unionCoverage(c, [a]);
    expect(only.status).toBe("new");
    expect(String(only.witness!.fields["Image"] ?? "").toLowerCase().endsWith(".exe")).toBe(false);
  });
});

// ------------------------------------------------------------------ randomised differential

const ALPHA = ["a", "b", "A", "-", "\u2013", "\n"];
const REGEXES = ["^a", "b$", "a.b", "[ab]-", "(?i)ab", "^$", "a\\n", "-[ab]", "^-?a+$", "(a|b)b", "\\ba", "a\\b", "^A", "(?i)^a$"];

function words(maxLen: number): string[] {
  let level = [""];
  const out = [""];
  for (let n = 1; n <= maxLen; n++) {
    const next: string[] = [];
    for (const w of level) for (const c of ALPHA) next.push(w + c);
    out.push(...next);
    level = next;
  }
  return out;
}

const yq = (s: string) => JSON.stringify(s);

function randomValue(rng: Rng): string {
  let s = "";
  const n = rng.int(4);
  for (let i = 0; i < n; i++) {
    const r = rng.next();
    s += r < 0.12 ? "*" : r < 0.2 ? "?" : rng.pick(ALPHA);
  }
  return s;
}

function randomItem(rng: Rng, field: string): string {
  const mods = ["", "|contains", "|startswith", "|endswith", "|contains|windash", "|cased", "|contains|cased", "|re", "|exists", "null", "|contains|all", "|endswith|windash", "|contains|all|windash"];
  const m = rng.pick(mods);
  if (m === "|exists") return `    ${field}|exists: ${rng.pick(["true", "false"])}`;
  if (m === "null") return `    ${field}: null`;
  if (m === "|re") return `    ${field}|re: ${yq(rng.pick(REGEXES))}`;
  const n = 1 + rng.int(3);
  const vals = Array.from({ length: n }, () => randomValue(rng));
  if (n === 1) return `    ${field}${m}: ${yq(vals[0]!)}`;
  return `    ${field}${m}:\n${vals.map((v) => `      - ${yq(v)}`).join("\n")}`;
}

function randomRule(rng: Rng): string {
  const fields = ["CommandLine", "ParentImage"];
  const nSel = 1 + rng.int(3);
  const sels: string[] = [];
  for (let i = 1; i <= nSel; i++) {
    const nItems = 1 + rng.int(2);
    const used = new Set<string>();
    const items: string[] = [];
    for (let k = 0; k < nItems; k++) {
      const f = rng.pick(fields);
      if (used.has(f)) continue;
      used.add(f);
      items.push(randomItem(rng, f));
    }
    sels.push(`  sel${i}:\n${items.join("\n")}`);
  }
  const conds = ["sel1", "1 of sel*", "all of sel*", "not sel1"];
  if (nSel >= 2) conds.push("sel1 and not sel2", "sel1 or sel2", "not sel1 and sel2", "not (sel1 or sel2)", "sel2 and not 1 of sel1");
  if (nSel >= 3) conds.push("(sel1 or sel2) and not sel3", "sel1 and (sel2 or not sel3)");
  return `${sels.join("\n")}\n  condition: ${rng.pick(conds)}`;
}

/** Literal fragments of a rule (outside the brute-force alphabet's reach, e.g. longer than 3). */
function literals(text: string): string[] {
  const out: string[] = [];
  for (const m of text.matchAll(/"((?:[^"\\]|\\.)*)"/g)) {
    try {
      out.push((JSON.parse(`"${m[1]}"`) as string).replace(/[*?]/g, ""));
    } catch {
      /* not a JSON string */
    }
  }
  return out;
}

describe("rule algebra: randomised differential against brute force", () => {
  it("never contradicts an exhaustive search over small events, and every witness is engine-checked", () => {
    const rng = new Rng(20261130, "algebra-differential");
    const cmdBase = words(3);
    const parentBase = words(2);
    let pairs = 0;
    let checks = 0;
    let decided = 0;
    let refuted = 0;
    const faults0 = faultCount();
    const t0 = performance.now();
    while (pairs < 400) {
      const ta = randomRule(rng);
      const tb = randomRule(rng);
      let a: PreparedRule;
      let b: PreparedRule;
      try {
        a = prep(ta);
        b = prep(tb);
      } catch {
        continue; // the parser refused a random value (for example base64 of a wildcard); not the algebra's concern
      }
      pairs++;
      const v = compareRules(a, b);
      expect([v.aCoversB, v.bCoversA, v.overlap].every((q) => q.result !== "undecided"), `undecided on\n${ta}\n---\n${tb}`).toBe(true);
      decided++;
      // Events: all small strings, plus the rules' literals and the witnesses (with small affixes).
      const extra = new Set<string>();
      for (const s of [...literals(ta), ...literals(tb)]) for (const x of ["", "a", "-"]) { extra.add(s + x); extra.add(x + s); }
      for (const q of [v.aCoversB, v.bCoversA, v.overlap]) if (q.result === "sat") for (const val of Object.values(q.witness.fields)) extra.add(String(val));
      const cmds = [...new Set([...cmdBase, ...extra])];
      const parents: (string | null)[] = [null, ...new Set([...parentBase, ...extra])];
      const A = a.compiled;
      const B = b.compiled;
      let bNotA = false;
      let aNotB = false;
      let both = false;
      for (const cl of cmds) {
        for (const pi of parents) {
          const e = { id: "x", UtcTime: "", Image: "", CommandLine: cl, _source: "fixture", _label: "unknown" } as ProcEvent;
          if (pi !== null) e.ParentImage = pi;
          const view = new EventView(e);
          const fa = A.testView(view);
          const fb = B.testView(view);
          checks++;
          if (fb && !fa) bNotA = true;
          if (fa && !fb) aNotB = true;
          if (fa && fb) both = true;
        }
      }
      const ctx = `\nA:\n${ta}\nB:\n${tb}\nverdict ${v.relation}`;
      // Soundness of every "no": brute force never finds what the algebra says cannot exist.
      if (v.aCoversB.result === "unsat") expect(bNotA, "A covers B, yet an event fires B and not A" + ctx).toBe(false);
      if (v.bCoversA.result === "unsat") expect(aNotB, "B covers A, yet an event fires A and not B" + ctx).toBe(false);
      if (v.overlap.result === "unsat") expect(both, "disjoint, yet an event fires both" + ctx).toBe(false);
      // Completeness against the sample: whatever brute force finds, the algebra found too.
      if (bNotA) expect(v.aCoversB.result, ctx).toBe("sat");
      if (aNotB) expect(v.bCoversA.result, ctx).toBe("sat");
      if (both) expect(v.overlap.result, ctx).toBe("sat");
      if (bNotA || aNotB || both) refuted++;
    }
    expect(faultCount(), "witnesses the engine contradicted").toBe(faults0);
    expect(decided).toBe(pairs);
    expect(refuted).toBeGreaterThan(50);
    console.log(`algebra differential: ${pairs} random rule pairs, ${checks} brute-force event evaluations, every verdict consistent; ${(performance.now() - t0).toFixed(0)} ms`);
  }, 180_000);
});

// ------------------------------------------------------------------ automata against the matchers

const TEXT_ALPHABET = ["\u2028", "\u0085", "\u0130", "\u0131", "\u212a", "\u017f", "\u0661", "ß", "\u1e9e", "\\", "/", "-", " ", "\t", "\n", "\r", "a", "b", "c", "x", "Z", "K", "S", "I", "i", "0", "9", "_", ".", ":", "$", "*", "?", "–", "é", "É", "😀", "\ud800", "e", "n", "o", "d", "m", "http://", "-enc ", "1.2.3.4"];

function texts(seed: number, count: number, maxParts: number): string[] {
  const rng = new Rng(seed, "algebra-texts");
  const out = ["", "a", "\n", "a\n", "\n\n", "ab\nc"];
  for (let i = 0; i < count; i++) {
    let s = "";
    const n = rng.int(maxParts + 1);
    for (let j = 0; j < n; j++) s += rng.pick(TEXT_ALPHABET);
    out.push(s);
  }
  return out;
}

function sigmahqValues(): { regexes: { source: string; flags: string }[]; patterns: { p: Pattern; cased: boolean }[] } {
  const rs = loadRuleset(readRuleFiles(SIGMAHQ));
  const regexes: { source: string; flags: string }[] = [];
  const patterns: { p: Pattern; cased: boolean }[] = [];
  for (const r of rs.rules) {
    for (const sel of Object.values(r.rule.selections)) {
      const walk = (s: typeof sel): void => {
        if (s.kind === "list") return s.maps.forEach(walk);
        for (const it of s.items) for (const alts of it.values) for (const v of alts) {
          if (v.kind === "re") regexes.push({ source: v.source, flags: v.flags });
          if (v.kind === "str") patterns.push({ p: v.pattern, cased: it.cased });
        }
      };
      walk(sel);
    }
  }
  return { regexes, patterns };
}

describe("rule algebra: automata equal the engine's matchers", () => {
  it("character types: WORD_SET is exactly the set linre types as WORD", () => {
    for (let c = 0; c <= 0x10ffff; c += c < 0x3000 ? 1 : 97) {
      const t = linreCharType(c);
      expect(t === LINRE_TYPE.WORD, `U+${c.toString(16)}`).toBe(has(WORD_SET, c));
    }
  });

  it("the per-character lowercase model equals toLowerCase() on text without U+03A3", () => {
    const rng = new Rng(7, "lower-model");
    const pool: number[] = [];
    for (let i = 0; i < 4000; i++) {
      const plane = rng.int(10);
      const c = plane < 6 ? rng.int(0x3000) : plane < 9 ? rng.int(0x10000) : rng.int(0x110000);
      if (c >= 0xd800 && c <= 0xdfff) continue;
      if (c === 0x3a3) continue;
      pool.push(c);
    }
    pool.push(0x130, 0x212a, 0x17f, 0x1e9e, 0x3c2, 0x3c3, 0x345);
    for (let i = 0; i < 3000; i++) {
      const cps = Array.from({ length: 1 + rng.int(6) }, () => rng.pick(pool));
      const s = String.fromCodePoint(...cps);
      expect(s.toLowerCase()).toBe(String.fromCodePoint(...cps.flatMap((c) => lowerCodePoints(c))));
    }
  });

  it.skipIf(!haveSigmahq)("every SigmaHQ regex: the automaton accepts exactly what LinearRegex.test accepts", () => {
    const { regexes } = sigmahqValues();
    const extra = [["^abc$", ""], ["^abc$", "m"], ["a.c", "s"], ["\\bab\\b", ""], ["\\Bb\\B", ""], ["(a|ab)(c|bcd)(d*)", ""], ["x{2,4}y", ""], ["[^\\\\]{1,8}$", ""], ["k", "i"], ["s", "i"], ["[^a]", "i"], ["\\W", "i"], ["^$", ""], ["^", "m"], ["$", "m"], ["", ""], ["\\Aab\\Z", ""], ["a$", ""], ["(?:^|\\s)-c(?:\\s|$)", ""], ["[\\u2013-\\u2015]x", ""]].map(([source, flags]) => ({ source: source!, flags: flags! }));
    const jobs = [...regexes, ...extra];
    expect(regexes.length).toBeGreaterThan(50);
    const xs = texts(21, 1200, 10);
    for (const j of jobs) {
      const lin = new LinearRegex(j.source, j.flags);
      const m = regexMachine(j.source, j.flags);
      // Each regex also sees texts built from its own literal characters.
      const own = [...new Set(j.source.replace(/\\./g, "").split(""))].filter((c) => /[A-Za-z0-9 .:/\\-]/.test(c));
      const rng = new Rng(j.source, "own");
      const mine = Array.from({ length: 200 }, () => Array.from({ length: rng.int(12) }, () => rng.pick(own.length > 0 ? own : ["a"])).join(""));
      for (const t of [...xs, ...mine, ...mine.map((t) => t + "\n")]) expect(machineAccepts(m, t), `/${j.source}/${j.flags} on ${JSON.stringify(t)}`).toBe(lin.test(t));
    }
  }, 120_000);

  it.skipIf(!haveSigmahq)("SigmaHQ values and random globs: the automaton accepts exactly what compilePattern accepts", () => {
    const { patterns } = sigmahqValues();
    const rng = new Rng(5, "globs");
    const sample = Array.from({ length: 600 }, () => rng.pick(patterns));
    const randomGlobs: { p: Pattern; cased: boolean }[] = Array.from({ length: 300 }, () => ({ p: parseSigmaString(randomValue(rng) + rng.pick(["", "*", "?", "K", "\u0130", "ß"])), cased: rng.next() < 0.3 }));
    const xs = texts(22, 400, 8);
    for (const { p, cased } of [...sample, ...randomGlobs]) {
      const m = globMachine([p], !cased);
      const t = compilePattern(p, !cased);
      const lits = p.flatMap((x) => (x.k === "lit" ? [x.s, x.s.toUpperCase()] : []));
      for (const s of [...xs, ...lits, ...lits.map((l) => `x${l}y`), ...lits.map((l) => l + l)]) {
        expect(machineAccepts(m, s), `${JSON.stringify(p)} cased=${cased} on ${JSON.stringify(s)}`).toBe(t(cased ? s : s.toLowerCase()));
      }
    }
  }, 120_000);
});

// ------------------------------------------------------------------ SigmaHQ

describe.skipIf(!haveSigmahq)("rule algebra on SigmaHQ", () => {
  const rs = haveSigmahq ? loadRuleset(readRuleFiles(SIGMAHQ)) : null;
  const all = rs ? rs.rules.map((c) => prepareRule(c.rule, {}, c)) : [];

  it("models all 1,193 rules exactly and decides that each can fire", () => {
    expect(all.length).toBe(1193);
    const notModelled = all.filter((p) => p.undecided);
    expect(notModelled.map((p) => `${p.id}: ${p.undecided!.reason}`)).toEqual([]);
    const t0 = performance.now();
    const results = all.map((p) => ruleSat(p));
    const ms = performance.now() - t0;
    expect(results.filter((r) => r.kind === "undecided").length).toBe(0);
    expect(results.filter((r) => r.kind === "unsat").length).toBe(0);
    console.log(`algebra: 1,193 SigmaHQ rules modelled; each decided satisfiable with a witness in ${ms.toFixed(0)} ms total`);
  }, 120_000);

  it("every rule is equivalent to itself", () => {
    for (const p of all) expect(compareRules(p, p).relation, p.id).toBe("equivalent");
  }, 120_000);

  it.skipIf(!haveCorpus)("random SigmaHQ pairs: decided, engine-checked, and never contradicted by a corpus event", () => {
    const rng = new Rng(1193, "sigmahq-pairs");
    const events = [...readJsonl(join(DATA_DIR, "corpus", "benign.holdout.jsonl"))];
    for (const f of listFiles(join(DATA_DIR, "corpus", "attacks"), ".jsonl")) events.push(...readJsonl(f));
    const views = events.map((e) => new EventView(e));
    const faults0 = faultCount();
    const counts: Record<string, number> = {};
    let undecided = 0;
    let contradictions = 0;
    let checkedVerdicts = 0;
    const t0 = performance.now();
    const N = 10_000;
    for (let i = 0; i < N; i++) {
      const a = all[rng.int(all.length)]!;
      const b = all[rng.int(all.length)]!;
      const v = compareRules(a, b);
      counts[v.relation] = (counts[v.relation] ?? 0) + 1;
      if (v.relation === "undecided") undecided++;
      if (v.relation === "subsumes" || v.relation === "subsumed-by" || v.relation === "equivalent" || v.relation === "disjoint") {
        checkedVerdicts++;
        for (const ev of views) {
          const fa = a.compiled.testView(ev);
          const fb = b.compiled.testView(ev);
          if (v.relation === "disjoint" && fa && fb) contradictions++;
          if ((v.relation === "subsumes" || v.relation === "equivalent") && fb && !fa) contradictions++;
          if ((v.relation === "subsumed-by" || v.relation === "equivalent") && fa && !fb) contradictions++;
        }
      }
    }
    const ms = performance.now() - t0;
    expect(faultCount()).toBe(faults0);
    expect(contradictions).toBe(0);
    expect(undecided).toBe(0);
    console.log(`algebra: ${N} random SigmaHQ pairs in ${(ms / 1000).toFixed(1)} s (${(ms / N).toFixed(2)} ms per pair): ${JSON.stringify(counts)}; ${checkedVerdicts} subsumption or disjointness verdicts run on ${views.length} corpus events, 0 contradictions`);
  }, 300_000);

  it("one rule against all 1,193: time, and a report with engine-checked witnesses", () => {
    const cand = prepareRule(parseSigma(rule(`  selection:\n    CommandLine|contains|all:\n      - 'urlcache'\n      - 'certutil'\n  condition: selection`)));
    const faults0 = faultCount();
    // Cold memo tables for each measurement, so neither run reuses the other's per-field answers.
    clearSolveCache();
    const t0 = performance.now();
    const rep = relateToRuleset(cand, all, { coverage: false, narrowing: false });
    const pairsMs = performance.now() - t0;
    clearSolveCache();
    const t1 = performance.now();
    const full = relateToRuleset(prepareRule(cand.rule), all);
    const fullMs = performance.now() - t1;
    expect(rep.compared).toBe(1193);
    expect(rep.undecided.length).toBe(0);
    expect(faultCount()).toBe(faults0);
    expect(full.coverage?.status).toBe("new");
    // The new-coverage witness fires the candidate and none of the 1,193 rules (re-checked here).
    const w = full.coverage!.witness!.event;
    expect(compileRule(cand.rule).test(w)).toBe(true);
    expect(rs!.matchAll(w)).toEqual([]);
    const text = formatReport(full).join("\n");
    expect(text).toContain("New coverage: yes");
    expect(reportJson(full).counts.overlaps).toBe(full.overlaps.length);
    expect(pairsMs).toBeLessThan(60_000);
    console.log(`algebra: one rule against 1,193 SigmaHQ rules (warm process, cold memo tables): ${pairsMs.toFixed(0)} ms for the pairwise verdicts (${(pairsMs / 1193).toFixed(2)} ms per rule), ${fullMs.toFixed(0)} ms with union coverage and narrowing; ${rep.overlaps.length} overlap, ${rep.disjoint.length} disjoint, ${rep.subsumedBy.length + rep.equivalent.length} subsume it`);
  }, 120_000);
});

