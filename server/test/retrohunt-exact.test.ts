/**
 * Retrohunt exactness, against the REAL engine: prefilter-then-confirm must return exactly the set a
 * brute-force engine scan returns over the same stored history. Zero differences allowed.
 *
 * History: every event in data/corpus (benign train and holdout, the background file when present, all attack files; see
 * helpers-corpus.ts), plus a handful of synthetic adversarial events (marked "synthetic" below) whose
 * lower case differs from their text in the ways that could fool an index: KELVIN SIGN, dotted capital I,
 * final sigma, NUL (wide strings), quotes and FTS operator words.
 * Rules: all 1,193 SigmaHQ rules in data/rules/sigmahq, plus hand-written adversarial rules.
 */
import { beforeAll, describe, expect, it } from "vitest";
import { openDb, hasFts, type Db } from "../src/db.ts";
import { defaultEngineEntry, loadEngine, type Engine, type ProcEvent } from "../src/engine-adapter.ts";
import { EventIndex, necessaryCondition, planPrefilter, scanHistory } from "../src/retrohunt.ts";
import { haveCorpus, insertHistory, loadCorpus, loadRuleTexts } from "./helpers-corpus.ts";
import fs from "node:fs";

const have = haveCorpus() && fs.existsSync(defaultEngineEntry());
let engine: Engine;
let db: Db;
let idx: EventIndex;
let through = 0;
let inserted = 0;
let all: { seq: number; e: ProcEvent }[] = [];

const synthetic = (CommandLine: string, Image = "C:\\Windows\\System32\\cmd.exe", extra: Record<string, unknown> = {}): ProcEvent =>
  ({ UtcTime: "2026-02-01 00:00:00.000", Computer: "synthetic-host", Image, CommandLine, _source: "synthetic", _label: "unknown", ...extra }) as ProcEvent;

const ADVERSARIAL_EVENTS: ProcEvent[] = [
  synthetic("run \u212Aelvin.exe now"), // KELVIN SIGN: lower-cases to ASCII k
  synthetic("run kelvin.exe now"),
  synthetic("\u0130STANBUL city"), // capital I with dot above: lower-cases to i + U+0307
  synthetic("istanbul city"),
  synthetic("xx\u0391\u03a3\u0391 yy"), // sigma in the middle of a word
  synthetic("xx\u0391\u03a3 yy"), // final sigma
  synthetic("p\u0000o\u0000w\u0000e\u0000r\u0000"), // UTF-16LE-looking text with NULs
  synthetic('say "hello" OR NOT world AND (x)*'),
  synthetic("NEAR(a b) col:val ^start"),
  synthetic("C:\\Users\\Public\\EVIL.EXE --Flag /Q", "C:\\Users\\Public\\EVIL.EXE", { OriginalFileName: "evil.exe", ParentImage: "C:\\Windows\\explorer.exe", ParentCommandLine: "EXPLORER.EXE" }),
  synthetic("\ud83d\ude00 emoji \ud83d\ude00 line"),
  synthetic("a".repeat(40_000) + " tail-marker-xyz"),
];

const ADVERSARIAL_RULES: { name: string; yaml: string }[] = [
  { name: "kelvin lower contains", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains: 'kelvin'\n  condition: s\n" },
  { name: "kelvin sign literal", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains: '\u212Aelvin'\n  condition: s\n" },
  { name: "dotted I", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains: '\u0130stanbul'\n  condition: s\n" },
  { name: "ascii istanbul", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains: 'istanbul'\n  condition: s\n" },
  { name: "cased sigma", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains|cased: 'xx\u0391\u03a3'\n  condition: s\n" },
  { name: "uncased sigma", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains: '\u0391\u03a3\u0391'\n  condition: s\n" },
  { name: "wide", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains|wide: 'power'\n  condition: s\n" },
  { name: "quotes and operators", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  s:\n    CommandLine|contains:\n      - '\"hello\" OR NOT world'\n      - 'NEAR(a b)'\n      - 'col:val ^start'\n  condition: s\n" },
  { name: "all with startswith endswith", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    Image|endswith: '\\evil.exe'\n    CommandLine|startswith: 'C:\\Users'\n    CommandLine|contains|all:\n      - '--flag'\n      - '/q'\n  condition: a\n" },
  { name: "negation only", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    Image|endswith: '\\evil.exe'\n  f:\n    CommandLine|contains: 'zzzz'\n  condition: a and not f\n" },
  { name: "one or other field", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    ParentImage|endswith: '\\explorer.exe'\n  b:\n    OriginalFileName: 'evil.exe'\n  condition: 1 of them\n" },
  { name: "regex only is a full scan", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine|re: 'tail-marker-[a-z]+'\n  condition: a\n" },
  { name: "short literal is a full scan", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine|contains: 'ru'\n  condition: a\n" },
  { name: "emoji", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine|contains: '\ud83d\ude00 emoji'\n  condition: a\n" },
  { name: "long line tail", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine|endswith: 'tail-marker-xyz'\n  condition: a\n" },
  { name: "wildcard glob", yaml: "title: t\nlogsource: {category: process_creation, product: windows}\ndetection:\n  a:\n    CommandLine: '*users*public*evil.exe*q'\n  condition: a\n" },
];

async function compare(name: string, yaml: string): Promise<{ mode: string; hits: number; candidates: number; diff: boolean }> {
  const parsed = engine.parseSigma(yaml);
  const test = engine.compile(parsed);
  const res = await scanHistory({ db, test, need: necessaryCondition(parsed), throughSeq: through, indexedThrough: idx.indexedThrough(), collect: true });
  const brute = all.filter((x) => test(x.e)).map((x) => x.seq);
  const diff = JSON.stringify(brute) !== JSON.stringify(res.hit_seqs);
  if (diff) console.error(`DIFFERENCE for ${name}: brute ${brute.length}, retrohunt ${res.hit_seqs!.length}, query ${res.prefilter.query}`);
  return { mode: res.prefilter.mode, hits: res.hits, candidates: res.candidates, diff };
}

describe.skipIf(!have)("retrohunt exactness against a brute-force engine scan (real engine, real corpus)", () => {
  beforeAll(async () => {
    const l = await loadEngine();
    engine = l.engine!;
    db = openDb(":memory:");
    idx = new EventIndex(db);
    const corpus = loadCorpus().map((x, i) => ({ e: { ...x.e, id: `c${i}` }, disposition: x.disposition, id: `c${i}` }));
    const adv = ADVERSARIAL_EVENTS.map((e, i) => ({ e: { ...e, id: `a${i}` }, disposition: "self", id: `a${i}` }));
    inserted = corpus.length + adv.length;
    through = insertHistory(db, idx, [...corpus, ...adv]);
    all = (db.prepare("SELECT seq, json FROM events ORDER BY seq").all() as { seq: number; json: string }[]).map((r) => ({ seq: r.seq, e: JSON.parse(r.json) as ProcEvent }));
  }, 120_000);

  it("the machine has FTS5 trigram and the index covers every stored event", () => {
    expect(hasFts(db)).toBe(true);
    expect(idx.indexedThrough()).toBe(through);
    // Every history event is stored (12,832 from the committed corpus; more when the optional background file is present).
    expect(all.length).toBe(inserted);
    expect(all.length).toBeGreaterThan(12_000);
  });

  it("adversarial rules over adversarial events: zero differences, and the prefilter is used where it is sound", async () => {
    const modes: Record<string, string> = {};
    for (const r of ADVERSARIAL_RULES) {
      const x = await compare(r.name, r.yaml);
      expect(x.diff, r.name).toBe(false);
      modes[r.name] = x.mode;
    }
    expect(modes["kelvin lower contains"]).toBe("fts");
    expect(modes["regex only is a full scan"]).toBe("full");
    expect(modes["short literal is a full scan"]).toBe("full");
    expect(modes["negation only"]).toBe("fts"); // narrowed by the positive selection only
    // the cased literal with a capital sigma is not indexed (its lower case depends on its neighbours)
    expect(planPrefilter(necessaryCondition(engine.parseSigma(ADVERSARIAL_RULES[4]!.yaml)), true).mode).toBe("full");
    // the engine matches the Kelvin event and the ASCII event alike; so must the hunt
    const k = await scanHistory({ db, test: engine.compile(engine.parseSigma(ADVERSARIAL_RULES[0]!.yaml)), need: necessaryCondition(engine.parseSigma(ADVERSARIAL_RULES[0]!.yaml)), throughSeq: through, indexedThrough: through, collect: true });
    expect(k.hits).toBeGreaterThanOrEqual(2);
  });

  it("all 1,193 SigmaHQ rules: prefilter plus confirm equals a full scan, zero differences", async () => {
    const rules = loadRuleTexts();
    expect(rules.length).toBe(1193);
    let diffs = 0, fts = 0, full = 0, skipped = 0, candidates = 0, hits = 0;
    for (const r of rules) {
      let parsed;
      try {
        parsed = engine.parseSigma(r.text);
        engine.compile(parsed);
      } catch {
        skipped++;
        continue;
      }
      const test = engine.compile(parsed);
      const res = await scanHistory({ db, test, need: necessaryCondition(parsed), throughSeq: through, indexedThrough: idx.indexedThrough(), collect: true });
      const brute = all.filter((x) => test(x.e)).map((x) => x.seq);
      if (JSON.stringify(brute) !== JSON.stringify(res.hit_seqs)) {
        diffs++;
        console.error(`DIFFERENCE ${r.path}: brute ${brute.length}, retrohunt ${res.hit_seqs!.length}`);
      }
      if (res.prefilter.mode === "fts") fts++;
      else full++;
      candidates += res.candidates;
      hits += res.hits;
    }
    console.log(`retrohunt exactness: ${rules.length} rules (${skipped} not compiled by the engine), ${all.length} events, ${fts} prefiltered, ${full} full scans, ${candidates} candidates confirmed, ${hits} hits, ${diffs} differences`);
    expect(diffs).toBe(0);
    expect(skipped).toBe(0);
    expect(fts).toBeGreaterThan(900);
  }, 300_000);
});
