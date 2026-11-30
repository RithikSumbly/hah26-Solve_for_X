// `algebra`: the rule algebra from the command line.
//   algebra --rule <file> [--against <dir|file>] [--seeds <jsonl>] [--json <out>] [--all] [--strict]
//       relate one rule to a rule set (default data/rules/sigmahq): duplicates, generalisations,
//       overlaps and disjoint rules with witness events, union coverage and narrowing suggestions.
//       --strict exits 3 when the rule duplicates a rule of the set (do not ship).
//   algebra --rule <a> --with <b>
//       decide how two rules relate, with witnesses.
//   algebra --bench [--bench-json <path>] [--out <dir>]
//       the bench's algebra section from an existing bench.json: every bred, dose-learned and memory
//       rule, and every rule file under engine/out, against SigmaHQ; writes algebra.json and algebra.md.
//   algebra --map [--against <dir>] [--out <dir>]
//       every pair of a rule set decided once (SigmaHQ by default); writes algebra-map.json.
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { isAbsolute, join, resolve } from "node:path";
import { parseSigma } from "../sigma/parse.ts";
import { loadRuleset } from "../sigma/ruleset.ts";
import type { ProcEvent } from "../types.ts";
import { algebraFaults, compareRules, prepareRule, relateToRuleset, type PreparedRule, type QueryResult } from "../algebra/relate.ts";
import { trimAlgebraCaches } from "../algebra/solve.ts";
import { formatReport, reportJson, showWitness } from "../algebra/report.ts";
import { algebraMarkdown, benchCandidates, runAlgebraBench } from "./algebrabench.ts";
import { DEFAULT_ATTACKS, DEFAULT_RULES, OUT_DIR, loadCorpus } from "./corpus.ts";
import { ENGINE_DIR, ROOT_DIR, flagStr, listFiles, readJsonl, readRuleFiles } from "./io.ts";

/** A path as given, else relative to the project root, else to engine/ (the CLI runs from either). */
function locate(p: string): string {
  if (isAbsolute(p) || existsSync(p)) return resolve(p);
  for (const base of [ROOT_DIR, ENGINE_DIR]) if (existsSync(join(base, p))) return join(base, p);
  throw new Error(`not found: ${p}`);
}

function readRule(path: string): PreparedRule {
  const text = readFileSync(locate(path), "utf8");
  return prepareRule(parseSigma(text));
}

/** The modelled rule set, with rules the engine itself refuses listed (never silently dropped). */
/** A path relative to the repository root when it lies inside it, so output never records the build machine's directories. */
function relToRoot(p: string): string {
  const abs = resolve(p);
  return abs.startsWith(ROOT_DIR + "/") ? abs.slice(ROOT_DIR.length + 1) : p;
}

export function loadAgainst(path: string): { rules: PreparedRule[]; refused: { path: string; reason: string }[]; source: string } {
  const files = readRuleFiles(locate(path));
  const rs = loadRuleset(files);
  const rules = rs.rules.map((c) => prepareRule(c.rule, {}, c));
  return { rules, refused: rs.issues.map((i) => ({ path: i.path, reason: i.reason })), source: path };
}

function q(r: QueryResult, a: string, b: string): string {
  if (r.result === "unsat") return "none (decided)";
  if (r.result === "undecided") return `undecided (${r.code}): ${r.reason}`;
  return `${showWitness(r.witness.fields)}   engine: ${a} ${r.fires.a ? "fires" : "does not fire"}, ${b} ${r.fires.b ? "fires" : "does not fire"}`;
}

export async function runAlgebra(flags: Record<string, string | true>): Promise<number> {
  if (flags["bench"] === true) return runBenchMode(flags);
  if (flags["map"] === true) return runMapMode(flags);
  const rulePath = flagStr(flags, "rule");
  if (!rulePath) {
    console.error("usage: algebra --rule <file> [--against <dir|file>] [--seeds <jsonl>] [--json <out>] [--all] [--strict]\n       algebra --rule <a> --with <b>\n       algebra --bench [--bench-json <path>] [--out <dir>]");
    return 2;
  }
  const cand = readRule(rulePath);
  const withPath = flagStr(flags, "with");
  if (withPath) {
    const other = readRule(withPath);
    const v = compareRules(cand, other);
    const out = [
      `A  ${cand.id}  ${cand.title}`,
      `B  ${other.id}  ${other.title}`,
      `Relation (from A): ${v.relation}${v.aEmpty ? "; A can never fire" : ""}${v.bEmpty ? "; B can never fire" : ""}`,
      `Fires B, not A (so A does not cover B):  ${q(v.aCoversB, "A", "B")}`,
      `Fires A, not B (so B does not cover A):  ${q(v.bCoversA, "A", "B")}`,
      `Fires both:                              ${q(v.overlap, "A", "B")}`,
      `Decided in ${v.ms.toFixed(1)} ms.`,
    ];
    console.log(out.join("\n"));
    const jsonPath = flagStr(flags, "json");
    if (jsonPath) writeFileSync(jsonPath, JSON.stringify(v, null, 1) + "\n");
    return 0;
  }
  const t0 = performance.now();
  const against = loadAgainst(flagStr(flags, "against", DEFAULT_RULES)!);
  const prepMs = performance.now() - t0;
  const seedsPath = flagStr(flags, "seeds");
  const seeds: ProcEvent[] = seedsPath ? listFiles(locate(seedsPath), ".jsonl").flatMap(readJsonl) : [];
  const rep = relateToRuleset(cand, against.rules, { seeds });
  const lines = formatReport(rep, { all: flags["all"] === true, source: against.source });
  if (against.refused.length > 0) lines.splice(3, 0, `           ${against.refused.length} rule files the engine itself refuses: ${against.refused.slice(0, 3).map((r) => r.path).join(", ")}${against.refused.length > 3 ? ", ..." : ""}`);
  lines.push(`Rule set loaded and modelled in ${(prepMs / 1000).toFixed(2)} s.`);
  console.log(lines.join("\n"));
  const jsonPath = flagStr(flags, "json");
  if (jsonPath) {
    writeFileSync(jsonPath, JSON.stringify(reportJson(rep), null, 1) + "\n");
    console.error(`algebra: wrote ${jsonPath}`);
  }
  if (rep.faults > 0) return 1;
  if (flags["strict"] === true && rep.subsumedBy.length + rep.equivalent.length > 0) return 3;
  return 0;
}

/**
 * `algebra --map`: every pair of the rule set (default SigmaHQ) decided once. Writes the pairs where
 * one rule matches every event the other matches (with the witness that makes it strict), the
 * equivalent pairs, and counts of overlapping and disjoint pairs, with timing.
 */
async function runMapMode(flags: Record<string, string | true>): Promise<number> {
  const outDir = flagStr(flags, "out", OUT_DIR)!;
  const against = loadAgainst(flagStr(flags, "against", DEFAULT_RULES)!);
  const rules = against.rules.filter((r) => !r.undecided);
  const t0 = performance.now();
  const counts: Record<string, number> = {};
  const inside: { inner: string; innerTitle: string; outer: string; outerTitle: string; strict: Record<string, string | number> | null }[] = [];
  const equivalent: { a: string; b: string }[] = [];
  const undecided: { a: string; b: string; reason: string }[] = [];
  let pairs = 0;
  for (let i = 0; i < rules.length; i++) {
    for (let j = i + 1; j < rules.length; j++) {
      const a = rules[i]!;
      const b = rules[j]!;
      const v = compareRules(a, b);
      pairs++;
      counts[v.relation] = (counts[v.relation] ?? 0) + 1;
      const w = (q: QueryResult) => (q.result === "sat" ? q.witness.fields : null);
      if (v.relation === "subsumes") inside.push({ inner: b.id, innerTitle: b.title, outer: a.id, outerTitle: a.title, strict: w(v.bCoversA) });
      else if (v.relation === "subsumed-by") inside.push({ inner: a.id, innerTitle: a.title, outer: b.id, outerTitle: b.title, strict: w(v.aCoversB) });
      else if (v.relation === "equivalent") equivalent.push({ a: a.id, b: b.id });
      else if (v.relation === "undecided") {
        const q = [v.aCoversB, v.bCoversA, v.overlap].find((x) => x.result === "undecided") as { reason: string } | undefined;
        undecided.push({ a: a.id, b: b.id, reason: q?.reason ?? "" });
      }
    }
    if (i % 25 === 24) {
      trimAlgebraCaches();
      console.error(`algebra --map: ${i + 1}/${rules.length} rows, ${pairs} pairs, ${((performance.now() - t0) / 1000).toFixed(0)} s`);
    }
  }
  const ms = performance.now() - t0;
  const res = { ruleSet: relToRoot(against.source), rules: rules.length, pairs, counts, inside, equivalent, undecided, faults: algebraFaults().length, ms: Math.round(ms), msPerPair: Math.round((ms / Math.max(1, pairs)) * 1000) / 1000 };
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "algebra-map.json"), JSON.stringify(res, null, 1) + "\n");
  console.log(`algebra --map: ${rules.length} rules, ${pairs} pairs in ${(ms / 1000).toFixed(1)} s (${res.msPerPair} ms per pair): ${JSON.stringify(counts)}; ${inside.length} pairs where one rule lies inside another, ${equivalent.length} equivalent, ${undecided.length} undecided, ${res.faults} engine disagreements. Wrote ${join(outDir, "algebra-map.json")}`);
  return res.faults > 0 ? 1 : 0;
}

async function runBenchMode(flags: Record<string, string | true>): Promise<number> {
  const outDir = flagStr(flags, "out", OUT_DIR)!;
  const benchPath = locate(flagStr(flags, "bench-json", join(OUT_DIR, "bench.json"))!);
  const bench = JSON.parse(readFileSync(benchPath, "utf8"));
  const corpus = loadCorpus();
  const attacks = new Map<string, ProcEvent[]>();
  for (const f of listFiles(DEFAULT_ATTACKS, ".jsonl")) attacks.set(f.split("/").pop()!, readJsonl(f));
  // Every rule file the engine has written under out/ (out/rules and out/intel/*/rules), paths relative to out/.
  const shipped = readRuleFiles(OUT_DIR).filter((f) => !f.path.startsWith("web/"));
  const cands = benchCandidates(bench, attacks, shipped);
  const t0 = performance.now();
  const sigmahq = corpus.ruleset.rules.map((c) => prepareRule(c.rule, {}, c));
  const prepareMs = Math.round(performance.now() - t0);
  const events = [...corpus.train, ...corpus.holdout, ...[...attacks.values()].flat()];
  const res = runAlgebraBench(cands, sigmahq, events, (m) => console.error(m));
  res.summary.timing.prepareMs = prepareMs;
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "algebra.json"), JSON.stringify({ benchJson: benchPath.slice(ROOT_DIR.length + 1), ...res }, null, 1) + "\n");
  writeFileSync(join(outDir, "algebra.md"), `# Mithridate rule algebra\n\nFrom ${benchPath.slice(ROOT_DIR.length + 1)} and every rule file under engine/out (out/rules and out/intel), against data/rules/sigmahq.\n` + algebraMarkdown(res));
  const s = res.summary;
  console.log(`algebra: ${s.candidates} rules x ${s.sigmahqRules} SigmaHQ rules: duplicates ${s.duplicates.length}, generalisations ${s.generalisations.length}, new coverage ${s.coverage.new}, covered by a union ${s.coverage.covered}, undecided pairs ${s.relationTotals.undecided}, faults ${s.faults}, differential contradictions ${s.differential.contradictions}; ${(s.timing.totalMs / 1000).toFixed(1)} s. Wrote ${join(outDir, "algebra.json")} and algebra.md`);
  return s.faults > 0 || s.differential.contradictions > 0 ? 1 : 0;
}
