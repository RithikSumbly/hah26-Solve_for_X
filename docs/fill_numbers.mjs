#!/usr/bin/env node
// Fills README.md from the files the engine and the harness write, so no number in it is typed by hand.
//
//   node docs/fill_numbers.mjs            render README.md from docs/README.template.md and write docs/numbers.json
//   node docs/fill_numbers.mjs --key-run  first re-run the key-moment response into docs/key-moment/, then fill
//   node docs/fill_numbers.mjs --check    render without writing; exit 1 if README.md differs from the render
//
// Options for --key-run: --engine-src <dir> runs another copy of engine/src (default: this repo's), and
// --tmp <dir> is where the throwaway run directory goes (default: the system temp directory). The run copies
// the engine source into that directory, so the CLI's ledger append lands there and never in engine/out.
//
// Every value is read from a named file at a recorded path. A missing file, a missing path, a value of the
// wrong kind or a broken invariant stops the run with a message and exit code 1, and nothing is written.
// Re-run it after every `npm run bench`, parity run or key-moment run. Node 18 or later; python3 for compare.py.
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const rel = (p) => path.relative(ROOT, p).split(path.sep).join("/");
const abs = (p) => path.join(ROOT, p);

class Fail extends Error {}
const fail = (msg) => {
  throw new Fail(msg);
};

const args = process.argv.slice(2);
const flag = (name) => args.includes(`--${name}`);
const opt = (name) => {
  const i = args.indexOf(`--${name}`);
  return i >= 0 ? args[i + 1] : undefined;
};

const KEY_EVENT = "57078923e927435a";
const KEY_SOURCE = "data/corpus/attacks/T1562.001__defender-disable-atomics.jsonl";
const KEY_DIR = "docs/key-moment";
const KEY_INCIDENT = `${KEY_DIR}/T1562.001__${KEY_EVENT}.jsonl`;

// ------------------------------------------------------------------------------------------- sources
const loaded = new Map();

function readSource(file, how) {
  if (loaded.has(file)) return loaded.get(file);
  const p = abs(file);
  if (!fs.existsSync(p)) fail(`Missing source ${file}. ${how}`);
  const buf = fs.readFileSync(p);
  const s = {
    file,
    sha256: createHash("sha256").update(buf).digest("hex"),
    modified: fs.statSync(p).mtime.toISOString(),
    readAt: new Date().toISOString(),
    text: buf.toString("utf8"),
  };
  if (file.endsWith(".json")) {
    try {
      s.data = JSON.parse(s.text);
    } catch (e) {
      fail(`Source ${file} is not valid JSON: ${e.message}`);
    }
  }
  loaded.set(file, s);
  return s;
}

const HOW = {
  bench: "Run `cd engine && npm run bench`.",
  bench010: "It is engine/out/bench.json as committed in 95ae31b: `git show 95ae31b:engine/out/bench.json > docs/history/bench-engine-0.1.0.json`.",
  bench020: "It is engine/out/bench.json as committed in bf18b2f: `git show bf18b2f:engine/out/bench.json > docs/history/bench-engine-0.2.0.json`.",
  manifest: "Run `cd data && uv run build.py`.",
  harness: "Run the parity harness: `cd harness && uv run parity.py ../data/rules/sigmahq ../data/corpus/attacks ../data/corpus/benign.holdout.jsonl --out out/sigmahq_matches.json`.",
  match: "Run `cd engine && npm run match -- --rules ../data/rules/sigmahq --events ../data/corpus/attacks,../data/corpus/benign.holdout.jsonl --out out/match-sigmahq.json`.",
  key: "Run `node docs/fill_numbers.mjs --key-run`.",
  exportParity: "Run `cd harness/export && uv run export.py parity ../../data/rules/sigmahq ../../engine/out/rules`.",
  credits: "It ships with the site.",
};

const S = {
  bench: () => readSource("engine/out/bench.json", HOW.bench),
  bench010: () => readSource("docs/history/bench-engine-0.1.0.json", HOW.bench010),
  bench020: () => readSource("docs/history/bench-engine-0.2.0.json", HOW.bench020),
  changes: () => readSource("docs/history/changes.md", "It is written by hand, one section per engine version."),
  manifest: () => readSource("data/corpus/manifest.json", HOW.manifest),
  web: () => readSource("data/corpus-web/manifest.json", HOW.manifest),
  gate: () => readSource("engine/gate.config.json", "It ships with the engine."),
  harness: () => readSource("harness/out/sigmahq_matches.json", HOW.harness),
  match: () => readSource("engine/out/match-sigmahq.json", HOW.match),
  exportParity: () => readSource("harness/export/out/parity.json", HOW.exportParity),
  credits: () => readSource("site/public/CREDITS.txt", HOW.credits),
  benchCert: () => readSource("engine/out/bench/certificates/T1197__bitsadmin.json", HOW.bench),
  bits: () => readSource("data/corpus/attacks/T1197__bitsadmin.jsonl", HOW.manifest),
  keyLog: () => readSource(`${KEY_DIR}/run.log`, HOW.key),
  keyEvents: () => readSource(`${KEY_DIR}/events.jsonl`, HOW.key),
  keyCert: () => {
    const log = S.keyLog().text;
    const m = log.match(/^certificate: (\S+?\/certificates\/([0-9a-f-]+)\.json)( \(unsigned\))?$/m);
    if (!m) fail(`${KEY_DIR}/run.log has no "certificate:" line. ${HOW.key}`);
    if (m[3]) fail(`The key-moment certificate is unsigned. The README says it is signed; run --key-run with the project key in notes/private/.`);
    return readSource(`${KEY_DIR}/certificates/${m[2]}.json`, HOW.key);
  },
  compare: () => {
    if (loaded.has("compare.py")) return loaded.get("compare.py");
    S.harness();
    S.match();
    const r = spawnSync("python3", ["harness/compare.py", "harness/out/sigmahq_matches.json", "engine/out/match-sigmahq.json"], { cwd: ROOT, encoding: "utf8" });
    if (r.error) fail(`Could not run python3 harness/compare.py: ${r.error.message}`);
    // compare.py exits 1 while pySigma refuses one rule the engine compiles (7dc2dedd, Provider_Name); 2 or more is an error.
    if (r.status !== 0 && r.status !== 1) fail(`harness/compare.py failed (exit ${r.status}): ${r.stderr}`);
    const s = { file: "python3 harness/compare.py harness/out/sigmahq_matches.json engine/out/match-sigmahq.json", sha256: null, modified: null, readAt: new Date().toISOString(), text: r.stdout, exit: r.status };
    loaded.set("compare.py", s);
    return s;
  },
};

// ------------------------------------------------------------------------------------------- reading
function at(obj, p, where) {
  const parts = p.match(/[^.[\]]+|\[\d+\]/g) ?? [];
  let cur = obj;
  for (const part of parts) {
    const key = part.startsWith("[") ? Number(part.slice(1, -1)) : part;
    if (cur === null || typeof cur !== "object" || !(key in cur)) fail(`${where}: path ${p} is missing at "${part}".`);
    cur = cur[key];
  }
  if (cur === undefined || cur === null) fail(`${where}: path ${p} is empty.`);
  return cur;
}

const num = (v, where) => {
  if (typeof v !== "number" || !Number.isFinite(v)) fail(`${where}: expected a number, got ${JSON.stringify(v)}.`);
  return v;
};

const benchRows = (pred, where) => {
  const rows = at(S.bench().data, "rows", "engine/out/bench.json");
  if (!Array.isArray(rows) || rows.length === 0) fail("engine/out/bench.json: rows is empty.");
  const out = rows.filter(pred);
  if (out.length === 0) fail(`engine/out/bench.json: no rows match ${where}.`);
  return out;
};
const sumRows = (pred, where, sub) => benchRows(pred, where).reduce((t, r) => t + num(at(r, sub, `rows ${where}`), `rows ${where}.${sub}`), 0);
const gapPred = (r) => r.verdict !== "known";
const shadowPred = (r) => r.verdict === "shadow";

const curve = (label) => {
  const curves = at(S.bench().data, "summary.innate.curves", "engine/out/bench.json");
  const c = curves.find((x) => x.label === label);
  if (!c) fail(`engine/out/bench.json: summary.innate.curves has no curve labelled "${label}".`);
  return c;
};
const point = (label, alpha) => {
  const p = curve(label).points.find((x) => Math.abs(x.alpha - alpha) < 1e-9);
  if (!p) fail(`engine/out/bench.json: curve "${label}" has no point at alpha ${alpha}.`);
  return p;
};
const V3 = () => at(S.bench().data, "summary.innate.chosen", "engine/out/bench.json");
const V2 = "v2 (engine 0.1.0)";

const keyEvents = () => {
  const evs = S.keyEvents().text.split("\n").filter((l) => l.trim().startsWith("{")).map((l) => JSON.parse(l));
  if (evs.length === 0) fail(`${KEY_DIR}/events.jsonl is empty. ${HOW.key}`);
  return evs;
};
const keyEventT = (type) => {
  const e = keyEvents().find((x) => x.type === type);
  if (!e || typeof e.t !== "number") fail(`${KEY_DIR}/events.jsonl has no "${type}" event with a time.`);
  return e.t;
};
const keyLogMs = (label) => {
  const m = S.keyLog().text.match(new RegExp(`${label} (\\d+) ms`));
  if (!m) fail(`${KEY_DIR}/run.log has no "${label} <n> ms".`);
  return Number(m[1]);
};

/** The detection of a rule as inline code: one selection, or several joined by the condition's "and". Each item is
 *  `field|modifiers: value`, a list as `field|modifiers: a, b`; a selection that is a list of alternatives is
 *  `(x or y)`. Anything else (or, not, 1 of) fails, so the prose gets rewritten. */
function simpleDetection(yaml, where) {
  const det = yaml.split(/\ndetection:\n/)[1]?.split(/\n[a-z]+:/)[0];
  if (!det) fail(`${where}: no detection block.`);
  const lines = det.split("\n").filter((l) => l.trim());
  const cond = lines.find((l) => /^\s+condition:/.test(l))?.replace(/^\s+condition:\s*/, "").trim();
  if (!cond || !/^[a-z0-9_]+( and [a-z0-9_]+)*$/.test(cond)) fail(`${where}: the condition is not a plain "and" of selections; rewrite the README sentence that quotes it.\n${det}`);
  const sel = new Map();
  let cur = null;
  for (const l of lines) {
    const m = l.match(/^  ([a-z0-9_]+):\s*$/);
    if (m) { cur = { name: m[1], lines: [] }; sel.set(m[1], cur); continue; }
    if (/^\s+condition:/.test(l)) { cur = null; continue; }
    if (!cur) fail(`${where}: unexpected detection line "${l}".`);
    cur.lines.push(l);
  }
  const unq = (v) => v.trim().replace(/^'(.*)'$/, "$1").replace(/''/g, "'");
  const items = (ls) => {
    const out = [];
    for (const l of ls) {
      const kv = l.trim().replace(/^- /, "").match(/^([A-Za-z]+(?:\|[a-z]+)*):\s*(.*)$/);
      if (kv) out.push({ key: kv[1], vals: kv[2] ? [unq(kv[2])] : [], alt: l.trim().startsWith("- ") });
      else if (l.trim().startsWith("- ") && out.length) out[out.length - 1].vals.push(unq(l.trim().slice(2)));
      else fail(`${where}: cannot read detection line "${l}".`);
    }
    return out;
  };
  const code = (it) => "`" + `${it.key}: ${it.vals.join(", ")}` + "`";
  return cond.split(" and ").map((name) => {
    const s = sel.get(name);
    if (!s) fail(`${where}: the condition names ${name}, which is not a selection.`);
    const its = items(s.lines);
    if (its.length === 0) fail(`${where}: selection ${name} is empty.`);
    if (its.some((i) => i.alt) && !its.every((i) => i.alt)) fail(`${where}: selection ${name} mixes a list with a map.`);
    return its[0].alt && its.length > 1 ? `(${its.map(code).join(" or ")})` : its.map(code).join(" and ");
  }).join(" and ");
}

// Coverage one process later: events SigmaHQ misses whose child or grandchild it catches (same file, ProcessGuid links).
let treeCache = null;
function tree() {
  if (treeCache) return treeCache;
  const h = S.harness().data;
  const caught = new Set();
  for (const ids of Object.values(at(h, "matches", "harness/out/sigmahq_matches.json"))) for (const id of ids) caught.add(id);
  const dir = abs("data/corpus/attacks");
  if (!fs.existsSync(dir)) fail(`Missing data/corpus/attacks. ${HOW.manifest}`);
  const events = [];
  for (const f of fs.readdirSync(dir).filter((n) => n.endsWith(".jsonl")).sort()) {
    for (const line of fs.readFileSync(path.join(dir, f), "utf8").split("\n")) if (line.trim()) events.push({ ...JSON.parse(line), _file: f });
  }
  const kids = new Map();
  for (const e of events) {
    const k = `${e._file}|${e.ParentProcessGuid}`;
    if (!kids.has(k)) kids.set(k, []);
    kids.get(k).push(e);
  }
  const below = (e, depth) => (depth === 0 ? [] : (kids.get(`${e._file}|${e.ProcessGuid}`) ?? []).flatMap((c) => [c, ...below(c, depth - 1)]));
  const missed = events.filter((e) => !caught.has(e.id));
  const covered = missed.filter((e) => below(e, 2).some((d) => caught.has(d.id)));
  const gapFiles = benchRows(gapPred, "[?verdict!='known']").map((r) => r.file);
  const fullyCovered = gapFiles.filter((f) => {
    const m = missed.filter((e) => e._file === f);
    return m.length > 0 && m.every((e) => covered.includes(e));
  });
  treeCache = { events: events.length, missed: missed.length, missedCmd: missed.filter((e) => /\\cmd\.exe$/i.test(e.Image)).length, covered: covered.length, fullyCovered: fullyCovered.length };
  return treeCache;
}
const TREE_PATH = "computed here: events in data/corpus/attacks/*.jsonl in no match list of harness/out/sigmahq_matches.json, linked to children by ProcessGuid and ParentProcessGuid within each file";

// ------------------------------------------------------------------------------------------- formats
const nf = new Intl.NumberFormat("en-GB");
const FMT = {
  int: (v, w) => nf.format(num(v, w)),
  ms: (v, w) => nf.format(Math.round(num(v, w))),
  ms2: (v, w) => num(v, w).toFixed(2),
  s1: (v, w) => (num(v, w) / 1000).toFixed(1),
  // Whole percent, except that a value just short of 100% or just above 0% keeps one decimal, so 645 of 647 never reads 100%.
  pct: (v, w) => {
    num(v, w);
    const r = Math.round(v * 100);
    if ((r === 100 && v < 1) || (r === 0 && v > 0)) return `${(v * 100).toFixed(1)}%`;
    return `${r}%`;
  },
  pct1: (v, w) => `${(num(v, w) * 100).toFixed(1)}%`,
  str: (v, w) => {
    if (typeof v !== "string" || v === "") fail(`${w}: expected text, got ${JSON.stringify(v)}.`);
    return v;
  },
  date: (v, w) => {
    const d = new Date(FMT.str(v, w));
    if (Number.isNaN(d.getTime())) fail(`${w}: not a date: ${v}.`);
    const mon = d.toLocaleString("en-GB", { month: "long", timeZone: "UTC" });
    return `${d.getUTCDate()} ${mon} ${d.getUTCFullYear()}, ${String(d.getUTCHours()).padStart(2, "0")}:${String(d.getUTCMinutes()).padStart(2, "0")} UTC`;
  },
};

// ------------------------------------------------------------------------------------------- the ledger
// Each entry: id, meaning, src (a key of S), path (what was read, as written in docs/numbers.json), fmt, and
// get (optional; by default the path is read from the source's JSON).
const B = "bench";
const D = [];
const def = (id, meaning, src, p, fmt, get) => D.push({ id, meaning, src, path: p, fmt, get });
const ratio = (a, b) => () => a() / b();

// benchmark: identity
def("bench.engine", "engine that produced the benchmark", B, "summary.engine", "str");
def("bench.version", "engine version of the benchmark", B, "summary.engine, version only", "str", () => FMT.str(at(S.bench().data, "summary.engine", B), "summary.engine").replace(/^mithridate-engine /, ""));
def("bench.seed", "response seed", B, "summary.seed", "int");
def("bench.generated", "time the benchmark was generated", B, "summary.generatedAt", "date");
def("bench.files", "attack files", B, "summary.files", "int");
def("bench.attack_events", "attack events", B, "summary.attackEvents", "int");
// like for like
def("bench.known_files", "files SigmaHQ already catches in full", B, "summary.verdicts.known", "int");
def("bench.known_fresh_tested", "fresh variants tested on those files", B, "summary.freshVariantsKnownRows.ours.tested", "int");
def("bench.known_fresh_ours_caught", "of those, caught by the rule bred for comparison", B, "summary.freshVariantsKnownRows.ours.caught", "int");
def("bench.known_fresh_ours_pct", "its recall", B, "summary.freshVariantsKnownRows.ours.recall", "pct");
def("bench.known_fresh_sigmahq_caught", "the same variants caught by any SigmaHQ rule", B, "summary.freshVariantsKnownRows.sigmahqAny.caught", "int");
def("bench.known_fresh_sigmahq_pct", "SigmaHQ's recall on them", B, "summary.freshVariantsKnownRows.sigmahqAny.recall", "pct");
def("bench.known_fresh_sigmahq_med_caught", "the same variants caught by SigmaHQ medium-and-above rules", B, "summary.freshVariantsKnownRows.sigmahqMediumPlus.caught", "int");
def("bench.known_ours_better", "known files where Mithridate caught more", B, "summary.perFileComparison.knownRows.oursBetter", "int");
def("bench.known_ties", "known files with equal counts", B, "summary.perFileComparison.knownRows.ties", "int");
def("bench.known_sigmahq_better", "known files where SigmaHQ caught more", B, "summary.perFileComparison.knownRows.sigmahqBetter", "int");
def("bench.known_norule", "known files where no rule was bred for comparison", B, "summary.perFileComparison.knownRows.noRule", "int");
def("cmp.like_for_like", "who wins on like-for-like recall, in words", B, "summary.freshVariantsKnownRows.sigmahqAny.caught against .ours.caught", "str", () => {
  const k = at(S.bench().data, "summary.freshVariantsKnownRows", B);
  const s = num(k.sigmahqAny.caught, "sigmahqAny.caught"), o = num(k.ours.caught, "ours.caught");
  return s > o ? "SigmaHQ wins on recall" : s === o ? "the two tie on recall" : "Mithridate's rules catch more variants, although they are not deployed";
});
// coverage gaps
def("bench.gap_files", "files where SigmaHQ misses at least one original event", B, "count of rows[?verdict!='known']", "int", () => benchRows(gapPred, "[?verdict!='known']").length);
def("bench.gap_fresh_tested", "fresh variants tested on those files", B, "sum of rows[?verdict!='known'].ours.tested", "int", () => sumRows(gapPred, "[?verdict!='known']", "ours.tested"));
def("bench.gap_fresh_ours_caught", "of those, caught by Mithridate's bred rule", B, "sum of rows[?verdict!='known'].ours.caught", "int", () => sumRows(gapPred, "[?verdict!='known']", "ours.caught"));
def("bench.gap_fresh_sigmahq_caught", "of the same variants, caught by any SigmaHQ rule", B, "sum of rows[?verdict!='known'].sigmahqAny.caught", "int", () => sumRows(gapPred, "[?verdict!='known']", "sigmahqAny.caught"));
def("bench.gap_fresh_ours_pct", "Mithridate's recall on them", B, "sum of rows[?verdict!='known'].ours.caught / sum of .ours.tested", "pct", ratio(() => sumRows(gapPred, "g", "ours.caught"), () => sumRows(gapPred, "g", "ours.tested")));
def("bench.gap_fresh_sigmahq_pct", "SigmaHQ's recall on them", B, "sum of rows[?verdict!='known'].sigmahqAny.caught / sum of .ours.tested", "pct", ratio(() => sumRows(gapPred, "g", "sigmahqAny.caught"), () => sumRows(gapPred, "g", "ours.tested")));
def("bench.gap_ours_better", "gap files where Mithridate caught more", B, "summary.perFileComparison.gapRows.oursBetter", "int");
def("bench.gap_ties", "gap files with equal counts", B, "summary.perFileComparison.gapRows.ties", "int");
def("bench.gap_sigmahq_better", "gap files where SigmaHQ caught more", B, "summary.perFileComparison.gapRows.sigmahqBetter", "int");
def("bench.gap_norule", "gap files with no released rule", B, "summary.perFileComparison.gapRows.noRule", "int");
// files with no rule at all
const noRuleRows = () => at(S.bench().data, "rows", B).filter((r) => !r.rule);
def("norule.count", "attack files for which no rule was bred", B, "count of rows[?!rule]", "int", () => noRuleRows().length);
def("norule.files", "those files, by technique and name", B, "rows[?!rule].file, joined", "str", () => {
  const f = noRuleRows().map((r) => "`" + r.file.replace(/\.jsonl$/, "") + "`");
  return f.length < 2 ? f.join("") : `${f.slice(0, -1).join(", ")} and ${f.at(-1)}`;
});
// process trees in the gap files
def("tree.gap_total", "process trees in the gap files", B, "summary.trees.gapTrees.total", "int");
def("tree.gap_sigmahq", "of those, trees SigmaHQ catches somewhere", B, "summary.trees.gapTrees.sigmahq", "int");
def("tree.gap_union", "of those, trees SigmaHQ or a released Mithridate rule catches", B, "summary.trees.gapTrees.union", "int");
// cross-procedure by half
const half = (h) => () => { const x = at(S.bench().data, "summary.generalisationByHalf", B).find((y) => y.half === h); if (!x) fail(`engine/out/bench.json: generalisationByHalf has no half ${h}.`); return x; };
def("gen.b_caught", "report half: other-file events caught", B, "summary.generalisationByHalf[half=='B'].allRules.caught", "int", () => half("B")().allRules.caught);
def("gen.b_total", "report half: other-file events", B, "summary.generalisationByHalf[half=='B'].allRules.total", "int", () => half("B")().allRules.total);
def("gen.b_pct", "report half: share caught", B, "summary.generalisationByHalf[half=='B'].allRules.caught / .total", "pct1", () => half("B")().allRules.caught / half("B")().allRules.total);
def("gen.a_caught", "tuning half: other-file events caught", B, "summary.generalisationByHalf[half=='A'].allRules.caught", "int", () => half("A")().allRules.caught);
def("gen.a_total", "tuning half: other-file events", B, "summary.generalisationByHalf[half=='A'].allRules.total", "int", () => half("A")().allRules.total);
// holdout by rule set
def("holdout.released_rules", "rules released to shadow", B, "summary.headline.holdout.oursReleased.rules", "int");
def("holdout.released_hits", "holdout events hit by them", B, "summary.headline.holdout.oursReleased.hits", "int");
def("holdout.bred_rules", "all bred rules, rejected ones included", B, "summary.headline.holdout.oursAllBred.rules", "int");
def("holdout.bred_hits", "holdout events hit by them", B, "summary.headline.holdout.oursAllBred.hits", "int");
def("holdout.comparison_rules", "rules bred only for comparison, on files SigmaHQ already catches", B, "count of rows[?verdict=='known' && rule]", "int", () => at(S.bench().data, "rows", B).filter((r) => r.verdict === "known" && r.rule).length);
// rejections: does any rejected response carry a rule? (if none does, the gate's measured checks rejected nothing)
const rejects = () => at(S.bench().data, "rows", B).flatMap((r) => [
  ...(r.verdict === "reject" ? [{ file: r.file, group: 0, rule: r.rule, reasons: r.reasons }] : []),
  ...(r.groups ?? []).filter((g) => g.group > 0 && g.verdict === "reject").map((g) => ({ file: r.file, group: g.group, rule: g.rule, reasons: g.reasons })),
]);
def("reject.with_rule", "rejected responses (first and later antigen groups) that carried a rule", B, "count of rows[?verdict=='reject' && rule] plus rows[].groups[?group>0 && verdict=='reject' && rule]", "int", () => rejects().filter((x) => x.rule).length);
// the variant that slipped past SigmaHQ on the like-for-like files
def("cmp.slipped", "like-for-like fresh variants that no SigmaHQ rule caught", B, "sum of rows[?verdict=='known'].sigmahqMissedVariants", "int", () => at(S.bench().data, "rows", B).filter((r) => r.verdict === "known").reduce((t, r) => t + num(r.sigmahqMissedVariants, "rows[].sigmahqMissedVariants"), 0));
def("variant.rule_cell", "the rule bred from the slipped variant, escaped for a table cell", B, "rows[?variant][0].variant.rule, detection block", "str", () => simpleDetection(FMT.str(at(variantRow(), "rule", "rows[?variant].variant"), "variant.rule"), "slipped-variant rule").replace(/\|/g, "\\|"));
// held-out family split by verdict
const hoBy = (pred, side) => at(S.bench().data, "rows", B).filter(pred).reduce((t, r) => t + num(at(r, side, "rows[]"), side), 0);
def("ho.released_caught", "held-out family variants caught by the released rules", B, "sum of rows[?verdict=='shadow'].heldOutOurs.caught", "int", () => hoBy((r) => r.verdict === "shadow", "heldOutOurs.caught"));
def("ho.released_tested", "held-out family variants on the files with a released rule", B, "sum of rows[?verdict=='shadow'].heldOutOurs.tested", "int", () => hoBy((r) => r.verdict === "shadow", "heldOutOurs.tested"));
def("ho.known_caught", "held-out family variants caught by the comparison rules", B, "sum of rows[?verdict=='known'].heldOutOurs.caught", "int", () => hoBy((r) => r.verdict === "known", "heldOutOurs.caught"));
def("ho.known_tested", "held-out family variants on the like-for-like files", B, "sum of rows[?verdict=='known'].heldOutOurs.tested", "int", () => hoBy((r) => r.verdict === "known", "heldOutOurs.tested"));
def("ho.known_sigmahq", "of those, caught by SigmaHQ", B, "sum of rows[?verdict=='known'].heldOutSigmahq.caught", "int", () => hoBy((r) => r.verdict === "known", "heldOutSigmahq.caught"));
// engine 0.4.0: every antigen group of an incident is bred
def("grp.multi", "attack files with more than one antigen group", B, "summary.groups.filesWithMoreThanOneGroup", "int");
def("grp.later", "antigen groups bred beyond the first, all files", B, "summary.groups.laterGroups", "int");
def("grp.later_shadow", "of those, released to shadow", B, "summary.groups.laterShadow", "int");
def("grp.later_reject", "of those, rejected", B, "summary.groups.laterReject", "int");
def("grp.later_known", "of those, already caught by SigmaHQ", B, "summary.groups.laterKnown", "int");
def("grp.later_released_holdout", "holdout hits of the later groups' released rules", B, "summary.groups.laterReleasedHoldoutHits", "int");
def("grp.uncovered", "events left past the cap of groups", B, "summary.groups.uncoveredEvents", "int");
// the review's quote-insertion attack on the demo incident
const RA = () => at(S.bench().data, "summary.reviewAttacks", B);
const sib = (re) => { const s = at(RA(), "siblings", "reviewAttacks").find((x) => re.test(x.label)); if (!s) fail(`engine/out/bench.json: reviewAttacks.siblings has no entry matching ${re}.`); return s; };
const SINGLE = /every placement of one quote pair/, FAMILY = /quote family variants/;
def("ra.single", "single quote-pair placements tested", B, "summary.reviewAttacks.siblings[label~'every placement of one quote pair'].variants", "int", () => sib(SINGLE).variants);
def("ra.single_v1", "of those, caught by rule v1", B, "summary.reviewAttacks.siblings[...one quote pair].v1", "int", () => sib(SINGLE).v1);
def("ra.single_v2", "of those, caught by rule v2", B, "summary.reviewAttacks.siblings[...one quote pair].v2", "int", () => sib(SINGLE).v2);
def("ra.single_sigmahq", "of those, caught by SigmaHQ", B, "summary.reviewAttacks.siblings[...one quote pair].sigmahq", "int", () => sib(SINGLE).sigmahq);
def("ra.family", "quote-family variants tested", B, "summary.reviewAttacks.siblings[label~'quote family variants'].variants", "int", () => sib(FAMILY).variants);
def("ra.family_v1", "of those, caught by rule v1", B, "summary.reviewAttacks.siblings[...quote family].v1", "int", () => sib(FAMILY).v1);
def("ra.family_v2", "of those, caught by rule v2", B, "summary.reviewAttacks.siblings[...quote family].v2", "int", () => sib(FAMILY).v2);
def("ra.family_sigmahq", "of those, caught by SigmaHQ", B, "summary.reviewAttacks.siblings[...quote family].sigmahq", "int", () => sib(FAMILY).sigmahq);
def("ra.train", "quote variants the dose trained on", B, "summary.reviewAttacks.dose.learnedTrainingVariants", "int");
// mutation families and the atom policy
def("fam.count", "mutation families", "benchCert", "body.metrics.mutants.perFamily.length", "int", () => at(S.benchCert().data, "body.metrics.mutants.perFamily", "certificate").length);
def("policy.entries", "entries in the atom policy", B, "summary.policy.entries.length", "int", () => at(S.bench().data, "summary.policy.entries", B).length);
// all files with a bred rule (used only in the version comparison)
def("bench.fresh_ours_caught", "fresh variants caught, all files", B, "summary.freshVariants.ours.caught", "int");
def("bench.fresh_tested", "fresh variants tested, all files", B, "summary.freshVariants.ours.tested", "int");
def("bench.fresh_ours_pct", "recall on them", B, "summary.freshVariants.ours.recall", "pct");
// held-out family
def("bench.heldout_tested", "variants from the family each rule never trained on", B, "summary.heldOutFamily.ours.tested", "int");
def("bench.heldout_ours_caught", "of those, caught by Mithridate", B, "summary.heldOutFamily.ours.caught", "int");
def("bench.heldout_ours_pct", "Mithridate's recall on them", B, "summary.heldOutFamily.ours.recall", "pct");
def("bench.heldout_sigmahq_pct", "SigmaHQ's recall on the same variants", B, "summary.heldOutFamily.sigmahqAny.recall", "pct");
// holdout
def("bench.holdout_events", "unique benign holdout events", B, "summary.holdout.events", "int");
def("bench.holdout_ours_hits", "hits by all bred rules together", B, "summary.holdout.oursTotalHits", "int");
def("bench.holdout_shadow_hits", "hits by the rules released to shadow", B, "sum of rows[?verdict=='shadow'].holdoutOurs.hits", "int", () => sumRows(shadowPred, "[?verdict=='shadow']", "holdoutOurs.hits"));
def("bench.holdout_sigmahq_any", "holdout events hit by any SigmaHQ rule", B, "summary.holdout.sigmahqAnyRuleUniqueEventsHit", "int");
def("bench.holdout_sigmahq_medium_plus", "holdout events hit by SigmaHQ rules at medium level or higher", B, "summary.holdout.sigmahqMediumPlusUniqueEventsHit", "int");
// verdicts
def("bench.verdict_known", "files left alone because SigmaHQ already catches them", B, "summary.verdicts.known", "int");
def("bench.verdict_shadow", "files whose rule was released to shadow", B, "summary.verdicts.shadow", "int");
def("bench.verdict_reject", "files whose rule the gate rejected", B, "summary.verdicts.reject", "int");
// the variant that slipped past SigmaHQ
const variantRow = () => benchRows((r) => r.variant, "[?variant]")[0].variant;
def("bench.variant_tested", "further variants tested on the rule bred from it", B, "rows[?variant][0].variant.ours.tested", "int", () => at(variantRow(), "ours.tested", "rows[?variant].variant"));
def("bench.variant_ours_caught", "of those, caught by that rule", B, "rows[?variant][0].variant.ours.caught", "int", () => at(variantRow(), "ours.caught", "rows[?variant].variant"));
def("bench.variant_sigmahq_caught", "of the same variants, caught by SigmaHQ", B, "rows[?variant][0].variant.sigmahqAny.caught", "int", () => at(variantRow(), "sigmahqAny.caught", "rows[?variant].variant"));
// time
def("bench.context_ms", "one-time setup: baseline fit and ruleset compile", B, "summary.timing.contextMs", "ms");
def("bench.median_response_ms", "median time of one response", B, "summary.timing.medianResponseMs", "ms");
def("bench.total_s", "whole benchmark, seconds", B, "summary.timing.totalMs / 1000", "s1", () => at(S.bench().data, "summary.timing.totalMs", "bench"));
// generalisation
def("bench.second_sample_caught", "events of other files of the same technique caught", B, "summary.secondSample.caught", "int");
def("bench.second_sample_events", "events of other files of the same technique", B, "summary.secondSample.events", "int");
def("bench.second_sample_pct1", "share caught", B, "summary.secondSample.caught / summary.secondSample.events", "pct1", ratio(() => at(S.bench().data, "summary.secondSample.caught", "b"), () => at(S.bench().data, "summary.secondSample.events", "b")));
def("bench.second_same_program_caught", "of those from the same program, caught", B, "summary.secondSample.sameProgramCaught", "int");
def("bench.second_same_program_events", "events from the same program", B, "summary.secondSample.sameProgramEvents", "int");
// novelty (innate layer)
def("bench.innate_flagged", "attack events the default novelty model flags at a 1% benign rate", B, "summary.innateFlagged", "int");
def("innate.events_a", "attack events in half A (tuning)", B, "summary.innate.split.eventsA", "int");
def("innate.events_b", "attack events in half B (report)", B, "summary.innate.split.eventsB", "int");
const pt = (label, alpha, sub) => () => at(point(label(), alpha), sub, `curve ${label()} @ ${alpha}`);
const v3 = () => V3();
const v2 = () => V2;
def("innate.v3_all_1", "default model, all attack events flagged at 1%", B, "summary.innate.curves[label==chosen].points[alpha==0.01].all.caught", "int", pt(v3, 0.01, "all.caught"));
def("innate.v3_b_1", "default model, half B flagged at 1%", B, "summary.innate.curves[label==chosen].points[alpha==0.01].halfB.caught", "int", pt(v3, 0.01, "halfB.caught"));
def("innate.missed_total", "attack events no SigmaHQ rule catches", B, "summary.innate.curves[label==chosen].points[alpha==0.01].sigmahqMissed.total", "int", pt(v3, 0.01, "sigmahqMissed.total"));
def("innate.v3_missed_1", "default model, SigmaHQ-missed events flagged at 1%", B, "summary.innate.curves[label==chosen].points[alpha==0.01].sigmahqMissed.caught", "int", pt(v3, 0.01, "sigmahqMissed.caught"));
def("innate.v3_missed_5", "default model, SigmaHQ-missed events flagged at 5%", B, "summary.innate.curves[label==chosen].points[alpha==0.05].sigmahqMissed.caught", "int", pt(v3, 0.05, "sigmahqMissed.caught"));
def("innate.v2_missed_1", "engine 0.1.0 model, SigmaHQ-missed events flagged at 1%", B, "summary.innate.curves[label=='v2 (engine 0.1.0)'].points[alpha==0.01].sigmahqMissed.caught", "int", pt(v2, 0.01, "sigmahqMissed.caught"));
def("innate.v3_holdout_1", "default model, holdout flag rate at 1%", B, "summary.innate.curves[label==chosen].points[alpha==0.01].holdout.caught / .holdout.total", "pct1", () => { const p = point(V3(), 0.01); return p.holdout.caught / p.holdout.total; });
// secondary response
def("sec.steps", "secondary-response steps", B, "summary.secondaryResponse.steps", "int");
def("sec.both", "steps where both responses found a complete rule", B, "summary.secondaryResponse.bothMatured", "int");
def("sec.secondary_only", "steps where only the memory-started response did", B, "summary.secondaryResponse.secondaryOnly", "int");
def("sec.naive_only", "steps where only the control did", B, "summary.secondaryResponse.naiveOnly", "int");
def("sec.gen_tie", "steps where both needed the same number of generations", B, "summary.secondaryResponse.generations.tie", "int");
def("sec.sel_secondary", "median selection time, memory-started (ms)", B, "summary.secondaryResponse.selectionMs.secondaryMedian", "ms");
def("sec.sel_naive", "median selection time, control (ms)", B, "summary.secondaryResponse.selectionMs.naiveMedian", "ms");
// exposure curve
const expo = () => at(S.bench().data, "summary.exposureSummary", "engine/out/bench.json");
def("exp.techniques", "techniques with more than one file", B, "count of summary.exposureSummary", "int", () => expo().length);
def("exp.all_detected", "techniques where every file ended up detected", B, "count of summary.exposureSummary[?finalFilesDetected==files]", "int", () => expo().filter((x) => num(x.finalFilesDetected, "exposureSummary") === num(x.files, "exposureSummary")).length);
def("exp.oos_files", "files tested before their own exposure", B, "sum of summary.exposureSummary[].outOfSample.files", "int", () => expo().reduce((t, x) => t + num(at(x, "outOfSample.files", "exposureSummary"), "oos"), 0));
def("exp.oos_detected", "of those, already detected by the memory of earlier files", B, "sum of summary.exposureSummary[].outOfSample.detected", "int", () => expo().reduce((t, x) => t + num(at(x, "outOfSample.detected", "exposureSummary"), "oos"), 0));
def("exp.self_hits_max", "most benign training events any remembered rule fired on", B, "max of summary.exposureSummary[].selfHitsMax", "int", () => Math.max(...expo().map((x) => num(x.selfHitsMax, "selfHitsMax"))));
// the visitor's dose
def("dose.variants", "fresh command-line-only variants replayed through evaluateVariant", B, "summary.dose.variants", "int");
def("dose.agreement", "times it agreed with the full rule test", B, "summary.dose.agreement", "int");
def("dose.warm_median", "median warm time per variant (ms)", B, "summary.dose.warmMs.median", "ms2");
def("dose.warm_p95", "95th percentile warm time (ms)", B, "summary.dose.warmMs.p95", "ms2");
def("dose.cold_median", "median first call per rule (ms)", B, "summary.dose.coldMs.median", "ms2");
// bred rules that encode the lab run (the atom policy should leave none)
const HARNESS = /atomics|AtomicRedTeam|Invoke-AtomicTest|redcanaryco|'Hello'|'World'/i;
const bredYaml = () => at(S.bench().data, "rows", B).filter((r) => r.rule).map((r) => FMT.str(r.rule, "rows[].rule"));
def("rules.bred_parent", "bred rules with a ParentImage condition", B, "count of rows[?rule] whose rule names ParentImage", "int", () => bredYaml().filter((y) => /ParentImage/.test(y)).length);
def("rules.bred_harness", "bred rules containing a test-harness string", B, `count of rows[?rule] whose rule matches ${HARNESS}`, "int", () => bredYaml().filter((y) => HARNESS.test(y)).length);
const expYaml = () => at(S.bench().data, "summary.exposureCurves", B).flatMap((c) => c.steps).flatMap((s) => [s.yaml, s.rejectedYaml]).filter((y) => typeof y === "string" && y);
def("rules.exp_rules", "rules remembered or rejected across the exposure curves", B, "count of summary.exposureCurves[].steps[].yaml and .rejectedYaml", "int", () => expYaml().length);
def("rules.exp_flagged", "of those, rules with a harness string or a ParentImage condition", B, `count of those matching ${HARNESS} or ParentImage`, "int", () => expYaml().filter((y) => HARNESS.test(y) || /ParentImage/.test(y)).length);
// engine 0.1.0, for the comparison
const O = "bench010";
// engine 0.1.0 and 0.2.0 appear in the version table (BLOCKS.history), read from docs/history/.
const oldRow = (file) => {
  const r = at(S.bench010().data, "rows", "bench 0.1.0").find((x) => x.file === file);
  if (!r) fail(`docs/history/bench-engine-0.1.0.json has no row ${file}.`);
  return r;
};
const OBF = "T1059.001__obfuscated-powershell.jsonl";
def("drop.obf", "other-file events lost by the obfuscated-powershell rule between 0.1.0 and 0.2.0", "bench020", `0.1.0 rows[?file=='${OBF}'].secondSample.caught minus the same in docs/history/bench-engine-0.2.0.json`, "int",
  () => num(oldRow(OBF).secondSample.caught, "old row") - num(at(S.bench020().data, "rows", "bench 0.2.0").find((r) => r.file === OBF)?.secondSample?.caught, "0.2.0 row"));
def("drop.total", "other-file events lost between 0.1.0 and 0.2.0", "bench020", "0.1.0 summary.secondSample.caught minus 0.2.0 summary.secondSample.caught", "int",
  () => num(at(S.bench010().data, "summary.secondSample.caught", "old"), "old") - num(at(S.bench020().data, "summary.secondSample.caught", "0.2.0"), "0.2.0"));
// corpus
const M = "manifest";
const hostsOf = (split) => () => Object.values(at(S.manifest().data, "benign_stats", "manifest")).filter((h) => h.split === split).length;
def("manifest.benign_train", "benign training events (self)", M, "totals.benign_train", "int");
def("manifest.benign_holdout", "benign held-out events", M, "totals.benign_holdout", "int");
def("manifest.train_hosts", "lab hosts in the training baseline", M, "count of benign_stats[?split=='train']", "int", hostsOf("train"));
def("manifest.holdout_hosts", "lab hosts held out", M, "count of benign_stats[?split=='holdout']", "int", hostsOf("holdout"));
def("manifest.all_hosts", "lab hosts in all", M, "count of benign_stats", "int", () => Object.keys(at(S.manifest().data, "benign_stats", M)).length);
def("manifest.attack_files", "attack files", M, "totals.attack_files", "int");
def("manifest.attack_events", "attack events", M, "totals.attack_events", "int");
def("manifest.techniques", "ATT&CK techniques", M, "totals.attack_techniques.length", "int", () => at(S.manifest().data, "totals.attack_techniques", M).length);
def("manifest.rules", "SigmaHQ process-creation rules", M, "rules.count", "int");
def("manifest.rules_commit", "SigmaHQ commit", M, "rules.commit, first 7 characters", "str", () => FMT.str(at(S.manifest().data, "rules.commit", M), "rules.commit").slice(0, 7));
const attackFiles = (prefix) => Object.entries(at(S.manifest().data, "files", M)).filter(([n, f]) => n.startsWith("attacks/") && String(f.source_id ?? "").startsWith(prefix));
def("manifest.splunk_events", "attack events from splunk/attack_data", M, "sum of files[attacks/*, source_id splunk:*].events", "int", () => attackFiles("splunk:").reduce((t, [, f]) => t + f.events, 0));
def("manifest.splunk_files", "attack files from splunk/attack_data", M, "count of files[attacks/*, source_id splunk:*]", "int", () => attackFiles("splunk:").length);
def("manifest.otrf_events", "attack events from OTRF Security-Datasets", M, "sum of files[attacks/*, source_id otrf:*].events", "int", () => attackFiles("otrf:").reduce((t, [, f]) => t + f.events, 0));
def("manifest.otrf_files", "attack files from OTRF Security-Datasets", M, "count of files[attacks/*, source_id otrf:*]", "int", () => attackFiles("otrf:").length);
def("manifest.sigmahq_caught", "original attack events any SigmaHQ rule catches", "harness", "summary.attack_events_caught_by_any_rule", "int");
def("manifest.sigmahq_missed", "original attack events no SigmaHQ rule catches", "harness", "summary.attack_events - summary.attack_events_caught_by_any_rule", "int",
  () => num(at(S.harness().data, "summary.attack_events", "harness"), "h") - num(at(S.harness().data, "summary.attack_events_caught_by_any_rule", "harness"), "h"));
def("manifest.holdout_bound_pct", "rule-of-three 95% upper bound for zero hits on the holdout, as a percentage", M, "3 / totals.benign_holdout", "str", () => `${((3 / num(at(S.manifest().data, "totals.benign_holdout", M), M)) * 100).toFixed(3)}%`);
def("manifest.holdout_bound_10k", "the same bound per 10,000 events", M, "3 / totals.benign_holdout * 10000", "str", () => ((3 / num(at(S.manifest().data, "totals.benign_holdout", M), M)) * 10000).toFixed(1));
def("web.cap", "benign events per file in the browser's sample", "web", "cap_per_benign_file", "int");
def("bits.events", "events in the BITS jobs incident", "bits", "line count of data/corpus/attacks/T1197__bitsadmin.jsonl", "int", () => S.bits().text.split("\n").filter((l) => l.trim()).length);
// one process later
def("tree.missed_cmd", "SigmaHQ-missed attack events that are cmd.exe", "harness", TREE_PATH, "int", () => tree().missedCmd);
def("tree.covered", "SigmaHQ-missed events whose child or grandchild SigmaHQ catches", B, "summary.trees.sigmahqMissedWithCaughtChildOrGrandchild (checked against " + TREE_PATH + ")", "int", () => at(S.bench().data, "summary.trees.sigmahqMissedWithCaughtChildOrGrandchild", B));
def("tree.gap_files_covered", "gap files whose every missed event has a caught child or grandchild", B, "summary.trees.gapFilesMissesCoveredLater.length (checked against the same computation)", "int", () => at(S.bench().data, "summary.trees.gapFilesMissesCoveredLater", B).length);
// gate
const G = "gate";
def("gate.mutant_recall", "least share of fresh variants a rule must catch", G, "mutantRecallMin", "pct");
def("gate.min_mutants", "least number of fresh variants", G, "minMutantsTested", "int");
def("gate.holdout_min", "least number of held-out events", G, "holdoutMinEvents", "int");
def("gate.runtime_share", "most a rule may add to the ruleset's running time", G, "runtimeShareMax", "pct");
def("gate.checks", "checks the gate runs", "benchCert", "body.gate.checks.length", "int", () => at(S.benchCert().data, "body.gate.checks", "certificate").length);
def("sigmahq.medium_plus_rules", "SigmaHQ rules at medium, high or critical level", "benchCert", "body.metrics.sigmahq.byLevel[?group=='medium/high/critical'].rules", "int",
  () => at(S.benchCert().data, "body.metrics.sigmahq.byLevel", "certificate").find((g) => g.group === "medium/high/critical")?.rules);
def("sigmahq.low_rules", "SigmaHQ rules at informational or low level", "benchCert", "body.metrics.sigmahq.byLevel[?group=='informational/low'].rules", "int",
  () => at(S.benchCert().data, "body.metrics.sigmahq.byLevel", "certificate").find((g) => g.group === "informational/low")?.rules);
// parity
const compareNum = (label) => () => {
  const m = S.compare().text.split("\n")[0].match(new RegExp(`${label}:\\s*(\\d+)`));
  if (!m) fail(`compare.py's first line has no "${label}:": ${S.compare().text.split("\n")[0]}`);
  return Number(m[1]);
};
def("parity.rules_compared", "rules both evaluators ran", "compare", "first line, the number after 'rules compared:'", "int", compareNum("rules compared"));
def("parity.rules_identical", "of those, rules that matched exactly the same events", "compare", "first line, the number after 'identical:'", "int", compareNum("identical"));
def("parity.events", "real events both evaluators read", "harness", "meta.events", "int");
// the key moment
const K = "keyCert";
def("key.context_ms", "one-time setup: baseline fit and ruleset compile", "keyLog", "the number after 'context' on the line starting 'context'", "ms", () => keyLogMs("context"));
def("key.response_ms", "time from incident to signed certificate, after setup", "keyLog", "the number after 'response' on the line starting 'context'", "ms", () => keyLogMs("response"));
def("key.bred_ms", "time from incident to the winning rule", "keyEvents", "t of the event with type 'winner'", "ms", () => keyEventT("winner"));
def("key.ruleset_pass_ms", "one timed pass of the whole SigmaHQ ruleset over the holdout", K, "body.metrics.cost.rulesetMsPer100k * body.metrics.holdout.events / 100000", "ms",
  () => (num(at(S.keyCert().data, "body.metrics.cost.rulesetMsPer100k", K), K) * num(at(S.keyCert().data, "body.metrics.holdout.events", K), K)) / 100000);
def("key.fresh_caught", "fresh variants caught", K, "body.metrics.mutants.all.caught", "int");
def("key.fresh_tested", "fresh variants tested", K, "body.metrics.mutants.all.tested", "int");
def("key.train_caught", "fresh variants caught in the families it trained on", K, "body.metrics.mutants.trainingFamilies.caught", "int");
def("key.train_tested", "fresh variants tested in those families", K, "body.metrics.mutants.trainingFamilies.tested", "int");
def("key.heldout_family", "the family it never trained on", K, "body.metrics.mutants.heldOutFamily", "str");
def("key.heldout_caught", "variants of that family caught", K, "body.metrics.mutants.heldOut.caught", "int");
def("key.heldout_tested", "variants of that family tested", K, "body.metrics.mutants.heldOut.tested", "int");
def("key.sigmahq_fresh_caught", "the same variants caught by any SigmaHQ rule", K, "body.metrics.sigmahq.mutantsCaught", "int");
def("key.holdout_hits", "hits on held-out benign events", K, "body.metrics.holdout.hits", "int");
def("key.holdout_events", "held-out benign events", K, "body.metrics.holdout.events", "int");
def("key.verdict", "the gate's verdict", K, "body.gate.verdict", "str");
def("key.rule", "the rule's detection", K, "body.rule.yaml, detection block", "str", () => simpleDetection(at(S.keyCert().data, "body.rule.yaml", K), "key-moment rule"));
// In a GitHub table a pipe ends the cell even inside a code span, so the table copy escapes it.
def("key.rule_cell", "the rule's detection, escaped for a table cell", K, "body.rule.yaml, detection block", "str", () => simpleDetection(at(S.keyCert().data, "body.rule.yaml", K), "key-moment rule").replace(/\|/g, "\\|"));

// SIEM exports: round-trip parity matrix (harness/export/out/parity.json, committed in 0065546)
const X = "exportParity";
const exSum = () => at(S.exportParity().data, "summary", "harness/export/out/parity.json");
const exNeg = () => at(S.exportParity().data, "negative_control", "harness/export/out/parity.json");
def("export.rules", "rules the export parity run checked", X, "rows.length", "int", () => at(S.exportParity().data, "rows", "harness/export/out/parity.json").length);
def("export.bred_rules", "of those, rules from engine/out/rules (the rest are SigmaHQ's)", X, "rows.length minus manifest rules.count", "int", () => at(S.exportParity().data, "rows", "harness/export/out/parity.json").length - at(S.manifest().data, "rules.count", "data/corpus/manifest.json"));
def("export.events", "corpus events each exported query was evaluated on", X, "events", "int");
def("export.targets", "query languages and products exported to", X, "summary, number of targets", "int", () => Object.keys(exSum()).length);
def("export.neg_cells", "cells the negative control altered", X, "negative_control[*].mutated, summed", "int", () => Object.values(exNeg()).reduce((t, x) => t + num(x.mutated, "negative_control.mutated"), 0));
def("export.neg_detected", "of those, cells where the checker reported different hits", X, "negative_control[*].detected, summed", "int", () => Object.values(exNeg()).reduce((t, x) => t + num(x.detected, "negative_control.detected"), 0));
def("export.pysigma", "pySigma version the exports ran on", X, "versions.pysigma", "str", () => FMT.str(at(S.exportParity().data, "versions.pysigma", "harness/export/out/parity.json"), "versions.pysigma"));
def("export.differs", "cells whose query matches different events than the engine even when read as Sigma intends", X, "summary[*].differs, summed", "int", () => Object.values(exSum()).reduce((t, x) => t + (x.differs ?? 0), 0));
def("export.identical", "cells whose query matches exactly the engine's events, with at least one hit", X, "summary[*].identical, summed", "int", () => Object.values(exSum()).reduce((t, x) => t + (x.identical ?? 0), 0));
def("export.not_run", "what the parity run states it did not do", X, "not_run", "str");
def("export.seconds", "seconds the parity run took", X, "seconds", "int", () => Math.round(num(at(S.exportParity().data, "seconds", "harness/export/out/parity.json"), "seconds")));
def("model.id", "model recorded in the benchmark certificate", "benchCert", "body.model.id", "str");
def("credits.sounds", "CC0 recordings credited in site/public/CREDITS.txt", "credits", "count of lines of the form \"title\" by author", "int", () => (S.credits().text.match(/^".*" by .+$/gm) ?? []).length);
def("credits.authors", "their authors", "credits", "the authors on those lines, sorted", "str", () => {
  const a = [...new Set((S.credits().text.match(/^".*" by .+$/gm) ?? []).map((l) => l.replace(/^.*" by /, "").trim()))].sort((x, y) => x.toLowerCase().localeCompare(y.toLowerCase()));
  if (a.length === 0) fail("site/public/CREDITS.txt lists no author.");
  return a.length < 2 ? a.join("") : `${a.slice(0, -1).join(", ")} and ${a.at(-1)}`;
});

// ------------------------------------------------------------------------------------------- blocks
// Generated tables. Each cell is read from bench.json; the block's entry in numbers.json names the paths.
/** Every benchmark in docs/history plus the current one, oldest first, one per engine version. */
let histCache = null;
function histories() {
  if (histCache) return histCache;
  const cur = S.bench();
  const ver = (d, f) => FMT.str(at(d, "summary.engine", f), `${f} summary.engine`).replace(/^mithridate-engine /, "");
  const dir = abs("docs/history");
  const files = fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => /^bench-engine-[\d.]+\.json$/.test(f)) : [];
  const out = files.map((f) => { const s = readSource(`docs/history/${f}`, "It is a committed engine/out/bench.json kept for the version table."); const v = ver(s.data, s.file); if (`bench-engine-${v}.json` !== f) fail(`docs/history/${f} holds engine ${v}; name it bench-engine-${v}.json.`); return { version: v, data: s.data, file: s.file }; });
  const curV = ver(cur.data, cur.file);
  const kept = out.filter((h) => h.version !== curV);
  const same = out.find((h) => h.version === curV);
  if (same) {
    // A snapshot of the current version must not disagree with the live bench on anything but timings.
    const strip = (d) => JSON.stringify(d.summary, (k, v) => (/(ms|Ms|generatedAt|timing)$/.test(k) ? undefined : v));
    if (strip(same.data) !== strip(cur.data)) fail(`${same.file} is engine ${curV} but differs from engine/out/bench.json. The engine was re-run under the same version number; refresh the snapshot or bump the version.`);
  }
  kept.push({ version: curV, data: cur.data, file: cur.file });
  const key = (v) => v.split(".").map((x) => x.padStart(4, "0")).join(".");
  histCache = kept.sort((a, c) => (key(a.version) < key(c.version) ? -1 : 1));
  return histCache;
}

const BLOCKS = {
  history: {
    meaning: "the same measures for every engine version, from docs/history/bench-engine-*.json and engine/out/bench.json",
    src: B,
    path: "summary.innateFlagged, .attackEvents, .secondSample, .freshVariants.ours, .freshVariantsKnownRows.ours, .heldOutFamily.ours, .holdout.oursTotalHits, .verdicts, .timing.medianResponseMs of each benchmark",
    render: () => {
      const H = histories();
      const g = (h, p) => at(h.data, p, h.file);
      const of = (h, p) => `${FMT.int(g(h, `${p}.caught`), p)} of ${FMT.int(g(h, `${p}.tested`), p)} (${FMT.pct(g(h, `${p}.recall`), p)})`;
      const rows = [
        ["Attack events the novelty score flags at a 1% benign alert rate", (h) => `${FMT.int(g(h, "summary.innateFlagged"), "innate")} of ${FMT.int(g(h, "summary.attackEvents"), "events")}`],
        ["Rules bred on one file, catching events of other files of the same technique", (h) => `${FMT.int(g(h, "summary.secondSample.caught"), "s")} of ${FMT.int(g(h, "summary.secondSample.events"), "s")}`],
        ["Fresh variants caught, all files with a bred rule", (h) => of(h, "summary.freshVariants.ours")],
        ["Fresh variants caught on the like-for-like files", (h) => of(h, "summary.freshVariantsKnownRows.ours")],
        ["The held-out family", (h) => of(h, "summary.heldOutFamily.ours")],
        ["Holdout hits, all bred rules", (h) => FMT.int(g(h, "summary.holdout.oursTotalHits"), "hits")],
        ["Released to shadow, rejected", (h) => `${FMT.int(g(h, "summary.verdicts.shadow"), "v")}, ${FMT.int(g(h, "summary.verdicts.reject"), "v")}`],
        ["Median response", (h) => `${FMT.ms(g(h, "summary.timing.medianResponseMs"), "ms")} ms`],
      ];
      const L = [`| Measure | ${H.map((h) => `Engine ${h.version}`).join(" | ")} |`, `|---|${H.map(() => "---|").join("")}`];
      for (const [label, f] of rows) L.push(`| ${label} | ${H.map(f).join(" | ")} |`);
      return L.join("\n");
    },
  },
  version_notes: {
    meaning: "what each engine version in the table changed, from docs/history/changes.md",
    src: "changes",
    path: "the '## <version>' sections for every version after the first in the table",
    render: () => {
      const text = S.changes().text;
      const parts = [];
      for (const h of histories().slice(1)) {
        const m = text.match(new RegExp(`^## ${h.version.replace(/\./g, "\\.")}\\n+([\\s\\S]*?)(?=\\n## |$)`, "m"));
        if (m) parts.push(m[1].trim());
        else console.warn(`fill_numbers: docs/history/changes.md has no "## ${h.version}" section; the README shows the version's numbers without notes. Add one from that version's report.`);
      }
      return parts.join("\n\n");
    },
  },
  export_matrix: {
    meaning: "the SIEM export round-trip parity matrix: per target, how many rules fell in each status",
    src: X,
    path: "summary[target][status]",
    render: () => {
      const s = exSum();
      const cols = ["identical", "identical_zero", "identical_if_normalised", "differs", "not_expressible", "not_checked"];
      const rows = at(S.exportParity().data, "rows", "harness/export/out/parity.json").length;
      const L = [`| Target | ${cols.map((c) => "`" + c + "`").join(" | ")} |`, `|---|${cols.map(() => "---|").join("")}`];
      for (const [t, x] of Object.entries(s)) {
        const total = cols.reduce((a, c) => a + (x[c] ?? 0), 0);
        if (total !== rows) fail(`harness/export/out/parity.json: target ${t} has ${total} cells for ${rows} rules.`);
        L.push(`| \`${t}\` | ${cols.map((c) => FMT.int(x[c] ?? 0, `summary.${t}.${c}`)).join(" | ")} |`);
      }
      return L.join("\n");
    },
  },
  libraries: {
    meaning: "libraries and their installed versions, from each package-lock.json and uv.lock",
    src: "credits",
    srcLabel: "the package-lock.json of engine, server, mcp, site, console and transparency, and the uv.lock of data, harness and harness/export",
    path: "package-lock.json packages[node_modules/<name>].version; uv.lock [[package]] version",
    render: () => {
      const npm = [
        ["engine", "@anthropic-ai/sdk", "Optional model proposer (off by default)"],
        ["engine", "@noble/curves", "Ed25519 signatures"],
        ["engine", "@noble/hashes", "SHA-256"],
        ["engine", "yaml", "Reading Sigma rules"],
        ["engine", "zod", "Schema checks"],
        ["engine", "typescript", "Language (development)"],
        ["engine", "vitest", "Tests (development)"],
        ["server", "fastify", "The service's HTTP server"],
        ["server", "@fastify/swagger", "OpenAPI document"],
        ["server", "@simplewebauthn/server", "Passkey sign-in (WebAuthn) in the service"],
        ["server", "vitest", "Tests (development)"],
        ["server", "tsx", "Runs the service's TypeScript (development)"],
        ["mcp", "@modelcontextprotocol/sdk", "The MCP server's protocol library"],
        ["mcp", "zod", "Schema checks for MCP tool inputs"],
        ["site", "vite", "Build for the site (development)"],
        ["console", "redoc", "The console's API reference"],
        ["console", "puppeteer-core", "Drives the console end-to-end tests (development)"],
        ["transparency", "@noble/curves", "Signatures for the transparency log"],
        ["transparency", "@noble/hashes", "Merkle tree hashing"],
      ];
      const py = [
        ["harness", "pysigma", "Reference Sigma implementation for parity"],
        ["harness", "pysigma-backend-sqlite", "SQLite backend for parity"],
        ["data", "evtx", "Reading Windows event logs to build the corpus"],
        ["data", "pyyaml", "Reading rule files"],
        ["harness/export", "pysigma", "Sigma conversion for the SIEM exports"],
        ["harness/export", "pysigma-backend-splunk", "Splunk SPL export"],
        ["harness/export", "pysigma-backend-kusto", "Defender XDR and Sentinel KQL export"],
        ["harness/export", "pysigma-backend-elasticsearch", "Elastic Lucene, ES\\|QL and EQL export"],
        ["harness/export", "pysigma-pipeline-sysmon", "Sysmon field mapping"],
        ["harness/export", "pysigma-pipeline-windows", "Windows field mapping"],
      ];
      const L = ["| Library | Version | Where | What for |", "|---|---|---|---|"];
      for (const [dir, name, why] of npm) {
        const f = `${dir}/package-lock.json`;
        const v = at(readSource(f, "Run npm ci in that folder.").data, `packages.node_modules/${name}.version`, f);
        L.push(`| ${name} | ${FMT.str(v, f)} | \`${dir}\` | ${why} |`);
      }
      for (const [dir, name, why] of py) {
        const f = `${dir}/uv.lock`;
        const m = readSource(f, "Run uv lock in that folder.").text.match(new RegExp(`\\[\\[package\\]\\]\\nname = "${name}"\\nversion = "([^"]+)"`));
        if (!m) fail(`${f} has no package ${name}.`);
        L.push(`| ${name} | ${m[1]} | \`${dir}\` | ${why} |`);
      }
      return L.join("\n");
    },
  },
  innate_curve: {
    meaning: "novelty against the benign alert rate, default model and the engine 0.1.0 model",
    src: B,
    path: "summary.innate.curves[label==chosen and label=='v2 (engine 0.1.0)'].points[*]: oofRate, all, halfB, sigmahqMissed, holdout",
    render: () => {
      const a = curve(V3()).points;
      const lines = [
        "| Benign alert rate (measured) | Default model: all attack events | Report half | Missed by SigmaHQ | Engine 0.1.0 model: all | Held-out hosts flagged, default / 0.1.0 |",
        "|---|---|---|---|---|---|",
      ];
      for (const p of a) {
        const q = point(V2, p.alpha);
        const frac = (x) => `${FMT.int(x.caught, "caught")} of ${FMT.int(x.total, "total")}`;
        const alphaPct = `${+(p.alpha * 100).toFixed(2)}%`;
        lines.push(`| ${alphaPct} (${(num(p.oofRate, "oofRate") * 100).toFixed(2)}%) | ${frac(p.all)} | ${frac(p.halfB)} | ${frac(p.sigmahqMissed)} | ${frac(q.all)} | ${FMT.pct1(p.holdout.caught / p.holdout.total, "holdout")} / ${FMT.pct1(q.holdout.caught / q.holdout.total, "holdout")} |`);
      }
      return lines.join("\n");
    },
  },
};

// ------------------------------------------------------------------------------------------- checks
function invariants(v) {
  const n = (id) => {
    if (!(id in v)) fail(`internal: ${id} was not computed.`);
    return v[id].raw;
  };
  const b = S.bench().data.summary;
  const eq = (a, c, what) => {
    if (a !== c) fail(`Invariant broken: ${what} (${a} against ${c}).`);
  };
  eq(n("bench.gap_files"), b.verdicts.shadow + b.verdicts.reject, "gap files = shadow + reject");
  eq(n("bench.gap_fresh_tested"), b.freshVariants.ours.tested - b.freshVariantsKnownRows.ours.tested, "gap variants = all variants minus like-for-like variants");
  eq(n("bench.gap_fresh_ours_caught"), b.freshVariants.ours.caught - b.freshVariantsKnownRows.ours.caught, "gap catches = all minus like-for-like (Mithridate)");
  eq(n("bench.gap_fresh_sigmahq_caught"), b.freshVariants.sigmahqAny.caught - b.freshVariantsKnownRows.sigmahqAny.caught, "gap catches = all minus like-for-like (SigmaHQ)");
  eq(n("bench.known_files"), n("bench.known_ours_better") + n("bench.known_ties") + n("bench.known_sigmahq_better") + n("bench.known_norule"), "known files = better + ties + worse + no rule");
  eq(n("bench.gap_files"), n("bench.gap_ours_better") + n("bench.gap_ties") + n("bench.gap_sigmahq_better") + n("bench.gap_norule"), "gap files = better + ties + worse + no rule");
  eq(n("norule.count"), n("bench.known_norule") + n("bench.gap_norule"), "files without a rule = known without a rule + gap without a rule");
  eq(n("holdout.bred_rules"), n("bench.files") - n("norule.count"), "bred rules = files minus files without a rule");
  eq(n("holdout.released_rules"), n("bench.verdict_shadow"), "released rules = shadow verdicts");
  eq(n("holdout.bred_hits"), n("bench.holdout_ours_hits"), "holdout hits of all bred rules: headline = summary.holdout");
  eq(n("holdout.released_hits"), n("bench.holdout_shadow_hits"), "holdout hits of released rules: headline = sum of shadow rows");
  eq(b.headline.likeForLike.ours.caught, n("bench.known_fresh_ours_caught"), "like-for-like catches: headline = freshVariantsKnownRows");
  eq(b.headline.gaps.ours.caught, n("bench.gap_fresh_ours_caught"), "gap catches: headline = sum of gap rows");
  eq(n("tree.covered"), tree().covered, "misses covered one process later: bench = this script's own count from the harness");
  eq(n("tree.gap_files_covered"), tree().fullyCovered, "gap files covered one process later: bench = this script's own count");
  eq(b.trees.sigmahqMissedEvents, n("manifest.sigmahq_missed"), "events SigmaHQ misses: bench trees = harness");
  eq(n("bench.files"), n("manifest.attack_files"), "bench files = manifest attack files");
  eq(n("bench.attack_events"), n("manifest.attack_events"), "bench attack events = manifest attack events");
  eq(n("bench.holdout_events"), n("manifest.benign_holdout"), "bench holdout = manifest holdout");
  eq(n("innate.missed_total"), n("manifest.sigmahq_missed"), "events SigmaHQ misses: bench = harness");
  eq(n("innate.events_a") + n("innate.events_b"), n("bench.attack_events"), "half A + half B = all attack events");
  eq(n("manifest.splunk_files") + n("manifest.otrf_files"), n("manifest.attack_files"), "attack files by source add up");
  eq(n("manifest.splunk_events") + n("manifest.otrf_events"), n("manifest.attack_events"), "attack events by source add up");
  eq(n("manifest.sigmahq_missed"), tree().missed, "events SigmaHQ misses: harness summary = harness match lists");
  eq(n("parity.events"), at(S.match().data, "meta.events", "engine/out/match-sigmahq.json"), "parity events: pySigma = engine");
  eq(n("manifest.rules"), at(S.match().data, "meta.rules_files", "engine/out/match-sigmahq.json"), "rules: manifest = engine match");
  eq(at(S.compare().text.match(/different:\s*(\d+)/) ?? [], "1", "compare.py"), "0", "compare.py reports no rule with different matches");
  eq(b.variants.run, 1, "exactly one slipped variant was answered as a new incident; the README row is singular");
  eq(n("key.holdout_events"), n("bench.holdout_events"), "key moment and bench read the same holdout");
  eq(n("key.train_caught") + n("key.heldout_caught"), n("key.fresh_caught"), "key moment: trained + held-out = all");
  eq(n("key.train_tested") + n("key.heldout_tested"), n("key.fresh_tested"), "key moment: trained + held-out tested = all");
  const keyBody = S.keyCert().data.body;
  eq(`mithridate-engine ${keyBody.engine.version}`, b.engine, "key moment and bench come from the same engine version (re-run with --key-run)");
  for (const f of b.corpus.filter((x) => x.name.startsWith("data/corpus/benign"))) {
    const kf = keyBody.corpus.files.find((x) => x.name === f.name);
    eq(kf?.sha256, f.sha256, `key moment and bench read the same ${f.name}`);
  }
  eq(keyBody.incident.seedEventIds.join(","), KEY_EVENT, "the key moment's seed is the key event");
  eq(at(S.harness().data, "matches", "harness").constructor, Object, "harness matches is a map");
  for (const ids of Object.values(S.harness().data.matches)) if (ids.includes(KEY_EVENT)) fail(`Invariant broken: the README says no SigmaHQ rule catches ${KEY_EVENT}, but the harness has a match.`);
  // Prose in the template that depends on what the numbers are, not only on their values.
  const prose = (ok, msg) => {
    if (!ok) fail(`The README prose no longer matches the data: ${msg}. Rewrite that sentence in docs/README.template.md.`);
  };
  const ra = b.reviewAttacks;
  prose(ra.dose.outcome === "learned" && ra.dose.learnedFamilies.includes("quote"), "the quote-insertion row says one dose learned the quote class");
  prose(ra.attempts.some((x) => x.related === false && !x.v1 && !x.v2) && ra.attempts.some((x) => /tr"ansfer"/.test(x.commandLine) && !x.v1 && x.v2), "the quote-insertion row says v1 slipped on /tr\"ansfer\", v2 caught it, and an unrelated line was refused");
  prose(n("ra.single_v2") === n("ra.single") && n("ra.single_v1") < n("ra.single"), "the quote-insertion row says v1 missed some placements and v2 none");
  prose(n("sec.naive_only") === 0 && n("sec.gen_tie") === n("sec.both") && n("sec.sel_secondary") >= n("sec.sel_naive"), "the secondary-response paragraph says memory never lost to the control and saved no generations or time");
  prose(n("holdout.released_hits") === 0, "the holdout row gives the rule-of-three bound, which holds only for zero hits");
  prose(n("innate.v3_missed_1") < n("innate.missed_total") / 4, "Known limits says novelty alone is weak on the events SigmaHQ misses");
  eq(n("holdout.released_rules") + n("holdout.comparison_rules"), n("holdout.bred_rules"), "bred rules = released + comparison rules");
  eq(n("cmp.slipped"), n("bench.known_fresh_tested") - n("bench.known_fresh_sigmahq_caught"), "like-for-like variants no SigmaHQ rule caught = tested minus caught");
  eq(n("ho.released_tested") + n("ho.known_tested"), n("bench.heldout_tested"), "held-out family: released + comparison = all");
  eq(n("grp.later"), n("grp.later_shadow") + n("grp.later_reject") + n("grp.later_known"), "later antigen groups = shadow + reject + known");
  prose(n("reject.with_rule") === 0, "the verdict and holdout rows say no rejected response carried a rule, so the gate's measured checks (and the holdout) rejected nothing");
  prose(rejects().filter((x) => x.group === 0).every((x) => /^No behaviour to anchor/.test(String(x.reasons?.[0] ?? ""))), "the verdict row says both file-level rejections had no behaviour to anchor a rule");
  prose(n("holdout.bred_hits") === 0, "the holdout row says all bred rules together hit 0");
  prose(n("grp.later_released_holdout") === 0 && n("grp.uncovered") === 0, "the antigen-group row says the later groups' released rules hit no holdout event and no event was left past the cap");
  prose(/CommandLine\\\|contains: \/transfer/.test(n("variant.rule_cell")) && /bitsadmin/.test(n("variant.rule_cell")), "Known limits calls the slipped variant's rule bitsadmin plus /transfer, a repair of SigmaHQ's own logic");
  prose(n("cmp.slipped") > 1 && b.variants.run === 1, "the Proof row says several like-for-like variants slipped past SigmaHQ and one was answered as an incident");
  const hist = histories();
  for (let i = 1; i < hist.length; i++) {
    if (hist[i].version === "0.2.0" || hist[i].version === "0.3.0" || hist[i].version === "0.4.0") prose(num(hist[i].data.summary.timing.medianResponseMs, "median") > num(hist[i - 1].data.summary.timing.medianResponseMs, "median"), `the ${hist[i].version} notes in docs/history/changes.md say the response got slower`);
  }
  prose(n("drop.total") > 0 && n("drop.obf") > 0 && n("drop.obf") <= n("drop.total"), "the 0.2.0 notes say cross-file recall dropped and the obfuscated-powershell rule accounts for part of it");
}

// ------------------------------------------------------------------------------------------- key run
function keyRun() {
  const engineSrc = path.resolve(opt("engine-src") ?? abs("engine"));
  for (const need of ["src/cli/main.ts", "package.json", "keys/public.json"]) {
    if (!fs.existsSync(path.join(engineSrc, need))) fail(`--engine-src ${engineSrc} has no ${need}.`);
  }
  const modules = fs.existsSync(path.join(engineSrc, "node_modules")) ? path.join(engineSrc, "node_modules") : abs("engine/node_modules");
  if (!fs.existsSync(modules)) fail("The engine's packages are not installed. Run `cd engine && npm ci`.");
  const keyFile = abs("notes/private/mithridate-signing-key.json");
  if (!fs.existsSync(keyFile)) fail("No signing key in notes/private/. The README's key moment is a signed certificate; without the project key it cannot be re-run here.");
  const source = abs(KEY_SOURCE);
  if (!fs.existsSync(source)) fail(`Missing ${KEY_SOURCE}. ${HOW.manifest}`);
  const line = fs.readFileSync(source, "utf8").split("\n").find((l) => l.includes(`"id":"${KEY_EVENT}"`) || l.includes(`"id": "${KEY_EVENT}"`));
  if (!line || JSON.parse(line).id !== KEY_EVENT) fail(`${KEY_SOURCE} has no event ${KEY_EVENT}.`);

  const base = path.resolve(opt("tmp") ?? os.tmpdir());
  fs.mkdirSync(base, { recursive: true });
  const tmp = fs.mkdtempSync(path.join(base, "mithridate-key-"));
  try {
    const eng = path.join(tmp, "engine");
    fs.mkdirSync(path.join(eng, "out"), { recursive: true });
    fs.cpSync(path.join(engineSrc, "src"), path.join(eng, "src"), { recursive: true });
    fs.cpSync(path.join(engineSrc, "keys"), path.join(eng, "keys"), { recursive: true });
    for (const f of ["package.json", "gate.config.json"]) if (fs.existsSync(path.join(engineSrc, f))) fs.copyFileSync(path.join(engineSrc, f), path.join(eng, f));
    fs.symlinkSync(modules, path.join(eng, "node_modules"), "dir");
    fs.symlinkSync(abs("data"), path.join(tmp, "data"), "dir");
    fs.mkdirSync(path.join(tmp, "notes"));
    fs.symlinkSync(abs("notes/private"), path.join(tmp, "notes", "private"), "dir");

    const out = abs(KEY_DIR);
    fs.mkdirSync(out, { recursive: true });
    for (const d of ["certificates", "rules", "ads"]) fs.rmSync(path.join(out, d), { recursive: true, force: true });
    fs.writeFileSync(abs(KEY_INCIDENT), line.trimEnd() + "\n");
    const r = spawnSync(process.execPath, ["src/cli/main.ts", "respond", "--incident", abs(KEY_INCIDENT), "--out", out], {
      cwd: eng,
      env: { ...process.env, MITHRIDATE_PROPOSER: "off" },
      encoding: "utf8",
      maxBuffer: 256 * 1024 * 1024,
    });
    if (r.error) fail(`The key-moment run could not start: ${r.error.message}`);
    const scrub = (s) => s.split(ROOT + path.sep).join("").split(tmp + path.sep).join("").split(fs.realpathSync(tmp) + path.sep).join("");
    fs.writeFileSync(path.join(out, "events.jsonl"), r.stdout);
    fs.writeFileSync(path.join(out, "run.log"), scrub(r.stderr));
    if (r.status !== 0) fail(`The key-moment run failed (exit ${r.status}):\n${r.stderr}`);
    if (scrub(r.stdout) !== r.stdout) fail("The key-moment events name a local path; they were written but should be checked.");
    console.log(`key moment: ${scrub(r.stderr).trim().split("\n").join("\n            ")}`);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

// ------------------------------------------------------------------------------------------- render
function compute() {
  const v = {};
  for (const d of D) {
    const where = `${d.id} (${loaded.get(d.src)?.file ?? d.src})`;
    const src = S[d.src]();
    const raw = d.get ? d.get() : at(src.data, d.path, src.file);
    if (raw === undefined || raw === null) fail(`${where}: no value at ${d.path}.`);
    v[d.id] = { raw, value: FMT[d.fmt](raw, where), def: d, src: S[d.src]() };
  }
  return v;
}

function render(template, v) {
  const used = new Set();
  const withBlocks = template.replace(/\{\{\s*block:([a-z0-9_]+)\s*\}\}/gi, (_, k) => {
    if (!BLOCKS[k]) fail(`docs/README.template.md uses {{block:${k}}}, which is not defined in docs/fill_numbers.mjs.`);
    used.add(`block:${k}`);
    return BLOCKS[k].render();
  });
  const out = withBlocks.replace(/\{\{\s*([a-z0-9_.:]+)\s*\}\}/gi, (_, id) => {
    if (!v[id]) fail(`docs/README.template.md uses {{${id}}}, which is not defined in docs/fill_numbers.mjs.`);
    used.add(id);
    return v[id].value;
  });
  if (/\{\{|\}\}/.test(out)) fail("The rendered README still contains {{ or }}.");
  // Every row of a table has as many cells as its header (an unescaped pipe in a value would split a cell).
  const cells = (l) => l.replace(/\\\|/g, "").split("|").length;
  let header = null;
  out.split("\n").forEach((l, i) => {
    if (!l.startsWith("|")) return void (header = null);
    if (header === null) header = cells(l);
    else if (cells(l) !== header) fail(`README.md line ${i + 1}: this table row has ${cells(l) - 2} cells and its header ${header - 2}; a value probably holds an unescaped |.`);
  });
  return { out, used };
}

function numbersJson(v, used) {
  const sources = {};
  for (const s of loaded.values()) sources[s.file] = { sha256: s.sha256, modified: s.modified, read_at: s.readAt, ...(s.exit !== undefined ? { exit: s.exit } : {}) };
  const values = {};
  for (const [id, x] of Object.entries(v)) {
    values[id] = { value: x.value, raw: x.raw, meaning: x.def.meaning, source: x.src.file, path: x.def.path, read_at: x.src.readAt, in_readme: used.has(id) };
  }
  for (const [k, b] of Object.entries(BLOCKS)) values[`block:${k}`] = { value: "(table)", meaning: b.meaning, source: b.srcLabel ?? S[b.src]().file, path: b.path, read_at: S[b.src]().readAt, in_readme: used.has(`block:${k}`) };
  return { generated_by: "docs/fill_numbers.mjs", template: "docs/README.template.md", written_at: new Date().toISOString(), sources, values };
}

const MD_BEGIN = "<!-- BEGIN values, generated by docs/fill_numbers.mjs; edit the script, not this table -->";
const MD_END = "<!-- END values -->";
function numbersMd(v, used, when) {
  const p = abs("docs/numbers.md");
  if (!fs.existsSync(p)) fail("Missing docs/numbers.md.");
  const md = fs.readFileSync(p, "utf8");
  const i = md.indexOf(MD_BEGIN);
  const j = md.indexOf(MD_END);
  if (i < 0 || j < i) fail("docs/numbers.md has no generated section markers.");
  const esc = (s) => String(s).replace(/\|/g, "\\|");
  const groups = new Map();
  for (const [id, x] of Object.entries(v)) {
    if (!used.has(id)) continue;
    const g = x.src.file;
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g).push(`| \`{{${id}}}\` | ${esc(x.def.meaning)} | ${esc(x.def.path)} | ${esc(x.value)} | filled ${when} |`);
  }
  let body = `Filled ${when} from the sources below by \`node docs/fill_numbers.mjs\`; [docs/numbers.json](numbers.json) has each raw value, the source's sha256 and the read time.\n`;
  for (const [g, rows] of groups) body += `\n### ${g}\n\n| Placeholder | Meaning | Path | Value | Status |\n|---|---|---|---|---|\n${rows.join("\n")}\n`;
  for (const [k, b] of Object.entries(BLOCKS)) if (used.has(`block:${k}`)) body += `\nThe table \`{{block:${k}}}\` (${esc(b.meaning)}) is read from ${b.srcLabel ?? S[b.src]().file}, ${esc(b.path)}.\n`;
  return md.slice(0, i + MD_BEGIN.length) + "\n" + body + md.slice(j);
}

function main() {
  if (flag("key-run")) keyRun();
  const tplPath = abs("docs/README.template.md");
  if (!fs.existsSync(tplPath)) fail("Missing docs/README.template.md.");
  const v = compute();
  invariants(v);
  const { out, used } = render(fs.readFileSync(tplPath, "utf8"), v);
  const INTERNAL = new Set(["manifest.attack_files", "bench.version", "bench.fresh_ours_caught", "bench.fresh_tested", "bench.fresh_ours_pct", "bench.heldout_ours_caught", "bench.holdout_ours_hits", "bench.holdout_shadow_hits", "bench.innate_flagged", "innate.v2_missed_1"]); // read only by the invariants, or kept for numbers.json
  const unused = Object.keys(v).filter((id) => !used.has(id) && !INTERNAL.has(id));
  if (flag("check")) {
    const cur = fs.existsSync(abs("README.md")) ? fs.readFileSync(abs("README.md"), "utf8") : "";
    if (cur !== out) {
      const a = cur.split("\n");
      const b = out.split("\n");
      const k = a.findIndex((l, i) => l !== b[i]);
      fail(`README.md is not what the template and the current sources render. First difference at line ${k + 1}:\n  README.md: ${a[k]}\n  render:    ${b[k]}\nRun node docs/fill_numbers.mjs.`);
    }
    console.log(`README.md matches the sources (${used.size} values and tables).`);
    return;
  }
  const when = new Date().toLocaleDateString("en-CA"); // local date, YYYY-MM-DD
  const md = numbersMd(v, used, when);
  fs.writeFileSync(abs("README.md"), out);
  fs.writeFileSync(abs("docs/numbers.json"), JSON.stringify(numbersJson(v, used), null, 2) + "\n");
  fs.writeFileSync(abs("docs/numbers.md"), md);
  console.log(`README.md: ${used.size} values and tables filled from ${loaded.size} sources; docs/numbers.json and docs/numbers.md written.`);
  if (unused.length) console.log(`Defined but not in the template: ${unused.join(", ")}`);
}

try {
  main();
} catch (e) {
  if (e instanceof Fail) {
    console.error(`fill_numbers: ${e.message}`);
    process.exit(1);
  }
  throw e;
}
