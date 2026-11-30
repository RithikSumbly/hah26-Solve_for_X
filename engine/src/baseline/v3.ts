// Innate layer, baseline model v3. Seven components, each the surprisal (bits) of one behaviour
// signal under a smoothed model of benign training events:
//
//   image       -log2 P(name) + masquerade                          program identity; masquerade is
//               -log2 P(OriginalFileName | name) for a known name, -log2 P(name | OriginalFileName)
//               for a new name of a known binary, and 0 for a new program (nothing to compare)
//   pair        -log2 P(child | parent)                             child resolved through OriginalFileName
//   tokens      mean of the three largest -log2 P(token | program)  arguments, judged against the program's own history
//   shape       isolation forest score over seven numeric features (unchanged from v2)
//   location    -log2 P(folder class | program)                     where the binary ran from
//   indicators  -log2 P(indicator set | program)                    URL, encoded content, obfuscation, hidden PowerShell
//   context     -log2 P(account class and integrity | program)      privilege context, never the account name
//
// Conditionals use Witten-Bell smoothing (Witten and Bell, 1991): P(w | h) = (c(h,w) + T(h) P(w)) /
// (c(h) + T(h)), where T(h) is the number of distinct outcomes seen after h. A program whose
// arguments always vary (cmd.exe) is not surprised by a new argument as much as a program whose
// arguments never vary (svchost.exe). It has no free parameter. The back-off P(w) is a Laplace
// estimate over all benign events, so an outcome never seen anywhere is the most surprising.
//
// Each component becomes a conformal p-value against out-of-fold benign values (as in v2), and the
// p-values are combined by a rule chosen in BaselineOptions.combine. Every training event is scored
// by the fold model that never saw it, and a new event by the fold model its id hashes to, so new
// scores and the calibration scores sit on the same scale. The threshold is the (1 - alpha) quantile
// of out-of-fold totals: alpha is the benign flag rate to expect on events like the training ones.
import type { Novelty, NoveltyComponent, NoveltyComponentName, ProcEvent } from "../types.ts";
import { hash32 } from "../util/prng.ts";
import { quantile } from "../util/stats.ts";
import { exeName, fmtInt } from "../util/text.ts";
import { featureVector, shapeFacts } from "./features.ts";
import { type Forest, fitForest, isolationScore } from "./iforest.ts";
import {
  type DirClass,
  DIR_CLASS_TEXT,
  INDICATOR_TEXT,
  type Indicator,
  cmdTokensV3,
  contextKey,
  contextText,
  dirClass,
  indicatorKey,
  isProgramToken,
  ofnKey,
  programRole,
} from "./signals.ts";

export const V3_COMPONENTS: NoveltyComponentName[] = ["image", "pair", "tokens", "shape", "location", "indicators", "context"];

export type CombineRule = "cauchy" | "fisher" | "tippett" | "surprisal";

export interface V3Options {
  seed: number;
  folds: number;
  alpha: number;
  trees?: number;
  psi?: number;
  combine: CombineRule;
  /** Components that count toward the score (all by default); the others are still reported. */
  components: NoveltyComponentName[];
  /**
   * "pmi": the pair component is the parent-specific surprise beyond the child's own rarity,
   * -log2 [P(child | parent) / P(child)] floored at 0 (the child's rarity is already in image).
   * "conditional": the plain -log2 P(child | parent), as in v2.
   */
  pair: PairMode;
}

export type PairMode = "pmi" | "conditional";

type Counts = Record<string, number>;
const has = Object.prototype.hasOwnProperty;
const getc = (o: Counts, k: string): number => (has.call(o, k) ? o[k]! : 0);
const SEP = "\u0001";
/** Key for "no OriginalFileName" (the empty-set sign, written as an escape so the source stays ASCII). */
const NONE = "\u2205";

/**
 * A conditional categorical table with Witten-Bell smoothing and a Laplace back-off. Plain data (no
 * class, no methods), so a fitted baseline survives JSON or structured clone, as v2's does.
 */
export interface CondTable {
  joint: Counts;
  hist: Counts;
  types: Counts;
  marg: Counts;
  total: number;
  vocab: number;
}

export function newCond(): CondTable {
  return { joint: Object.create(null), hist: Object.create(null), types: Object.create(null), marg: Object.create(null), total: 0, vocab: 0 };
}

export function condAdd(t: CondTable, h: string, w: string): void {
  const k = h + SEP + w;
  if (!has.call(t.joint, k)) {
    t.joint[k] = 0;
    t.types[h] = getc(t.types, h) + 1;
  }
  t.joint[k]!++;
  t.hist[h] = getc(t.hist, h) + 1;
  if (!has.call(t.marg, w)) {
    t.marg[w] = 0;
    t.vocab++;
  }
  t.marg[w]!++;
  t.total++;
}

export const condCount = (t: CondTable, h: string, w: string): number => getc(t.joint, h + SEP + w);
export const condHist = (t: CondTable, h: string): number => getc(t.hist, h);
export const condMarg = (t: CondTable, w: string): number => getc(t.marg, w);

/** Laplace estimate of P(w) over every event: (c(w) + 1) / (total + vocab + 1). */
export function condPMarg(t: CondTable, w: string): number {
  return (getc(t.marg, w) + 1) / (t.total + t.vocab + 1);
}

/** Witten-Bell estimate of P(w | h), backing off to condPMarg(w); condPMarg alone when h was never seen. */
export function condP(t: CondTable, h: string, w: string): number {
  const c = getc(t.hist, h);
  const pb = condPMarg(t, w);
  if (c === 0) return pb;
  const ty = getc(t.types, h);
  return (condCount(t, h, w) + ty * pb) / (c + ty);
}

/** Outcomes seen after h, most frequent first. */
export function condOutcomes(t: CondTable, h: string, limit = 3): { w: string; c: number }[] {
  const out: { w: string; c: number }[] = [];
  const pre = h + SEP;
  for (const k of Object.keys(t.joint)) if (k.startsWith(pre)) out.push({ w: k.slice(pre.length), c: t.joint[k]! });
  return out.sort((a, b) => b.c - a.c || (a.w < b.w ? -1 : 1)).slice(0, limit);
}

export interface Tables3 {
  n: number;
  /** "*" -> program name: P(name) as a marginal. */
  names: CondTable;
  /** name -> OriginalFileName key (or the empty-set sign). */
  ofn: CondTable;
  /** OriginalFileName key -> name (events that carry an OriginalFileName only). */
  ofnNames: CondTable;
  /** parent name -> child program. */
  pair: CondTable;
  /** program -> token. */
  tokens: CondTable;
  /** program -> folder class. */
  location: CondTable;
  /** program -> indicator set. */
  indicators: CondTable;
  /** program -> account class and integrity. */
  context: CondTable;
}

export interface Row3 {
  name: string;
  ofn: string | null;
  parent: string;
  tokens: string[];
  loc: DirClass;
  ind: string;
  ctx: string;
  x: number[];
  fold: number;
}

export interface FoldModel3 {
  tables: Tables3;
  forest: Forest;
}

export interface BaselineV3 {
  version: 3;
  seed: number;
  n: number;
  folds: FoldModel3[];
  full: Tables3;
  oof: Partial<Record<NoveltyComponentName, number[]>> & { total: number[] };
  alpha: number;
  threshold: number;
  combine: CombineRule;
  components: NoveltyComponentName[];
  pair: PairMode;
  trainDigest: string;
}

function emptyTables(): Tables3 {
  return { n: 0, names: newCond(), ofn: newCond(), ofnNames: newCond(), pair: newCond(), tokens: newCond(), location: newCond(), indicators: newCond(), context: newCond() };
}

export function toRow3(e: ProcEvent, folds: number): Row3 {
  return {
    name: exeName(e.Image),
    ofn: ofnKey(e),
    parent: exeName(e.ParentImage),
    tokens: cmdTokensV3(e),
    loc: dirClass(e.Image),
    ind: indicatorKey(e),
    ctx: contextKey(e),
    x: featureVector(shapeFacts(e)),
    fold: hash32(e.id) % folds,
  };
}

function addRow(t: Tables3, r: Row3): void {
  t.n++;
  condAdd(t.names, "*", r.name);
  condAdd(t.ofn, r.name, r.ofn ?? NONE);
  if (r.ofn) condAdd(t.ofnNames, r.ofn, r.name);
  condAdd(t.pair, r.parent, r.name);
  for (const tok of r.tokens) condAdd(t.tokens, r.name, tok);
  condAdd(t.location, r.name, r.loc);
  condAdd(t.indicators, r.name, r.ind);
  condAdd(t.context, r.name, r.ctx);
}

/**
 * The program a row is judged as: its own name when the benign events know it, otherwise its
 * OriginalFileName when that names a known program (a renamed binary is judged by what it is),
 * otherwise its own (unknown) name.
 */
export function programKey(t: Tables3, r: Pick<Row3, "name" | "ofn">): { key: string; viaOfn: boolean } {
  if (condMarg(t.names, r.name) > 0) return { key: r.name, viaOfn: false };
  if (r.ofn && r.ofn !== r.name && condMarg(t.names, r.ofn) > 0) return { key: r.ofn, viaOfn: true };
  return { key: r.name, viaOfn: false };
}

export interface TokenBits {
  tok: string;
  bits: number;
}

export function tokenBits(t: Tables3, prog: string, tokens: readonly string[]): TokenBits[] {
  return tokens.map((tok) => ({ tok, bits: -Math.log2(condP(t.tokens, prog, tok)) })).sort((a, b) => b.bits - a.bits || (a.tok < b.tok ? -1 : 1));
}

/**
 * Masquerade bits: how unusual the pairing of file name and OriginalFileName is, judged from the
 * side that has history. A new program with a new (or no) OriginalFileName has nothing to compare
 * against and adds nothing here; its novelty is already in -log2 P(name).
 */
export function masqueradeBits(t: Tables3, r: Pick<Row3, "name" | "ofn">): number {
  if (condMarg(t.names, r.name) > 0) return -Math.log2(condP(t.ofn, r.name, r.ofn ?? NONE));
  if (r.ofn && condHist(t.ofnNames, r.ofn) > 0) return -Math.log2(condP(t.ofnNames, r.ofn, r.name));
  return 0;
}

export function pairBits(t: Tables3, parent: string, prog: string, mode: PairMode): number {
  const cond = -Math.log2(condP(t.pair, parent, prog));
  if (mode === "conditional") return cond;
  return Math.max(0, cond + Math.log2(condPMarg(t.pair, prog)));
}

export function componentValuesV3(t: Tables3, forest: Forest, r: Row3, mode: PairMode = "pmi"): Record<NoveltyComponentName, number> {
  const prog = programKey(t, r).key;
  const image = -Math.log2(condPMarg(t.names, r.name)) + masqueradeBits(t, r);
  const pair = pairBits(t, r.parent, prog, mode);
  const top = tokenBits(t, prog, r.tokens).slice(0, 3);
  const tokens = top.length > 0 ? top.reduce((a, b) => a + b.bits, 0) / top.length : 0;
  const location = -Math.log2(condP(t.location, prog, r.loc));
  const indicators = -Math.log2(condP(t.indicators, prog, r.ind));
  const context = -Math.log2(condP(t.context, prog, r.ctx));
  return { image, pair, tokens, shape: isolationScore(forest, r.x), location, indicators, context };
}

/** Count of values >= x in an ascending array. */
function countAtLeast(sorted: readonly number[], x: number): number {
  let lo = 0;
  let hi = sorted.length;
  while (lo < hi) {
    const mid = (lo + hi) >>> 1;
    if (sorted[mid]! < x) lo = mid + 1;
    else hi = mid;
  }
  return sorted.length - lo;
}

function conformal(sorted: readonly number[], x: number): number {
  return (1 + countAtLeast(sorted, x)) / (1 + sorted.length);
}

/**
 * Combine component p-values into one score in bits (higher is more foreign).
 * - cauchy: the Cauchy combination (Liu and Xie, 2020, JASA), valid under arbitrary dependence
 *   between components, with each p-value truncated at 0.5 so an ordinary component adds no
 *   evidence instead of cancelling another's. Score = -log2(1/2 - arctan(T)/pi).
 * - fisher: sum of -log2 p (the v2 rule; assumes independent components).
 * - tippett: -log2 of the smallest p-value (any one component alone).
 * - surprisal: the sum of the components' own bits (shape, which has no bits, enters as -log2 p),
 *   i.e. -log2 of the event's probability under a model of self that treats the components as
 *   independent given the program. Unlike the p-value rules it keeps how far beyond every benign
 *   event a value lies, where conformal p-values stop at 1/(n+1).
 * The threshold is calibrated on out-of-fold benign scores whatever the rule, so the rule changes
 * power, not the benign flag rate.
 */
export function combineP(ps: readonly number[], rule: CombineRule, bits?: readonly number[]): number {
  if (ps.length === 0) return 0;
  if (rule === "surprisal") {
    if (!bits || bits.length !== ps.length) throw new Error("combineP: the surprisal rule needs component bits");
    return bits.reduce((a, b) => a + Math.max(0, b), 0);
  }
  if (rule === "fisher") return ps.reduce((a, p) => a - Math.log2(p), 0);
  if (rule === "tippett") return -Math.log2(Math.min(...ps));
  let T = 0;
  for (const p of ps) T += Math.tan((0.5 - Math.min(p, 0.5)) * Math.PI) / ps.length;
  const tail = 0.5 - Math.atan(T) / Math.PI;
  return -Math.log2(Math.max(tail, Number.MIN_VALUE));
}

export function fitBaselineV3(events: readonly ProcEvent[], opts: V3Options): Omit<BaselineV3, "trainDigest"> {
  const K = opts.folds;
  const rows = events.map((e) => toRow3(e, K));
  const full = emptyTables();
  for (const r of rows) addRow(full, r);
  const folds: FoldModel3[] = [];
  for (let k = 0; k < K; k++) {
    const t = emptyTables();
    const trainX: number[][] = [];
    for (const r of rows) {
      if (r.fold === k) continue;
      addRow(t, r);
      trainX.push(r.x);
    }
    // The isolation forest uses the same seeds and labels as v2, so the shape component is unchanged.
    folds.push({ tables: t, forest: fitForest(trainX, { seed: opts.seed, label: `fold-${k}`, trees: opts.trees, psi: opts.psi }) });
  }
  const raw: Record<NoveltyComponentName, number[]> = { image: [], pair: [], tokens: [], shape: [], location: [], indicators: [], context: [] };
  for (const r of rows) {
    const f = folds[r.fold]!;
    const vals = componentValuesV3(f.tables, f.forest, r, opts.pair);
    for (const c of V3_COMPONENTS) raw[c].push(vals[c]);
  }
  const sorted = (a: number[]) => a.slice().sort((x, y) => x - y);
  const oof: BaselineV3["oof"] = { total: [] };
  for (const c of V3_COMPONENTS) oof[c] = sorted(raw[c]);
  const bitsOf = (c: NoveltyComponentName, v: number, p: number) => (c === "shape" ? -Math.log2(p) : v);
  const totals = rows.map((_, i) =>
    combineP(
      opts.components.map((c) => conformal(oof[c]!, raw[c][i]!)),
      opts.combine,
      opts.components.map((c) => bitsOf(c, raw[c][i]!, conformal(oof[c]!, raw[c][i]!))),
    ),
  );
  oof.total = sorted(totals);
  return {
    version: 3,
    seed: opts.seed,
    n: rows.length,
    folds,
    full,
    oof,
    alpha: opts.alpha,
    threshold: quantile(oof.total, 1 - opts.alpha),
    combine: opts.combine,
    components: [...opts.components],
    pair: opts.pair,
  };
}

// ------------------------------------------------------------------ scoring and reasons

const q = (s: string) => JSON.stringify(s.length > 40 ? s.slice(0, 40) + "..." : s);
const times = (n: number) => `${fmtInt(n)} time${n === 1 ? "" : "s"}`;
const runs = (n: number) => `${fmtInt(n)} benign run${n === 1 ? "" : "s"}`;

function tokenPhrase(full: Tables3, prog: string, tok: string): string {
  const withProg = condCount(full.tokens, prog, tok);
  const anywhere = condMarg(full.tokens, tok);
  const what = isProgramToken(tok) ? `names the program ${tok}` : tok.startsWith("<.") ? `names a ${tok.slice(2, -1)} file` : q(tok);
  if (withProg > 0) return `${what} (${times(withProg)} with ${prog})`;
  if (anywhere > 0) return `${what} (never with ${prog}; in ${fmtInt(anywhere)} other benign event${anywhere === 1 ? "" : "s"})`;
  return `${what} (never in benign training)`;
}

function topOutcomes(t: CondTable, h: string, fmt: (w: string) => string): string {
  const xs = condOutcomes(t, h, 2);
  return xs.map((x) => `${fmt(x.w)} (${fmtInt(x.c)})`).join(", ");
}

export function noveltyScoreV3(b: BaselineV3, e: ProcEvent): Novelty {
  const K = b.folds.length;
  const r = toRow3(e, K);
  const fold = b.folds[r.fold]!;
  const vals = componentValuesV3(fold.tables, fold.forest, r, b.pair);
  const p = {} as Record<NoveltyComponentName, number>;
  for (const c of V3_COMPONENTS) p[c] = conformal(b.oof[c]!, vals[c]);
  const total = combineP(
    b.components.map((c) => p[c]),
    b.combine,
    b.components.map((c) => (c === "shape" ? -Math.log2(p[c]) : vals[c])),
  );
  const share = conformal(b.oof.total, total);

  // Reasons quote facts about the whole training set (not the fold), in plain sentences.
  const f = b.full;
  const N = fmtInt(b.n);
  const name = r.name || "(no image)";
  const parent = r.parent || "(no parent)";
  const { key: prog, viaOfn } = programKey(f, r);
  const progLabel = viaOfn ? `${prog} (by OriginalFileName)` : prog || "(no image)";
  const cName = condMarg(f.names, r.name);
  const ofnShown = e.OriginalFileName?.trim() || null;

  const role = programRole(r.name) ?? (r.ofn ? programRole(r.ofn) : null);
  const roleNote = role ? `, ${role},` : "";
  let imageDetail: string;
  if (cName === 0) {
    imageDetail = `${name}${roleNote} never ran in ${N} benign training events.` + (ofnShown && r.ofn !== r.name ? ` Its OriginalFileName is ${ofnShown}.` : "");
  } else {
    const usual = condOutcomes(f.ofn, r.name, 2).map((o) => (o.w === NONE ? "no OriginalFileName" : o.w));
    const sameOfn = condCount(f.ofn, r.name, r.ofn ?? NONE);
    imageDetail = sameOfn === 0 && usual.length > 0
      ? `${name} ran ${times(cName)} in ${N} benign training events, as ${usual.join(" or ")}; here its OriginalFileName is ${ofnShown ?? "missing"}.`
      : `${name}${roleNote} ran ${times(cName)} in ${N} benign training events.`;
  }

  const cParent = condHist(f.pair, r.parent);
  const cPair = condCount(f.pair, r.parent, prog);
  let pairDetail: string;
  if (cParent === 0) pairDetail = `${parent} never appeared as a parent in benign training.`;
  else if (cPair === 0) pairDetail = `${parent} never started ${progLabel}; it started ${fmtInt(getc(f.pair.types, r.parent))} other programs ${times(cParent)}.`;
  else pairDetail = `${parent} started ${progLabel} ${fmtInt(cPair)} of ${times(cParent)}.`;

  const top = tokenBits(fold.tables, prog, r.tokens).slice(0, 3);
  const tokDetail = top.length === 0
    ? "No arguments."
    : `Rarest arguments for ${progLabel}${role ? ` (${role})` : ""}: ${top.map((x) => tokenPhrase(f, prog, x.tok)).join("; ")}.`;

  const facts = shapeFacts(e);
  const shapeDetail = `Command line of ${fmtInt(facts.length)} characters, entropy ${facts.entropy.toFixed(2)} bits per character, longest Base64-like run ${fmtInt(facts.base64Run)}; isolation score ${vals.shape.toFixed(3)}.`;

  const cProgRuns = condHist(f.location, prog);
  const locHere = condCount(f.location, prog, r.loc);
  const locDetail = cProgRuns === 0
    ? `${name} ran from ${DIR_CLASS_TEXT[r.loc]}; ${fmtInt(condMarg(f.location, r.loc))} of ${N} benign events ran from there.`
    : locHere === 0
      ? `${progLabel} ran from ${DIR_CLASS_TEXT[r.loc]}; in ${runs(cProgRuns)} it ran from ${topOutcomes(f.location, prog, (w) => DIR_CLASS_TEXT[w as DirClass] ?? w)}.`
      : `${progLabel} ran from ${DIR_CLASS_TEXT[r.loc]}, as ${fmtInt(locHere)} of its ${runs(cProgRuns)} did.`;

  const present = r.ind === "none" ? [] : (r.ind.split("+") as Indicator[]);
  const indWith = condCount(f.indicators, prog, r.ind);
  const indAny = condMarg(f.indicators, r.ind);
  const indDetail = present.length === 0
    ? "No URL, encoded content, obfuscation characters or hidden PowerShell."
    : `The command line carries ${present.map((x) => INDICATOR_TEXT[x]).join(" and ")}; ${cProgRuns === 0 ? `${fmtInt(indAny)} of ${N} benign events do` : indWith === 0 ? `${progLabel} never did in ${runs(cProgRuns)}, and ${fmtInt(indAny)} of ${N} benign events do` : `${progLabel} did in ${fmtInt(indWith)} of its ${runs(cProgRuns)}`}.`;

  const ctxWith = condCount(f.context, prog, r.ctx);
  const ctxDetail = cProgRuns === 0
    ? `Ran ${contextText(r.ctx)}; ${fmtInt(condMarg(f.context, r.ctx))} of ${N} benign events did.`
    : `${progLabel} ran ${contextText(r.ctx)}; ${fmtInt(ctxWith)} of its ${runs(cProgRuns)} did.`;

  const details: Record<NoveltyComponentName, string> = { image: imageDetail, pair: pairDetail, tokens: tokDetail, shape: shapeDetail, location: locDetail, indicators: indDetail, context: ctxDetail };
  const components: NoveltyComponent[] = V3_COMPONENTS.map((c) => {
    const comp: NoveltyComponent = { name: c, value: vals[c], p: p[c], detail: details[c] };
    if (!b.components.includes(c)) comp.included = false;
    return comp;
  });
  // Strongest evidence first, so a reader who sees only the top lines sees why.
  const reasons: string[] = components
    .filter((c) => c.p <= 0.05 && c.included !== false)
    .sort((a, c) => a.p - c.p || V3_COMPONENTS.indexOf(a.name) - V3_COMPONENTS.indexOf(c.name))
    .map((c) => {
      const pct = c.p * 100;
      return `${c.detail} (${pct < 0.1 ? "<0.1" : pct.toFixed(1)}% of benign events are as unusual.)`;
    });
  const novel = total > b.threshold;
  const pct = (b.alpha * 100).toFixed(b.alpha < 0.01 ? 1 : 0);
  const sharePct = share * 100;
  reasons.push(
    novel
      ? `Foreign: ${total.toFixed(1)} bits against a threshold of ${b.threshold.toFixed(1)} bits, which ${pct}% of benign training events exceed out of fold (${sharePct < 0.1 ? "<0.1" : sharePct.toFixed(1)}% are at least this foreign).`
      : `Within self: ${total.toFixed(1)} bits against a threshold of ${b.threshold.toFixed(1)} bits.`,
  );
  return { score: total, threshold: b.threshold, novel, components, reasons, model: "v3", combine: b.combine, benignShare: share };
}
