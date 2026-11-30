// Rule algebra: subsumption, overlap and disjointness of Sigma rules, decided exactly, with every
// non-subsumption and every overlap proved by a witness event that the engine's own compiled
// rules are run on. If the engine ever disagrees with the algebra the answer is withdrawn
// ("undecided", code engine-disagrees) and counted in algebraFaults(), so a bug in the algebra
// cannot silently lie; the test suite requires the count to stay at zero.
import { compileRule, type CompiledRule } from "../sigma/compile.ts";
import type { Cond, SigmaRule } from "../sigma/parse.ts";
import type { ProcEvent } from "../types.ts";
import { AlgebraUndecided } from "./errors.ts";
import { type Domain, type Formula, SCHEMA_DOMAIN, condFormula, formulaSize, mkAnd, negate, ruleFormula, selectionFormulas, simplify } from "./formula.ts";
import { type SolveBudget, type SolveResult, solve } from "./solve.ts";

export interface RuleRef {
  id: string;
  title: string;
  level?: string;
}

export interface PreparedRule extends RuleRef {
  rule: SigmaRule;
  compiled: CompiledRule;
  /** The detection in negation normal form, and its negation (null when undecided). */
  pos: Formula | null;
  neg: Formula | null;
  undecided: { code: string; reason: string } | null;
  /** Literal count of the formula. */
  size: number;
}

export interface WitnessEvent {
  /** The fields the witness sets (numbers for numeric fields); every other field is absent. */
  fields: Record<string, string | number>;
  /** The same as a ProcEvent, as the engine was run on it. */
  event: ProcEvent;
}

export type QueryResult =
  | { result: "unsat" }
  | { result: "sat"; witness: WitnessEvent; fires: { a: boolean; b: boolean } }
  | { result: "undecided"; code: string; reason: string };

export type Relation = "equivalent" | "subsumes" | "subsumed-by" | "overlaps" | "disjoint" | "undecided";

export interface PairVerdict {
  a: RuleRef;
  b: RuleRef;
  /** From A's side: "subsumes" means A matches every event B matches and more. */
  relation: Relation;
  /** Asked as "B and not A": unsat means A matches every event B matches; a witness fires B and not A. */
  aCoversB: QueryResult;
  /** Asked as "A and not B". */
  bCoversA: QueryResult;
  /** Asked as "A and B": a witness fires both; unsat means no event fires both. */
  overlap: QueryResult;
  /** A rule that no event in the domain fires (decided, not sampled). */
  aEmpty: boolean | null;
  bEmpty: boolean | null;
  ms: number;
}

export interface AlgebraOptions extends SolveBudget {
  domain?: Domain;
}

export interface AlgebraFault {
  query: string;
  a: string;
  b: string;
  expected: { a: boolean; b: boolean };
  engine: { a: boolean; b: boolean };
  witness: Record<string, string | number>;
}

const FAULTS: AlgebraFault[] = [];

/** Every time the engine contradicted a witness (should stay empty; the tests require it). */
export function algebraFaults(): readonly AlgebraFault[] {
  return FAULTS;
}

const isProcessCreation = (r: SigmaRule) => r.logsource.category === "process_creation" && (r.logsource.product ?? "windows") === "windows";

/** Model a parsed rule (pass the engine's compiled rule when there is one, so it is not compiled twice). */
export function prepareRule(rule: SigmaRule, opts: AlgebraOptions = {}, compiled?: CompiledRule): PreparedRule {
  const dom = opts.domain ?? SCHEMA_DOMAIN;
  const base = { id: rule.id, title: rule.title, rule, compiled: compiled ?? compileRule(rule), ...(rule.level !== undefined ? { level: rule.level } : {}) };
  if (!isProcessCreation(rule)) {
    return { ...base, pos: null, neg: null, size: 0, undecided: { code: "logsource", reason: `logsource ${JSON.stringify(rule.logsource)} is not windows process_creation` } };
  }
  try {
    const f = ruleFormula(rule, dom);
    const pos = simplify(f);
    return { ...base, pos, neg: simplify(negate(f)), size: formulaSize(pos), undecided: null };
  } catch (e) {
    if (e instanceof AlgebraUndecided) return { ...base, pos: null, neg: null, size: 0, undecided: { code: e.code, reason: e.message } };
    throw e;
  }
}

export const refOf = (p: RuleRef): RuleRef => ({ id: p.id, title: p.title, ...(p.level !== undefined ? { level: p.level } : {}) });

/** The witness values as an event: absent fields omitted, numeric fields as numbers. */
export function witnessEvent(values: Record<string, string>, dom: Domain = SCHEMA_DOMAIN): WitnessEvent {
  const fields: Record<string, string | number> = {};
  for (const k of Object.keys(values).sort()) {
    const v = values[k]!;
    fields[k] = dom.numeric.has(k) ? Number(v) : v;
  }
  const event = { id: "algebra-witness", _source: "algebra-witness", _label: "unknown", ...fields } as unknown as ProcEvent;
  return { fields, event };
}

/** Budget escalation: a question that runs out of budget is asked once more with eight times the states and four times the branches. */
export const ESCALATION = { states: 8, nodes: 4 } as const;

function solveQuery(f: Formula, opts: AlgebraOptions): SolveResult {
  const dom = opts.domain ?? SCHEMA_DOMAIN;
  const r = solve(f, dom, opts);
  if (r.kind !== "undecided" || r.code !== "budget") return r;
  return solve(f, dom, { ...opts, maxStates: (opts.maxStates ?? 50_000) * ESCALATION.states, maxNodes: (opts.maxNodes ?? 20_000) * ESCALATION.nodes });
}

/** Run the engine on a witness and keep the answer only if the engine agrees with it. */
function confirm(query: string, values: Record<string, string>, a: PreparedRule, b: PreparedRule, expected: { a: boolean; b: boolean }, opts: AlgebraOptions): QueryResult {
  const w = witnessEvent(values, opts.domain ?? SCHEMA_DOMAIN);
  const fa = a.compiled.test(w.event);
  const fb = b.compiled.test(w.event);
  if (fa !== expected.a || fb !== expected.b) {
    FAULTS.push({ query, a: a.id, b: b.id, expected, engine: { a: fa, b: fb }, witness: w.fields });
    return { result: "undecided", code: "engine-disagrees", reason: `the engine fired a=${fa}, b=${fb} on the witness; the algebra expected a=${expected.a}, b=${expected.b}` };
  }
  return { result: "sat", witness: w, fires: { a: fa, b: fb } };
}

function asQuery(r: SolveResult, query: string, a: PreparedRule, b: PreparedRule, expected: { a: boolean; b: boolean }, opts: AlgebraOptions): QueryResult {
  if (r.kind === "unsat") return { result: "unsat" };
  if (r.kind === "undecided") return { result: "undecided", code: r.code, reason: r.reason };
  return confirm(query, r.values, a, b, expected, opts);
}

const SAT_CACHE = new WeakMap<PreparedRule, SolveResult>();
/** Can the rule fire at all? (Decided once per prepared rule.) */
export function ruleSat(p: PreparedRule, opts: AlgebraOptions = {}): SolveResult {
  let r = SAT_CACHE.get(p);
  if (!r) {
    r = p.pos ? solveQuery(p.pos, opts) : { kind: "undecided", code: p.undecided!.code, reason: p.undecided!.reason, nodes: 0 };
    SAT_CACHE.set(p, r);
  }
  return r;
}

function relationOf(aCoversB: QueryResult, bCoversA: QueryResult, overlap: QueryResult): Relation {
  const u = (q: QueryResult) => q.result === "undecided";
  if (u(aCoversB) || u(bCoversA)) return "undecided";
  if (aCoversB.result === "unsat" && bCoversA.result === "unsat") return "equivalent";
  if (aCoversB.result === "unsat") return "subsumes";
  if (bCoversA.result === "unsat") return "subsumed-by";
  if (u(overlap)) return "undecided";
  return overlap.result === "sat" ? "overlaps" : "disjoint";
}

/** Decide how two rules relate: subsumption both ways and overlap, each answer exact or undecided with a reason. */
export function compareRules(a: PreparedRule, b: PreparedRule, opts: AlgebraOptions = {}): PairVerdict {
  const t0 = performance.now();
  if (!a.pos || !a.neg || !b.pos || !b.neg) {
    const why = (a.undecided ?? b.undecided)!;
    const q: QueryResult = { result: "undecided", code: why.code, reason: `${a.undecided ? a.id : b.id}: ${why.reason}` };
    return { a: refOf(a), b: refOf(b), relation: "undecided", aCoversB: q, bCoversA: q, overlap: q, aEmpty: null, bEmpty: null, ms: performance.now() - t0 };
  }
  const satA = ruleSat(a, opts);
  const satB = ruleSat(b, opts);
  const overlap = asQuery(solveQuery(mkAnd([a.pos, b.pos]), opts), "overlap", a, b, { a: true, b: true }, opts);
  let aCoversB: QueryResult;
  let bCoversA: QueryResult;
  if (overlap.result === "unsat" && satA.kind !== "undecided" && satB.kind !== "undecided") {
    // Disjoint: each rule's own witness fires it and not the other.
    aCoversB = satB.kind === "unsat" ? { result: "unsat" } : confirm("b-only", satB.values, a, b, { a: false, b: true }, opts);
    bCoversA = satA.kind === "unsat" ? { result: "unsat" } : confirm("a-only", satA.values, a, b, { a: true, b: false }, opts);
  } else {
    aCoversB = asQuery(solveQuery(mkAnd([b.pos, a.neg]), opts), "b-and-not-a", a, b, { a: false, b: true }, opts);
    bCoversA = asQuery(solveQuery(mkAnd([a.pos, b.neg]), opts), "a-and-not-b", a, b, { a: true, b: false }, opts);
  }
  const empty = (r: SolveResult) => (r.kind === "undecided" ? null : r.kind === "unsat");
  return { a: refOf(a), b: refOf(b), relation: relationOf(aCoversB, bCoversA, overlap), aCoversB, bCoversA, overlap, aEmpty: empty(satA), bEmpty: empty(satB), ms: performance.now() - t0 };
}

/**
 * What a narrowing (a new version that adds filters) gives up and gains: "missed" fires the old
 * rule and not the new one, "gained" the reverse; unsat means nothing.
 */
export function narrowingDiff(oldRule: PreparedRule, newRule: PreparedRule, opts: AlgebraOptions = {}): { missed: QueryResult; gained: QueryResult } {
  const v = compareRules(oldRule, newRule, opts);
  return { missed: v.bCoversA, gained: v.aCoversB };
}

// ------------------------------------------------------------------ against a ruleset

export interface Coverage {
  /**
   * new: a witness the candidate fires and no rule of the set fires (engine-checked on all of them);
   * covered: every event the candidate fires is fired by at least one of `by` (decided; the set is
   * minimised so each rule in it is needed); empty: the candidate never fires.
   */
  status: "new" | "covered" | "empty" | "undecided";
  witness?: WitnessEvent;
  by?: RuleRef[];
  rounds: number;
  code?: string;
  reason?: string;
}

/**
 * Counterexample-guided union coverage: find an event the candidate fires; run every rule of the
 * set on it; add the negation of each rule that fires and ask again, until either an event no rule
 * fires is found (new coverage) or the conjunction is empty (the candidate lies inside the union of
 * the rules collected, which is then minimised).
 */
export function unionCoverage(c: PreparedRule, rules: readonly PreparedRule[], opts: AlgebraOptions & { maxRounds?: number } = {}): Coverage {
  if (!c.pos) return { status: "undecided", rounds: 0, code: c.undecided!.code, reason: c.undecided!.reason };
  const dom = opts.domain ?? SCHEMA_DOMAIN;
  const maxRounds = opts.maxRounds ?? 64;
  const taken: PreparedRule[] = [];
  const takenSet = new Set<PreparedRule>();
  for (let round = 1; round <= maxRounds; round++) {
    const f = mkAnd([c.pos, ...taken.map((s) => s.neg!)]);
    const r = solve(f, dom, opts);
    if (r.kind === "undecided") return { status: "undecided", rounds: round, code: r.code, reason: r.reason };
    if (r.kind === "unsat") {
      if (taken.length === 0) return { status: "empty", rounds: round };
      return { status: "covered", by: minimiseCover(c, taken, opts).map(refOf), rounds: round };
    }
    const w = witnessEvent(r.values, dom);
    if (!c.compiled.test(w.event)) {
      FAULTS.push({ query: "coverage", a: c.id, b: "-", expected: { a: true, b: false }, engine: { a: false, b: false }, witness: w.fields });
      return { status: "undecided", rounds: round, code: "engine-disagrees", reason: "the candidate does not fire on its own witness" };
    }
    const firing = rules.filter((s) => s.compiled.test(w.event));
    if (firing.length === 0) return { status: "new", witness: w, rounds: round };
    const fresh = firing.filter((s) => !takenSet.has(s));
    if (fresh.length === 0) {
      FAULTS.push({ query: "coverage", a: c.id, b: firing[0]!.id, expected: { a: true, b: false }, engine: { a: true, b: true }, witness: w.fields });
      return { status: "undecided", rounds: round, code: "engine-disagrees", reason: `rule ${firing[0]!.id} fires on a witness built to avoid it` };
    }
    for (const s of fresh) {
      if (!s.neg) return { status: "undecided", rounds: round, code: s.undecided!.code, reason: `${s.id} fires on the witness and cannot be modelled: ${s.undecided!.reason}` };
      taken.push(s);
      takenSet.add(s);
    }
  }
  return { status: "undecided", rounds: maxRounds, code: "budget", reason: `no answer after ${maxRounds} rounds` };
}

function minimiseCover(c: PreparedRule, cover: readonly PreparedRule[], opts: AlgebraOptions): PreparedRule[] {
  const dom = opts.domain ?? SCHEMA_DOMAIN;
  let kept = cover.slice();
  for (const s of cover.slice().reverse()) {
    const without = kept.filter((x) => x !== s);
    if (without.length === 0) break;
    const r = solve(mkAnd([c.pos!, ...without.map((x) => x.neg!)]), dom, opts);
    if (r.kind === "unsat") kept = without;
  }
  return kept;
}

// ------------------------------------------------------------------ narrowing from SigmaHQ's own exclusions

export interface Narrowing {
  /** The SigmaHQ rule whose exclusion this is. */
  rule: RuleRef;
  /** Selection name of the exclusion in that rule, e.g. filter_main_legit_path. */
  exclusion: string;
  /** Literal count of the exclusion: the size of the condition to add. */
  size: number;
  /**
   * Why the rule's exclusions apply to the candidate: "scope" when every event the candidate fires
   * lies inside the rule's selections (decided), "seeds" when those selections fire on one of the
   * incident's own events (run by the engine).
   */
  related: "scope" | "seeds";
  /**
   * The benign witness: an event the candidate fires that the rule's authors exclude as benign
   * (the rule without this exclusion fires on it, the rule itself does not; all checked by the engine).
   */
  benignWitness: WitnessEvent;
  /** Candidate with "and not <exclusion>" no longer meets that region (decided). */
  removesOverlap: boolean;
  /** The narrowed candidate still fires somewhere (decided), with a witness checked by the engine. */
  keeps: QueryResult;
  /** Seed events the narrowed rule still fires on, of those the candidate fires on (engine), when seeds were given. */
  seedsKept: { kept: number; of: number } | null;
  /** The exclusion's selection exactly as the rule's YAML writes it. */
  exclusionBody: unknown;
  /** The narrowed rule as a SigmaRule, for the caller to render or test. */
  narrowed: SigmaRule;
}

const FALSE_COND: Cond = { op: "of", quant: "1", pattern: "", names: [] };

/**
 * The rule's benign exclusions: selections that occur under negation and are named as filters
 * (SigmaHQ's convention, filter_main_* and filter_optional_*). A negated selection with another
 * name is part of the detection logic itself (for example "not known_image_extension"), not a
 * statement that some activity is benign, so it is left alone.
 */
export function exclusionsOf(c: Cond, neg = false, out = new Set<string>()): Set<string> {
  const add = (n: string) => {
    if (/^filter/i.test(n)) out.add(n);
  };
  switch (c.op) {
    case "ref": if (neg) add(c.name); break;
    case "not": exclusionsOf(c.arg, !neg, out); break;
    case "and": case "or": for (const x of c.args) exclusionsOf(x, neg, out); break;
    case "of": if (neg) for (const n of c.names) add(n); break;
  }
  return out;
}

/** The condition with the negative occurrences of the named selections replaced by "false" (their "not" becomes true). */
function dropExclusions(c: Cond, names: ReadonlySet<string>, neg = false): Cond {
  switch (c.op) {
    case "ref": return neg && names.has(c.name) ? FALSE_COND : c;
    case "not": return { op: "not", arg: dropExclusions(c.arg, names, !neg) };
    case "and": case "or": return { op: c.op, args: c.args.map((x) => dropExclusions(x, names, neg)) };
    case "of": {
      if (!neg || !c.names.some((n) => names.has(n))) return c;
      const kept = c.names.filter((n) => !names.has(n));
      if (c.quant === "1") return { ...c, names: kept };
      // all of: a member that is false makes the conjunction false.
      return FALSE_COND;
    }
  }
}

function derived(rule: SigmaRule, id: string, title: string, condition: Cond, extra: Record<string, SigmaRule["selections"][string]> = {}): SigmaRule {
  return { ...rule, id, title, condition, selections: { ...rule.selections, ...extra }, selectionOrder: [...rule.selectionOrder, ...Object.keys(extra)], conditionText: ["(derived by the rule algebra)"] };
}

/**
 * Narrowing suggestions for a candidate from one SigmaHQ rule's exclusions (the selections it
 * negates, its curated benign activity). They apply only where the rule is about the candidate's
 * behaviour: the candidate lies inside the rule's selections, or those selections fire on one of
 * the incident's seed events. For each exclusion, if some event the candidate fires is one the
 * rule's authors exclude as benign, "candidate and not <exclusion>" is a narrowing, provided it
 * still fires on every seed event the candidate fired on; the smallest exclusions come first.
 */
export function benignNarrowings(c: PreparedRule, s: PreparedRule, opts: AlgebraOptions & { seeds?: readonly ProcEvent[] } = {}): Narrowing[] {
  if (!c.pos || !s.pos || !s.neg) return [];
  const excl = exclusionsOf(s.rule.condition);
  if (excl.size === 0) return [];
  const dom = opts.domain ?? SCHEMA_DOMAIN;
  let sels: ReturnType<typeof selectionFormulas>;
  let scopeF: Formula;
  const scope = dropExclusions(s.rule.condition, excl);
  try {
    sels = selectionFormulas(s.rule, dom);
    scopeF = simplify(condFormula(scope, sels));
  } catch {
    return [];
  }
  // A rule made only of filters ("not 1 of filter_*") has no selection to scope its exclusions: they are its logic.
  if (scopeF.t === "const") return [];
  const seeds = (opts.seeds ?? []).filter((e) => c.compiled.test(e));
  let related: "scope" | "seeds" | null = null;
  if (solve(mkAnd([c.pos, negate(scopeF)]), dom, opts).kind === "unsat") related = "scope";
  else if (seeds.length > 0) {
    const scopeRule = compileRule(derived(s.rule, `${s.id}~scope`, `${s.title} (selections only)`, scope));
    if (seeds.some((e) => scopeRule.test(e))) related = "seeds";
  }
  if (!related) return [];
  const out: Narrowing[] = [];
  for (const x of [...excl].sort()) {
    if (!sels[x]) continue;
    const without = dropExclusions(s.rule.condition, new Set([x]));
    let withoutF: Formula;
    try {
      withoutF = simplify(condFormula(without, sels));
    } catch {
      continue;
    }
    // Benign overlap: candidate fires, the rule without x fires, the rule does not.
    const r = solve(mkAnd([c.pos, withoutF, s.neg]), dom, opts);
    if (r.kind !== "sat") continue;
    const w = witnessEvent(r.values, dom);
    const sWithout = compileRule(derived(s.rule, `${s.id}~${x}`, `${s.title} without ${x}`, without));
    const fc = c.compiled.test(w.event);
    const fs = s.compiled.test(w.event);
    if (!fc || fs || !sWithout.test(w.event)) {
      FAULTS.push({ query: "benign", a: c.id, b: s.id, expected: { a: true, b: false }, engine: { a: fc, b: fs }, witness: w.fields });
      continue;
    }
    // Narrowed candidate: candidate and not x (x renamed so it cannot clash with the candidate's names).
    const xName = `__sigmahq_${x}`;
    const narrowed = derived(c.rule, `${c.id}+not-${s.id}-${x}`, `${c.title} (narrowed by ${x} of ${s.id})`, { op: "and", args: [c.rule.condition, { op: "not", arg: { op: "ref", name: xName } }] }, { [xName]: s.rule.selections[x]! });
    const nPrep = prepareRule(narrowed, opts);
    if (!nPrep.pos) continue;
    const removes = solve(mkAnd([nPrep.pos, withoutF, s.neg]), dom, opts).kind === "unsat";
    const keeps = asQuery(solve(nPrep.pos, dom, opts), "narrowed-keeps", nPrep, nPrep, { a: true, b: true }, opts);
    const seedsKept = seeds.length > 0 ? { kept: seeds.filter((e) => nPrep.compiled.test(e)).length, of: seeds.length } : null;
    // A narrowing that loses an incident event the candidate caught is no suggestion: it would drop the attack.
    if (seedsKept && seedsKept.kept < seedsKept.of) continue;
    const exclusionBody = (s.rule.raw["detection"] as Record<string, unknown> | undefined)?.[x] ?? null;
    out.push({ rule: refOf(s), exclusion: x, size: formulaSize(simplify(sels[x]!)), related, benignWitness: w, removesOverlap: removes, keeps, seedsKept, exclusionBody, narrowed });
  }
  return out.sort((p, q) => p.size - q.size || p.exclusion.localeCompare(q.exclusion));
}

export interface RulesetReport {
  candidate: RuleRef & { empty: boolean | null; undecided: { code: string; reason: string } | null };
  domain: string;
  compared: number;
  /** Rules of the set the algebra could not model, with the reason (never silently skipped). */
  unmodelled: { id: string; code: string; reason: string }[];
  /** SigmaHQ rules that match every event the candidate matches: the candidate is a duplicate. */
  subsumedBy: PairVerdict[];
  equivalent: PairVerdict[];
  /** Rules the candidate strictly generalises. */
  subsumes: PairVerdict[];
  overlaps: PairVerdict[];
  disjoint: RuleRef[];
  undecided: PairVerdict[];
  coverage: Coverage | null;
  narrowings: Narrowing[];
  ms: number;
  /** Witnesses the engine contradicted during this report (0 unless the algebra has a bug). */
  faults: number;
}

/** Relate one candidate to every rule of a set, plus union coverage and narrowing suggestions. */
export function relateToRuleset(c: PreparedRule, rules: readonly PreparedRule[], opts: AlgebraOptions & { coverage?: boolean; narrowing?: boolean; seeds?: readonly ProcEvent[] } = {}): RulesetReport {
  const t0 = performance.now();
  const faults0 = FAULTS.length;
  const rep: RulesetReport = {
    candidate: { ...refOf(c), empty: null, undecided: c.undecided },
    domain: (opts.domain ?? SCHEMA_DOMAIN).name,
    compared: 0,
    unmodelled: [],
    subsumedBy: [],
    equivalent: [],
    subsumes: [],
    overlaps: [],
    disjoint: [],
    undecided: [],
    coverage: null,
    narrowings: [],
    ms: 0,
    faults: 0,
  };
  if (c.pos) {
    const sat = ruleSat(c, opts);
    rep.candidate.empty = sat.kind === "undecided" ? null : sat.kind === "unsat";
  }
  for (const s of rules) {
    if (s.undecided) {
      rep.unmodelled.push({ id: s.id, code: s.undecided.code, reason: s.undecided.reason });
      continue;
    }
    rep.compared++;
    const v = compareRules(c, s, opts);
    switch (v.relation) {
      case "subsumed-by": rep.subsumedBy.push(v); break;
      case "equivalent": rep.equivalent.push(v); break;
      case "subsumes": rep.subsumes.push(v); break;
      case "overlaps": rep.overlaps.push(v); break;
      case "disjoint": rep.disjoint.push(refOf(s)); break;
      default: rep.undecided.push(v);
    }
  }
  if (opts.coverage !== false) rep.coverage = unionCoverage(c, rules, opts);
  if (opts.narrowing !== false && rep.subsumedBy.length === 0 && rep.equivalent.length === 0) {
    // A duplicate is not shipped, so it needs no narrowing. Disjoint rules cannot share a benign region.
    const disjoint = new Set(rep.disjoint.map((r) => r.id));
    for (const s of rules) {
      if (s.undecided || disjoint.has(s.id)) continue;
      rep.narrowings.push(...benignNarrowings(c, s, opts));
    }
    rep.narrowings.sort((p, q) => p.size - q.size || p.rule.id.localeCompare(q.rule.id) || p.exclusion.localeCompare(q.exclusion));
    // The same exclusion written in several SigmaHQ rules (filter_main_null, for one) is one suggestion: keep its smallest occurrence.
    const seen = new Set<string>();
    rep.narrowings = rep.narrowings.filter((n) => {
      const k = JSON.stringify(n.exclusionBody);
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  }
  rep.faults = FAULTS.length - faults0;
  rep.ms = performance.now() - t0;
  return rep;
}
