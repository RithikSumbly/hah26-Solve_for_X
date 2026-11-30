// Satisfiability of a rule formula over whole events, with a witness.
//
// The search is DPLL over the formula's disjunctions (lazy DNF): conjunctions are taken eagerly,
// each new literal is checked against the literals already chosen for its field (one product
// automaton per field, memoised), and a disjunction is split only when nothing else is left,
// smallest first. Fields are independent except through fieldref, so a branch whose fields are
// each satisfiable is satisfiable, and the witness event is the per-field witnesses side by side.
// fieldref literals are solved at the leaves (solveRefs). Every answer is exact or "undecided"
// with its reason; a search that exceeds its budget says so.
import type { Pattern } from "../sigma/pattern.ts";
import { globMachine, trimMachines, type Machine } from "./automata.ts";
import { clearMintermCache } from "./charset.ts";
import { AlgebraUndecided } from "./errors.ts";
import type { Domain, FieldAtom, Formula, RefAtom } from "./formula.ts";
import { type Found, type Lang, TRUE, findString, land, lnot, machinesOf, mlang } from "./lang.ts";

export interface SolveBudget {
  /** Branches explored before giving up (default 20,000). */
  maxNodes?: number;
  /** Product states per field question (default 50,000). */
  maxStates?: number;
}

export type SolveResult =
  | { kind: "sat"; values: Record<string, string>; nodes: number }
  | { kind: "unsat"; nodes: number }
  | { kind: "undecided"; code: string; reason: string; nodes: number };

interface Lit {
  atom: FieldAtom;
  pos: boolean;
}
interface RefLit {
  atom: RefAtom;
  pos: boolean;
}
interface Cube {
  fields: Map<string, Lit[]>;
  refs: RefLit[];
}

type FieldAnswer = { kind: "sat"; value: string | null } | { kind: "unsat" } | { kind: "undecided"; code: string; reason: string };

class Undecided {
  readonly code: string;
  readonly reason: string;
  constructor(code: string, reason: string) {
    this.code = code;
    this.reason = reason;
  }
}

const FIELD_CACHE = new Map<string, FieldAnswer>();
const FIELD_CACHE_MAX = 200_000;

export function clearSolveCache(): void {
  FIELD_CACHE.clear();
}

/** Between long batches: forget memoised field answers and minterms, and reset any machine past maxStates states. */
export function trimAlgebraCaches(maxStates = 20_000): void {
  FIELD_CACHE.clear();
  clearMintermCache();
  trimMachines(maxStates);
}

function litKey(l: Lit): string {
  return (l.pos ? "+" : "-") + l.atom.id;
}

/** The language a set of literals leaves for a field (strings only; absence is decided separately). */
export function fieldLang(dom: Domain, field: string, lits: readonly Lit[]): Lang {
  return land(dom.valueLang.get(field) ?? TRUE, ...lits.map((l) => (l.pos ? l.atom.pred.lang : lnot(l.atom.pred.lang))));
}

export function bottomAllowed(dom: Domain, field: string, lits: readonly Lit[]): boolean {
  return !dom.required.has(field) && lits.every((l) => l.atom.pred.bottom === l.pos);
}

function toAnswer(f: Found): FieldAnswer {
  if (f.kind === "sat") return { kind: "sat", value: f.value };
  if (f.kind === "unsat") return { kind: "unsat" };
  return { kind: "undecided", code: f.code, reason: f.reason };
}

/**
 * Is there a string (absence aside) satisfying all these literals? Memoised. An undecided answer is
 * kept only for the current solve (the `local` table), so one search does not repeat a hopeless
 * question in every branch, while a later retry with a larger budget asks it again.
 */
function stringsOf(dom: Domain, field: string, lits: readonly Lit[], maxStates: number, local: Map<string, FieldAnswer>): FieldAnswer {
  const key = `${dom.name}|${field}|${lits.map(litKey).sort().join(",")}`;
  const got = FIELD_CACHE.get(key) ?? local.get(key);
  if (got) return got;
  const ans = toAnswer(findString(fieldLang(dom, field, lits), { maxStates }));
  if (ans.kind !== "undecided") {
    if (FIELD_CACHE.size >= FIELD_CACHE_MAX) FIELD_CACHE.clear();
    FIELD_CACHE.set(key, ans);
  } else local.set(key, ans);
  return ans;
}

/**
 * Can one field satisfy all these literals at once? Absent is preferred (smallest witness) when
 * allowed. With three or more literals, the newest is first tried against each older one alone:
 * an unsatisfiable core is usually two literals that exclude each other, and its product is small
 * where the product of every machine on the field may be huge. Only then the whole set is searched.
 */
function checkField(dom: Domain, field: string, lits: readonly Lit[], maxStates: number, local: Map<string, FieldAnswer>): FieldAnswer {
  if (bottomAllowed(dom, field, lits)) return { kind: "sat", value: null };
  if (lits.length >= 3) {
    const last = lits[lits.length - 1]!;
    for (const other of lits.slice(0, -1)) {
      const pair = stringsOf(dom, field, [other, last], maxStates, local);
      if (pair.kind === "unsat") return pair;
    }
  }
  return stringsOf(dom, field, lits, maxStates, local);
}

export function solve(f: Formula, dom: Domain, budget: SolveBudget = {}): SolveResult {
  const maxNodes = budget.maxNodes ?? 20_000;
  const maxStates = budget.maxStates ?? 50_000;
  let nodes = 0;
  let undecided: Undecided | null = null;
  const local = new Map<string, FieldAnswer>();

  const rec = (goals: Formula[], cube: Cube): Record<string, string> | null => {
    if (++nodes > maxNodes) throw new Undecided("budget", `search exceeded ${maxNodes} branches`);
    const stack = goals.slice();
    const ors: Formula[] = [];
    let fields = cube.fields;
    let refs = cube.refs;
    let copied = false;
    while (stack.length > 0) {
      const g = stack.pop()!;
      if (g.t === "const") {
        if (!g.v) return null;
      } else if (g.t === "and") {
        stack.push(...g.xs);
      } else if (g.t === "or") {
        ors.push(g);
      } else if (g.atom.kind === "ref") {
        refs = [...refs, { atom: g.atom, pos: g.pos }];
      } else {
        const field = g.atom.field;
        const prev = fields.get(field) ?? [];
        if (prev.some((l) => l.atom === g.atom && l.pos === g.pos)) continue;
        if (prev.some((l) => l.atom === g.atom && l.pos !== g.pos)) return null;
        const next = [...prev, { atom: g.atom as FieldAtom, pos: g.pos }];
        if (!copied) {
          fields = new Map(fields);
          copied = true;
        }
        fields.set(field, next);
        const ans = checkField(dom, field, next, maxStates, local);
        if (ans.kind === "unsat") return null;
        if (ans.kind === "undecided") {
          undecided ??= new Undecided(ans.code, `${field}: ${ans.reason}`);
          return null;
        }
      }
    }
    const here: Cube = { fields, refs };
    if (ors.length === 0) return leaf(here);
    let pick = 0;
    for (let i = 1; i < ors.length; i++) if ((ors[i] as { xs: Formula[] }).xs.length < (ors[pick] as { xs: Formula[] }).xs.length) pick = i;
    const chosen = ors[pick] as { t: "or"; xs: Formula[] };
    const rest = ors.filter((_, i) => i !== pick);
    for (const child of chosen.xs) {
      const r = rec([...rest, child], here);
      if (r) return r;
    }
    return null;
  };

  const leaf = (cube: Cube): Record<string, string> | null => {
    const values: Record<string, string> = {};
    for (const [field, lits] of cube.fields) {
      const ans = checkField(dom, field, lits, maxStates, local);
      if (ans.kind !== "sat") return null;
      if (ans.value !== null) values[field] = ans.value;
    }
    for (const field of dom.required) {
      if (cube.fields.has(field)) continue;
      const ans = checkField(dom, field, [], maxStates, local);
      if (ans.kind !== "sat" || ans.value === null) {
        undecided ??= new Undecided("domain", `required field ${field} has no value in its domain`);
        return null;
      }
      values[field] = ans.value;
    }
    if (cube.refs.length === 0) return values;
    const r = solveRefs(cube, dom, maxStates);
    if (r instanceof Undecided) {
      undecided ??= r;
      return null;
    }
    if (r === null) return null;
    for (const [f, v] of r) {
      if (v === null) delete values[f];
      else values[f] = v;
    }
    return values;
  };

  try {
    const values = rec([f], { fields: new Map(), refs: [] });
    if (values) return { kind: "sat", values, nodes };
    const u = undecided as Undecided | null;
    if (u) return { kind: "undecided", code: u.code, reason: u.reason, nodes };
    return { kind: "unsat", nodes };
  } catch (e) {
    if (e instanceof Undecided) return { kind: "undecided", code: e.code, reason: e.reason, nodes };
    if (e instanceof AlgebraUndecided) return { kind: "undecided", code: e.code, reason: e.message, nodes };
    throw e;
  }
}

// ------------------------------------------------------------------ fieldref

function isFoldInvariant(lang: Lang): boolean {
  for (const m of machinesOf(lang).values()) if (!m.fold) return false;
  return true;
}

function equalityMachine(w: string, cased: boolean): Machine {
  const p: Pattern = [{ k: "lit", s: w }];
  return globMachine([p], !cased);
}

/**
 * fieldref at a leaf. Positive literals merge fields into classes that share one value (exact when
 * the equality is cased, or when at most one field of the class has a case-sensitive predicate, so
 * a value its own predicate accepts satisfies the case-insensitive rest). Negative literals are
 * inequalities between classes: a class that may be absent is absent (that satisfies every
 * inequality); every other class gets up to degree + 1 values with pairwise distinct folds
 * (exhaustive when it has fewer), and a backtracking search colours the inequality graph. That is
 * complete: a class with more candidates than neighbours can always be coloured last. Anything
 * outside this fragment is undecided.
 */
function solveRefs(cube: Cube, dom: Domain, maxStates: number): Map<string, string | null> | null | Undecided {
  const fieldsOf = new Set<string>();
  for (const r of cube.refs) fieldsOf.add(r.atom.a).add(r.atom.b);
  const parent = new Map<string, string>();
  const find = (x: string): string => {
    let p = parent.get(x) ?? x;
    while (p !== (parent.get(p) ?? p)) p = parent.get(p) ?? p;
    return p;
  };
  const caseOf = new Map<string, boolean>();
  // A positive fieldref needs both of its fields present (even a field compared with itself).
  const present = new Set<string>();
  for (const r of cube.refs) {
    if (!r.pos) continue;
    present.add(r.atom.a).add(r.atom.b);
    const a = find(r.atom.a);
    const b = find(r.atom.b);
    const ca = caseOf.get(a);
    const cb = caseOf.get(b);
    for (const c of [ca, cb]) if (c !== undefined && c !== r.atom.cased) return new Undecided("fieldref-mixed", "cased and case-insensitive fieldref equalities on the same fields");
    if (a !== b) parent.set(a, b);
    caseOf.set(b, r.atom.cased);
  }
  const classes = new Map<string, string[]>();
  for (const f of fieldsOf) {
    const k = find(f);
    const list = classes.get(k);
    if (list) list.push(f);
    else classes.set(k, [f]);
  }
  interface Klass { members: string[]; lang: Lang; bottom: boolean; cased: boolean | null }
  const K = new Map<string, Klass>();
  for (const [k, members] of classes) {
    const langs = members.map((f) => fieldLang(dom, f, cube.fields.get(f) ?? []));
    const cased = caseOf.get(k) ?? null;
    if (members.length > 1 && cased === false && langs.filter((l) => !isFoldInvariant(l)).length > 1) {
      return new Undecided("fieldref-case", "case-insensitive fieldref between fields that both have case-sensitive conditions");
    }
    const bottom = members.length === 1 && !present.has(members[0]!) && bottomAllowed(dom, members[0]!, cube.fields.get(members[0]!) ?? []);
    K.set(k, { members, lang: land(...langs), bottom, cased });
  }
  // Inequalities between classes.
  const edges: { a: string; b: string; cased: boolean }[] = [];
  for (const r of cube.refs) {
    if (r.pos) continue;
    const a = find(r.atom.a);
    const b = find(r.atom.b);
    if (a === b) {
      if (K.get(a)!.bottom) continue; // absent satisfies the inequality
      const kc = K.get(a)!.cased;
      if (kc === null || kc === true || kc === r.atom.cased) return null; // forced equal, so the inequality fails
      return new Undecided("fieldref-mixed", "a cased fieldref inequality inside a case-insensitive equality class");
    }
    edges.push({ a, b, cased: r.atom.cased });
  }
  const values = new Map<string, string | null>();
  const live = new Set<string>();
  for (const [k, kl] of K) {
    if (kl.bottom) values.set(k, null);
    else live.add(k);
  }
  const liveEdges = edges.filter((e) => live.has(e.a) && live.has(e.b));
  const kindOf = new Map<string, boolean>();
  for (const e of liveEdges) {
    for (const k of [e.a, e.b]) {
      const prev = kindOf.get(k);
      if (prev !== undefined && prev !== e.cased) return new Undecided("fieldref-mixed", "cased and case-insensitive fieldref inequalities on the same field");
      kindOf.set(k, e.cased);
    }
  }
  const degree = new Map<string, number>();
  for (const e of liveEdges) {
    degree.set(e.a, (degree.get(e.a) ?? 0) + 1);
    degree.set(e.b, (degree.get(e.b) ?? 0) + 1);
  }
  const cands = new Map<string, string[]>();
  for (const k of live) {
    const kl = K.get(k)!;
    const cased = kindOf.get(k) ?? kl.cased ?? false;
    const want = (degree.get(k) ?? 0) + 1;
    const list: string[] = [];
    let lang = kl.lang;
    while (list.length < want) {
      const f = findString(lang, { maxStates });
      if (f.kind === "undecided") return new Undecided(f.code, `fieldref candidates: ${f.reason}`);
      if (f.kind === "unsat") break;
      list.push(f.value);
      try {
        lang = land(lang, lnot(mlang(equalityMachine(f.value, cased))));
      } catch (e) {
        if (e instanceof AlgebraUndecided) return new Undecided(e.code, `fieldref candidates: ${e.message}`);
        throw e;
      }
    }
    if (list.length === 0) return null;
    cands.set(k, list);
  }
  const order = [...live].sort((x, y) => (cands.get(x)!.length - cands.get(y)!.length) || ((degree.get(y) ?? 0) - (degree.get(x) ?? 0)));
  const chosen = new Map<string, string>();
  const differ = (x: string, y: string, cased: boolean) => (cased ? x !== y : x.toLowerCase() !== y.toLowerCase());
  const assign = (i: number): boolean => {
    if (i === order.length) return true;
    const k = order[i]!;
    for (const v of cands.get(k)!) {
      let ok = true;
      for (const e of liveEdges) {
        const other = e.a === k ? e.b : e.b === k ? e.a : null;
        if (other === null) continue;
        const ov = chosen.get(other);
        if (ov !== undefined && !differ(v, ov, e.cased)) { ok = false; break; }
      }
      if (!ok) continue;
      chosen.set(k, v);
      if (assign(i + 1)) return true;
      chosen.delete(k);
    }
    return false;
  };
  if (!assign(0)) return null;
  for (const [k, v] of chosen) values.set(k, v);
  const out = new Map<string, string | null>();
  for (const [k, kl] of K) {
    const v = values.get(k) ?? null;
    for (const f of kl.members) out.set(f, v);
  }
  return out;
}
