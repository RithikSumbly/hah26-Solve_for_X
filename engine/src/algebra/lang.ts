// Boolean combinations of machine languages over one field, and the decision procedure for them:
// a search of the product of the machines, built on the fly, where each product state's outgoing
// classes are the minterms of every component's preds. The condition is a BDD over the machines'
// acceptance, so a propositional contradiction is empty at once and a state whose settled machines
// force the condition false is pruned. The search is best-first, guided by automaton distances
// through the BDD; it returns a member of the combined language (short, not always the shortest),
// or proves the language empty by exhausting the reachable product. Complement is exact because
// every component is deterministic.
import { MAX_FIELD_CHARS } from "../sigma/view.ts";
import type { Machine } from "./automata.ts";
import { BDD_FALSE, BDD_TRUE, Bdd } from "./bdd.ts";
import { type CharSet, minterms } from "./charset.ts";

export type Lang =
  | { k: "t" }
  | { k: "f" }
  | { k: "m"; m: Machine }
  | { k: "and"; xs: Lang[] }
  | { k: "or"; xs: Lang[] }
  | { k: "not"; x: Lang };

export const TRUE: Lang = { k: "t" };
export const FALSE: Lang = { k: "f" };

export function mlang(m: Machine): Lang {
  return { k: "m", m };
}

export function land(...xs: Lang[]): Lang {
  const out: Lang[] = [];
  for (const x of xs) {
    if (x.k === "f") return FALSE;
    if (x.k === "t") continue;
    if (x.k === "and") out.push(...x.xs);
    else out.push(x);
  }
  const uniq = dedupe(out);
  if (uniq.length === 0) return TRUE;
  if (uniq.length === 1) return uniq[0]!;
  return { k: "and", xs: uniq };
}

export function lor(...xs: Lang[]): Lang {
  const out: Lang[] = [];
  for (const x of xs) {
    if (x.k === "t") return TRUE;
    if (x.k === "f") continue;
    if (x.k === "or") out.push(...x.xs);
    else out.push(x);
  }
  const uniq = dedupe(out);
  if (uniq.length === 0) return FALSE;
  if (uniq.length === 1) return uniq[0]!;
  return { k: "or", xs: uniq };
}

export function lnot(x: Lang): Lang {
  if (x.k === "t") return FALSE;
  if (x.k === "f") return TRUE;
  if (x.k === "not") return x.x;
  return { k: "not", x };
}

function dedupe(xs: Lang[]): Lang[] {
  const seen = new Set<string>();
  const out: Lang[] = [];
  for (const x of xs) {
    const k = langKey(x);
    if (!seen.has(k)) {
      seen.add(k);
      out.push(x);
    }
  }
  return out;
}

const KEYS = new WeakMap<Lang, string>();
/** Canonical text of a language expression (operands of and/or sorted). */
export function langKey(x: Lang): string {
  const got = KEYS.get(x);
  if (got !== undefined) return got;
  let k: string;
  switch (x.k) {
    case "t": k = "T"; break;
    case "f": k = "F"; break;
    case "m": k = "m" + x.m.uid; break;
    case "not": k = "!" + langKey(x.x); break;
    default: k = (x.k === "and" ? "&(" : "|(") + x.xs.map(langKey).sort().join(",") + ")";
  }
  KEYS.set(x, k);
  return k;
}

export function machinesOf(x: Lang, into: Map<number, Machine> = new Map()): Map<number, Machine> {
  if (x.k === "m") into.set(x.m.uid, x.m);
  else if (x.k === "not") machinesOf(x.x, into);
  else if (x.k === "and" || x.k === "or") for (const y of x.xs) machinesOf(y, into);
  return into;
}

/** Membership of one string, by running every machine (tests and self-checks). */
export function langAccepts(x: Lang, s: string): boolean {
  const ms = [...machinesOf(x).values()];
  const acc = new Map<number, boolean>();
  for (const m of ms) {
    let st = m.start;
    for (const ch of s) st = m.step(st, ch.codePointAt(0)!);
    acc.set(m.uid, m.accepting(st));
  }
  const ev = (y: Lang): boolean => {
    switch (y.k) {
      case "t": return true;
      case "f": return false;
      case "m": return acc.get(y.m.uid)!;
      case "not": return !ev(y.x);
      case "and": return y.xs.every(ev);
      case "or": return y.xs.some(ev);
    }
  };
  return ev(x);
}

export type Found =
  | { kind: "sat"; value: string; states: number }
  | { kind: "unsat"; states: number }
  | { kind: "undecided"; reason: string; code: string; states: number };

export interface SearchBudget {
  /** Product states explored before the search gives up and says so (default 50,000). */
  maxStates?: number;
}

export const DEFAULT_MAX_STATES = 50_000;

/** Binary min-heap of product-state indices, ordered by (f, deeper first, first discovered). */
class Frontier {
  private readonly f: number[] = [];
  private readonly g: number[] = [];
  private readonly seq: number[] = [];
  private readonly id: number[] = [];
  private n = 0;
  get size(): number { return this.n; }
  private less(a: number, b: number): boolean {
    return this.f[a]! < this.f[b]! || (this.f[a] === this.f[b] && (this.g[a]! > this.g[b]! || (this.g[a] === this.g[b] && this.seq[a]! < this.seq[b]!)));
  }
  private swap(a: number, b: number): void {
    for (const arr of [this.f, this.g, this.seq, this.id]) { const t = arr[a]!; arr[a] = arr[b]!; arr[b] = t; }
  }
  push(f: number, g: number, seq: number, id: number): void {
    let i = this.n++;
    this.f[i] = f; this.g[i] = g; this.seq[i] = seq; this.id[i] = id;
    while (i > 0) {
      const p = (i - 1) >> 1;
      if (!this.less(i, p)) break;
      this.swap(i, p);
      i = p;
    }
  }
  pop(): number {
    const top = this.id[0]!;
    this.n--;
    if (this.n > 0) {
      this.swap(0, this.n);
      let i = 0;
      for (;;) {
        const l = 2 * i + 1;
        const r = l + 1;
        let m = i;
        if (l < this.n && this.less(l, m)) m = l;
        if (r < this.n && this.less(r, m)) m = r;
        if (m === i) break;
        this.swap(i, m);
        i = m;
      }
    }
    return top;
  }
}

/**
 * A member of x, or a proof that x is empty (every reachable product state explored), or undecided
 * when the budget runs out. The search is best-first, guided by each automaton's distance to
 * acceptance, so witnesses are short but not always the shortest; emptiness never depends on the
 * order. Values longer than the engine's field cap (32,768 UTF-16 units) are outside the domain,
 * since every rule sees a field through capField().
 */
/** Running totals of the product search, for timing reports and diagnosis. */
export const SEARCH_STATS = { calls: 0, states: 0, ms: 0, largest: 0, bddNodes: 0 };

export function findString(x: Lang, budget: SearchBudget = {}): Found {
  const t0 = performance.now();
  const r = searchProduct(x, budget);
  SEARCH_STATS.calls++;
  SEARCH_STATS.states += r.states;
  SEARCH_STATS.largest = Math.max(SEARCH_STATS.largest, r.states);
  SEARCH_STATS.ms += performance.now() - t0;
  return r;
}

function searchProduct(x: Lang, budget: SearchBudget): Found {
  if (x.k === "t") return { kind: "sat", value: "", states: 0 };
  if (x.k === "f") return { kind: "unsat", states: 0 };
  const maxStates = budget.maxStates ?? DEFAULT_MAX_STATES;
  const ms = [...machinesOf(x).values()];
  const index = new Map<number, number>(ms.map((m, i) => [m.uid, i]));
  // The acceptance condition as a canonical boolean function of the machines (variable i = machine i).
  const bdd = new Bdd();
  const toBdd = (y: Lang): number => {
    switch (y.k) {
      case "t": return BDD_TRUE;
      case "f": return BDD_FALSE;
      case "m": return bdd.variable(index.get(y.m.uid)!);
      case "not": return bdd.not(toBdd(y.x));
      case "and": return y.xs.reduce((u, z) => bdd.and(u, toBdd(z)), BDD_TRUE);
      case "or": return y.xs.reduce((u, z) => bdd.or(u, toBdd(z)), BDD_FALSE);
    }
  };
  const root = toBdd(x);
  SEARCH_STATS.bddNodes = Math.max(SEARCH_STATS.bddNodes, bdd.size);
  if (root === BDD_FALSE) return { kind: "unsat", states: 0 };
  if (root === BDD_TRUE) return { kind: "sat", value: "", states: 0 };
  /** Status vectors (1 accepts forever, 2 never accepts again, 0 open) whose fixed machines force the condition false. */
  const doomed = new Map<string, boolean>();
  // Search guide: the cheapest path to true in the BDD, each machine costing its distance to accept
  // (set true) or to reject (set false). A guide only; emptiness never depends on it.
  const hfun = (st: number[], acc: boolean[], stat: number[]): number => {
    const costTrue = st.map((s, i) => (acc[i] ? 0 : stat[i] === 2 ? Infinity : ms[i]!.distance(s)));
    const costFalse = st.map((_s, i) => (stat[i] === 1 ? Infinity : acc[i] ? 1 : 0));
    return bdd.cheapestTrue(root, costTrue, costFalse);
  };
  const k = ms.length;
  const states: number[][] = [];
  const parent: number[] = [];
  const via: number[] = [];
  const depth: number[] = [];
  const seen = new Set<string>();
  const frontier = new Frontier();
  let cut = false;
  const witness = (j: number): Found => {
    const cps: number[] = [];
    for (; parent[j]! >= 0; j = parent[j]!) cps.push(via[j]!);
    cps.reverse();
    const value = String.fromCodePoint(...cps);
    if (value.length > MAX_FIELD_CHARS) {
      return { kind: "undecided", code: "witness-length", reason: `the member found is ${value.length} UTF-16 units, longer than the ${MAX_FIELD_CHARS}-unit field cap`, states: states.length };
    }
    return { kind: "sat", value, states: states.length };
  };
  /** Record a state; returns its index, or -1 when it is a dead end; tests acceptance on discovery. */
  const discover = (st: number[], from: number, rep: number): { idx: number; goal: boolean } => {
    const stat = st.map((s, i) => ms[i]!.status(s));
    const sk = stat.join("");
    let dead = doomed.get(sk);
    if (dead === undefined) {
      dead = bdd.restrict(root, stat) === BDD_FALSE;
      doomed.set(sk, dead);
    }
    if (dead) return { idx: -1, goal: false };
    const acc = st.map((s, i) => ms[i]!.accepting(s));
    const idx = states.length;
    states.push(st);
    parent.push(from);
    via.push(rep);
    const g = from < 0 ? 0 : depth[from]! + 1;
    depth.push(g);
    if (bdd.evaluate(root, acc)) return { idx, goal: true };
    frontier.push(g + hfun(st, acc, stat), g, idx, idx);
    return { idx, goal: false };
  };
  const start = ms.map((m) => m.start);
  seen.add(start.join(","));
  const s0 = discover(start, -1, -1);
  if (s0.goal) return witness(s0.idx);
  if (s0.idx < 0) return { kind: "unsat", states: 1 };
  while (frontier.size > 0) {
    const qi = frontier.pop();
    const st = states[qi]!;
    if (depth[qi]! >= MAX_FIELD_CHARS) {
      // A longer value is outside the domain; if this ever cuts the search, emptiness is not claimed.
      cut = true;
      continue;
    }
    const preds: CharSet[] = [];
    for (let i = 0; i < k; i++) preds.push(...ms[i]!.preds(st[i]!));
    for (const mt of minterms(preds)) {
      const next = new Array<number>(k);
      for (let i = 0; i < k; i++) next[i] = ms[i]!.step(st[i]!, mt.rep);
      const key = next.join(",");
      if (seen.has(key)) continue;
      seen.add(key);
      const d = discover(next, qi, mt.rep);
      if (d.goal) return witness(d.idx);
      if (states.length > maxStates) {
        return { kind: "undecided", code: "budget", reason: `product search exceeded ${maxStates} states`, states: states.length };
      }
    }
  }
  if (cut) return { kind: "undecided", code: "witness-length", reason: `the search reached the ${MAX_FIELD_CHARS}-unit field cap`, states: states.length };
  return { kind: "unsat", states: states.length };
}
