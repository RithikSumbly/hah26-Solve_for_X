// Deterministic automata over code points, one per Sigma value, built from exactly what the
// engine evaluates:
//
//   GlobMachine   a Sigma string value (literals, '*', '?', windash classes) as a Thompson-style
//                 NFA, determinised lazily by subsets. With fold, the input is the field as
//                 toLowerCase() leaves it and the value's literals are lowercased the way
//                 compilePattern() lowercases them, so the language is { s : lower(s) matches }.
//   RegexMachine  the re modifier: LinearRegex's own compiled program (linre.ts program()), run
//                 with the same epsilon closure, assertions and character types as test(), so the
//                 language is { s : new LinearRegex(src, flags).test(s) }.
//
// Every machine is deterministic with interned integer states and offers, per state, the character
// sets its next step depends on (preds); the product search in lang.ts refines those into minterms.
import type { Pattern } from "../sigma/pattern.ts";
import { LINRE_KIND, LINRE_TYPE, LinearRegex, type LinreProgram, linreAssertHolds, linreCharType } from "../sigma/linre.ts";
import { PY_WORD } from "../sigma/pyunicode.ts";
import { ALL, type CharSet, charSet, charSetById, complement, fromCodePoints, has } from "./charset.ts";
import { FINAL_SIGMA, SMALL_SIGMA, lowerCodePoints, lowerPreimage, multiLowerSingletons, pyClosure } from "./casemap.ts";
import { AlgebraUndecided } from "./errors.ts";

export interface Machine {
  readonly uid: number;
  /** Canonical description: equal keys mean equal languages (machines are interned on it). */
  readonly key: string;
  /** True when membership depends only on toLowerCase() of the value (fieldref reasoning uses it). */
  readonly fold: boolean;
  readonly start: number;
  step(s: number, c: number): number;
  accepting(s: number): boolean;
  /** The character sets the transition out of s depends on. */
  preds(s: number): readonly CharSet[];
  /** 1: s and every extension accept; 2: no extension of s (s included) accepts; 0: unknown. */
  status(s: number): number;
  /** Characters still needed to accept, from the NFA's distances: guides the search, never decides. */
  distance(s: number): number;
  stateCount(): number;
  /** Forget every determinised state but the start (state ids restart). Call only between searches. */
  reset(): void;
}

let NEXT_UID = 0;
const MACHINES = new Map<string, Machine>();

abstract class BaseMachine<T> implements Machine {
  readonly uid: number;
  readonly key: string;
  readonly fold: boolean;
  start = 0;
  protected readonly st: T[] = [];
  private readonly ids = new Map<string, number>();
  private readonly nextCache: (Map<number, number> | undefined)[] = [];
  private readonly accCache: (boolean | undefined)[] = [];
  private readonly predCache: (readonly CharSet[] | undefined)[] = [];
  private readonly statCache: (number | undefined)[] = [];
  private readonly distCache: (number | undefined)[] = [];

  constructor(key: string, fold: boolean) {
    this.uid = NEXT_UID++;
    this.key = key;
    this.fold = fold;
  }

  private startKey = "";
  private startValue: T | null = null;

  protected setStart(k: string, v: T): void {
    this.startKey = k;
    this.startValue = v;
    this.start = this.intern(k, v);
  }

  reset(): void {
    this.st.length = 0;
    this.ids.clear();
    this.nextCache.length = 0;
    this.accCache.length = 0;
    this.predCache.length = 0;
    this.statCache.length = 0;
    this.distCache.length = 0;
    if (this.startValue !== null) this.start = this.intern(this.startKey, this.startValue);
  }

  protected intern(k: string, v: T): number {
    let id = this.ids.get(k);
    if (id === undefined) {
      id = this.st.length;
      this.st.push(v);
      this.ids.set(k, id);
    }
    return id;
  }

  step(s: number, c: number): number {
    let m = this.nextCache[s];
    if (!m) m = this.nextCache[s] = new Map();
    let r = m.get(c);
    if (r === undefined) {
      r = this.computeStep(s, c);
      m.set(c, r);
    }
    return r;
  }

  accepting(s: number): boolean {
    let a = this.accCache[s];
    if (a === undefined) a = this.accCache[s] = this.computeAccepting(s);
    return a;
  }

  preds(s: number): readonly CharSet[] {
    let p = this.predCache[s];
    if (p === undefined) p = this.predCache[s] = this.computePreds(s);
    return p;
  }

  status(s: number): number {
    let x = this.statCache[s];
    if (x === undefined) x = this.statCache[s] = this.computeStatus(s);
    return x;
  }

  distance(s: number): number {
    let d = this.distCache[s];
    if (d === undefined) d = this.distCache[s] = this.computeDistance(s);
    return d;
  }

  stateCount(): number {
    return this.st.length;
  }

  protected abstract computeDistance(s: number): number;
  protected abstract computeStep(s: number, c: number): number;
  protected abstract computeAccepting(s: number): boolean;
  protected abstract computePreds(s: number): readonly CharSet[];
  protected abstract computeStatus(s: number): number;
}

// ------------------------------------------------------------------ glob NFA

/** An epsilon-NFA whose transitions are labelled with interned character sets. */
export class Nfa {
  readonly trans: [number, number][][] = [];
  readonly eps: number[][] = [];
  readonly accept: boolean[] = [];
  readonly starts: number[] = [];

  add(): number {
    this.trans.push([]);
    this.eps.push([]);
    this.accept.push(false);
    return this.trans.length - 1;
  }

  edge(from: number, set: CharSet, to: number): void {
    this.trans[from]!.push([set.id, to]);
  }
}

const isSurrogate = (c: number) => c >= 0xd800 && c <= 0xdfff;

/**
 * Add one Sigma pattern (already lowercased when the value is case-insensitive) as an
 * alternative of the NFA. '*' is an epsilon into a state that loops on every code point, '?' one
 * code point, a class one of its characters.
 */
export function addPattern(nfa: Nfa, parts: Pattern): void {
  let cur = nfa.add();
  nfa.starts.push(cur);
  const literal = (cp: number) => {
    if (isSurrogate(cp)) {
      throw new AlgebraUndecided("lone-surrogate", "a value holds a lone surrogate: the engine's fast paths compare UTF-16 units there while its glob matcher reads code points");
    }
  };
  for (const part of parts) {
    if (part.k === "lit") {
      for (const ch of part.s) {
        const cp = ch.codePointAt(0)!;
        literal(cp);
        const next = nfa.add();
        nfa.edge(cur, charSet([cp, cp]), next);
        cur = next;
      }
    } else if (part.k === "one") {
      const next = nfa.add();
      nfa.edge(cur, ALL, next);
      cur = next;
    } else if (part.k === "class") {
      const cps = Array.from(part.chars, (x) => x.codePointAt(0)!);
      cps.forEach(literal);
      const next = nfa.add();
      nfa.edge(cur, fromCodePoints(cps), next);
      cur = next;
    } else {
      const next = nfa.add();
      nfa.eps[cur]!.push(next);
      nfa.edge(next, ALL, next);
      cur = next;
    }
  }
  nfa.accept[cur] = true;
}

/** Lowercase a pattern exactly as compilePattern(p, true) does (each literal and class string at once). */
export function lowerPattern(p: Pattern): Pattern {
  return p.map((x) => (x.k === "lit" ? { k: "lit", s: x.s.toLowerCase() } : x.k === "class" ? { k: "class", chars: x.chars.toLowerCase() } : x));
}

export function patternKey(p: Pattern): string {
  return p.map((x) => (x.k === "lit" ? "L" + JSON.stringify(x.s) : x.k === "class" ? "C" + JSON.stringify(x.chars) : x.k === "any" ? "*" : "?")).join("");
}

class GlobMachine extends BaseMachine<number[]> {
  private readonly nfa: Nfa;
  private readonly closure: number[][];
  private readonly coreach: boolean[];
  private readonly universal: boolean[];
  private readonly dist: number[];
  private readonly extraPreds: readonly CharSet[];
  /** A universal NFA state standing for every universal subset, or -1 when there is none. */
  private uRep = -1;

  constructor(key: string, nfa: Nfa, fold: boolean) {
    super(key, fold);
    this.nfa = nfa;
    const n = nfa.trans.length;
    if (fold) {
      // U+03A3 lowercases by context (Final_Sigma); a per-character model is exact only if no value tells the two results apart.
      for (const ts of nfa.trans) {
        for (const [sid] of ts) {
          const p = charSetById(sid);
          if (has(p, SMALL_SIGMA) !== has(p, FINAL_SIGMA)) {
            throw new AlgebraUndecided("final-sigma", "a case-insensitive value tells U+03C3 from U+03C2, and toLowerCase() picks between them by context (Unicode Final_Sigma)");
          }
        }
      }
    }
    this.closure = [];
    for (let q = 0; q < n; q++) {
      const seen = new Set<number>([q]);
      const stack = [q];
      while (stack.length > 0) {
        const x = stack.pop()!;
        for (const y of nfa.eps[x]!) if (!seen.has(y)) { seen.add(y); stack.push(y); }
      }
      this.closure.push([...seen].sort((a, b) => a - b));
    }
    // Co-reachability: states from which an accepting state can be reached.
    const rev: number[][] = Array.from({ length: n }, () => []);
    for (let q = 0; q < n; q++) {
      for (const [, t] of nfa.trans[q]!) rev[t]!.push(q);
      for (const t of nfa.eps[q]!) rev[t]!.push(q);
    }
    this.coreach = new Array<boolean>(n).fill(false);
    const stack: number[] = [];
    for (let q = 0; q < n; q++) if (nfa.accept[q]) { this.coreach[q] = true; stack.push(q); }
    while (stack.length > 0) {
      const x = stack.pop()!;
      for (const y of rev[x]!) if (!this.coreach[y]) { this.coreach[y] = true; stack.push(y); }
    }
    this.universal = nfa.accept.map((a, q) => a && nfa.trans[q]!.some(([sid, t]) => t === q && sid === ALL.id));
    // Character steps to an accepting state (0-1 breadth-first search backwards: epsilon costs 0).
    const rev1: number[][] = Array.from({ length: n }, () => []);
    const rev0: number[][] = Array.from({ length: n }, () => []);
    for (let q = 0; q < n; q++) {
      for (const [, t] of nfa.trans[q]!) rev1[t]!.push(q);
      for (const t of nfa.eps[q]!) rev0[t]!.push(q);
    }
    this.dist = new Array<number>(n).fill(Infinity);
    const dq: number[] = [];
    for (let q = 0; q < n; q++) if (nfa.accept[q]) { this.dist[q] = 0; dq.push(q); }
    for (let head = 0; head < dq.length; head++) {
      const x = dq[head]!;
      const dx = this.dist[x]!;
      for (const y of rev0[x]!) if (this.dist[y]! > dx) { this.dist[y] = dx; dq.splice(head + 1, 0, y); }
      for (const y of rev1[x]!) if (this.dist[y]! > dx + 1) { this.dist[y] = dx + 1; dq.push(y); }
    }
    this.extraPreds = fold ? multiLowerSingletons() : [];
    const start = new Set<number>();
    for (const s of nfa.starts) for (const x of this.closure[s]!) start.add(x);
    this.uRep = this.universal.indexOf(true);
    const [k0, v0] = this.canonical([...start].sort((a, b) => a - b));
    this.setStart(k0, v0);
  }

  private move(cur: readonly number[], cp: number): number[] {
    const out = new Set<number>();
    for (const q of cur) {
      for (const [sid, t] of this.nfa.trans[q]!) {
        if (has(charSetById(sid), cp)) for (const x of this.closure[t]!) out.add(x);
      }
    }
    return [...out].sort((a, b) => a - b);
  }

  /**
   * Language-equivalent subsets share one state: every subset holding a universal NFA state (it
   * accepts everything from here on) is the single state "U", and every subset that can no longer
   * reach acceptance is the empty subset. Without this, a list of many values ("contains any of")
   * would remember which of them had already matched, and its subsets would multiply for nothing.
   */
  private canonical(cur: number[]): [string, number[]] {
    if (this.uRep >= 0 && cur.some((q) => this.universal[q])) return ["U", [this.uRep]];
    if (!cur.some((q) => this.coreach[q])) return ["", []];
    return [cur.join(","), cur];
  }

  protected computeStep(s: number, c: number): number {
    let cur = this.st[s]!;
    if (this.fold) for (const cp of lowerCodePoints(c)) cur = this.move(cur, cp);
    else cur = this.move(cur, c);
    const [k, v] = this.canonical(cur);
    return this.intern(k, v);
  }

  protected computeAccepting(s: number): boolean {
    return this.st[s]!.some((q) => this.nfa.accept[q]);
  }

  protected computePreds(s: number): readonly CharSet[] {
    const ids = new Set<number>();
    for (const q of this.st[s]!) for (const [sid] of this.nfa.trans[q]!) ids.add(sid);
    const sets = [...ids].map(charSetById);
    return this.fold ? [...sets.map(lowerPreimage), ...this.extraPreds] : sets;
  }

  protected computeDistance(s: number): number {
    let d = Infinity;
    for (const q of this.st[s]!) d = Math.min(d, this.dist[q]!);
    return d;
  }

  protected computeStatus(s: number): number {
    const S = this.st[s]!;
    if (S.some((q) => this.universal[q])) return 1;
    if (!S.some((q) => this.coreach[q])) return 2;
    return 0;
  }
}

/**
 * The machine for "value matches any of these Sigma patterns". With fold the patterns are
 * lowercased here (as compilePattern does) and the input is lowercased per character.
 */
export function globMachine(patterns: readonly Pattern[], fold: boolean): Machine {
  const parts = patterns.map((p) => (fold ? lowerPattern(p) : p));
  const keys = [...new Set(parts.map(patternKey))].sort();
  const key = `g${fold ? "i" : "c"}:` + keys.join("|");
  const got = MACHINES.get(key);
  if (got) return got;
  const nfa = new Nfa();
  const seen = new Set<string>();
  for (const p of parts) {
    const k = patternKey(p);
    if (seen.has(k)) continue;
    seen.add(k);
    addPattern(nfa, p);
  }
  const m = new GlobMachine(key, nfa, fold);
  MACHINES.set(key, m);
  return m;
}

/**
 * The value domain of a numeric Sysmon field (ProcessId, ParentProcessId): the decimal form String(n)
 * of a non-negative integer, at most 15 digits so that it round-trips through Number exactly.
 */
export function canonicalIntegerMachine(): Machine {
  const key = "d:uint15";
  const got = MACHINES.get(key);
  if (got) return got;
  const nfa = new Nfa();
  const s0 = nfa.add();
  nfa.starts.push(s0);
  const zero = nfa.add();
  nfa.accept[zero] = true;
  nfa.edge(s0, charSet([0x30, 0x30]), zero);
  let prev = nfa.add();
  nfa.accept[prev] = true;
  nfa.edge(s0, charSet([0x31, 0x39]), prev);
  for (let i = 1; i < 15; i++) {
    const next = nfa.add();
    nfa.accept[next] = true;
    nfa.edge(prev, charSet([0x30, 0x39]), next);
    prev = next;
  }
  const m = new GlobMachine(key, nfa, false);
  MACHINES.set(key, m);
  return m;
}

// ------------------------------------------------------------------ regex

type RState = { m: true } | { m: false; core: number[]; prev: number; pend: boolean };

interface CharClass {
  type: number;
  mem: boolean[];
}

const WORD_SET = /*#__PURE__*/ (() => {
  const r = PY_WORD.split(",").map((x) => parseInt(x, 16));
  return charSet(r);
})();
const NEWLINE_SET = /*#__PURE__*/ charSet([0x0a, 0x0a]);

class RegexMachine extends BaseMachine<RState> {
  private readonly p: LinreProgram;
  private readonly members: CharSet[];
  private readonly predList: readonly CharSet[];
  private readonly nlMid: CharClass;
  private readonly nlFinal: CharClass;

  constructor(key: string, source: string, flags: string) {
    super(key, false);
    this.p = new LinearRegex(source, flags).program();
    this.members = this.p.sets.map((s) => {
      let set = charSet(s.ranges as number[]);
      if (this.p.ignoreCase) set = pyClosure(set);
      return s.neg ? complement(set) : set;
    });
    this.predList = [...this.members, WORD_SET, NEWLINE_SET];
    const nlMem = this.members.map((m) => has(m, 0x0a));
    this.nlMid = { type: LINRE_TYPE.LINE, mem: nlMem };
    this.nlFinal = { type: LINRE_TYPE.FINAL_NL, mem: nlMem };
    // Character steps from each NFA state to MATCH, ignoring assertions (a guide only).
    const n = this.p.kind.length;
    const rev0: number[][] = Array.from({ length: n }, () => []);
    const rev1: number[][] = Array.from({ length: n }, () => []);
    for (let q = 0; q < n; q++) {
      const k = this.p.kind[q];
      if (k === LINRE_KIND.CHAR) rev1[this.p.out1[q]!]?.push(q);
      else if (k === LINRE_KIND.SPLIT) { rev0[this.p.out1[q]!]?.push(q); rev0[this.p.out2[q]!]?.push(q); }
      else if (k === LINRE_KIND.EPS || k === LINRE_KIND.ASSERT) rev0[this.p.out1[q]!]?.push(q);
    }
    this.dist = new Array<number>(n).fill(Infinity);
    const dq: number[] = [];
    for (let q = 0; q < n; q++) if (this.p.kind[q] === LINRE_KIND.MATCH) { this.dist[q] = 0; dq.push(q); }
    for (let head = 0; head < dq.length; head++) {
      const x = dq[head]!;
      const dx = this.dist[x]!;
      for (const y of rev0[x]!) if (this.dist[y]! > dx) { this.dist[y] = dx; dq.splice(head + 1, 0, y); }
      for (const y of rev1[x]!) if (this.dist[y]! > dx + 1) { this.dist[y] = dx + 1; dq.push(y); }
    }
    const s0: RState = { m: false, core: [], prev: LINRE_TYPE.START_OR_END, pend: false };
    this.setStart(RegexMachine.keyOf(s0), s0);
  }

  private static keyOf(s: RState): string {
    return s.m ? "M" : `${s.prev}|${s.pend ? 1 : 0}|${s.core.join(",")}`;
  }

  private readonly dist: number[];

  protected computeDistance(s: number): number {
    const st = this.st[s]!;
    if (st.m) return 0;
    let d = this.dist[this.p.start]!;
    for (const q of st.core) d = Math.min(d, this.dist[q]!);
    return Math.max(1, d);
  }

  private internState(s: RState): number {
    return this.intern(RegexMachine.keyOf(s), s);
  }

  /** LinearRegex's closure: the start state (unanchored search) and core, through splits, epsilons and assertions that hold. Null when MATCH is reached. */
  private closureOf(core: readonly number[], prev: number, next: number): number[] | null {
    const { kind, out1, out2, arg, start, multiline } = this.p;
    const seen = new Set<number>();
    const out: number[] = [];
    const stack: number[] = [];
    const push = (s: number) => {
      if (s >= 0 && !seen.has(s)) {
        seen.add(s);
        stack.push(s);
      }
    };
    push(start);
    for (const s of core) push(s);
    while (stack.length > 0) {
      const s = stack.pop()!;
      switch (kind[s]) {
        case LINRE_KIND.MATCH:
          return null;
        case LINRE_KIND.CHAR:
          out.push(s);
          break;
        case LINRE_KIND.SPLIT:
          push(out1[s]!);
          push(out2[s]!);
          break;
        case LINRE_KIND.EPS:
          push(out1[s]!);
          break;
        case LINRE_KIND.ASSERT:
          if (linreAssertHolds(arg[s]!, prev, next, multiline)) push(out1[s]!);
          break;
      }
    }
    return out;
  }

  private transition(core: readonly number[], prev: number, cls: CharClass): RState {
    const cl = this.closureOf(core, prev, cls.type);
    if (cl === null) return { m: true };
    const next = new Set<number>();
    for (const s of cl) if (cls.mem[this.p.arg[s]!]) next.add(this.p.out1[s]!);
    return { m: false, core: [...next].sort((a, b) => a - b), prev: cls.type, pend: false };
  }

  private classOf(c: number): CharClass {
    return { type: linreCharType(c), mem: this.members.map((m) => has(m, c)) };
  }

  protected computeStep(s: number, c: number): number {
    const st = this.st[s]!;
    if (st.m) return s;
    let core = st.core;
    let prev = st.prev;
    if (st.pend) {
      // The pending "\n" was not the last character, so test() classed it LINE.
      const r = this.transition(core, prev, this.nlMid);
      if (r.m) return this.internState(r);
      core = r.core;
      prev = r.prev;
    }
    // A "\n" waits one step: test() classes it FINAL_NL when it ends the text.
    if (c === 0x0a) return this.internState({ m: false, core, prev, pend: true });
    return this.internState(this.transition(core, prev, this.classOf(c)));
  }

  protected computeAccepting(s: number): boolean {
    const st = this.st[s]!;
    if (st.m) return true;
    let core = st.core;
    let prev = st.prev;
    if (st.pend) {
      const r = this.transition(core, prev, this.nlFinal);
      if (r.m) return true;
      core = r.core;
      prev = r.prev;
    }
    return this.closureOf(core, prev, LINRE_TYPE.START_OR_END) === null;
  }

  protected computePreds(s: number): readonly CharSet[] {
    return this.st[s]!.m ? [] : this.predList;
  }

  protected computeStatus(s: number): number {
    return this.st[s]!.m ? 1 : 0;
  }
}

/** The machine for "LinearRegex(source, flags).test(value)". */
export function regexMachine(source: string, flags: string): Machine {
  const key = `r:${[...flags].sort().join("")}:${source}`;
  const got = MACHINES.get(key);
  if (got) return got;
  const m = new RegexMachine(key, source, flags);
  MACHINES.set(key, m);
  return m;
}

/** Reset machines that have grown past maxStates determinised states (bounds memory in long runs). */
export function trimMachines(maxStates = 20_000): number {
  let n = 0;
  for (const m of MACHINES.values()) {
    if (m.stateCount() > maxStates) {
      m.reset();
      n++;
    }
  }
  return n;
}

/** Run a machine over a string (for tests and self-checks). */
export function machineAccepts(m: Machine, s: string): boolean {
  let st = m.start;
  for (const ch of s) st = m.step(st, ch.codePointAt(0)!);
  return m.accepting(st);
}

export { WORD_SET };
