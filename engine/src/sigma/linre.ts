// Linear-time regular expressions for the Sigma re modifier.
//
// JavaScript's RegExp backtracks, so a crafted command line can make one rule run for minutes
// (security review C1). This engine never backtracks: a regex is compiled to a Thompson NFA and run
// as a DFA built lazily, one state at a time, as text arrives (the approach of RE2). Each character
// costs one table lookup once its transition is known, and computing a transition costs O(m) for an
// NFA of m states, so a test is O(n) in the text with a bounded cache of states (the cache is
// cleared and rebuilt if a regex ever needs more than MAX_DFA_STATES states, which keeps memory
// bounded and time at worst O(n * m)).
//
// Semantics are Python's re (round 4, security pass N9), because pySigma is the parity reference
// and its sqlite backend evaluates Sigma's re modifier with Python's re.search. Text is read as
// code points (an astral character is one character, as in Python). "." excludes only "\n" unless
// flag s. \w, \d and \s are Python's Unicode classes (str.isalnum() or "_", str.isdecimal(),
// str.isspace(); tables in pyunicode.ts, generated from Python), and \b uses that \w. Without flag
// m, ^ matches only at the start and $ at the end or before a final "\n"; with m they also match
// after and before every "\n" (only "\n" ends a line). \A and \Z match only at the start and end.
// Flag i compares characters by Python's simple lowercase mapping plus re's extra equivalences
// (so "k" matches KELVIN SIGN and "s" matches LONG S, as in Python). Pattern syntax is Python's:
// {,n} is a quantifier, "]" first in a class is a literal, \a is BEL, (?P<name>...) names a group.
// Anything the engine cannot run exactly (lookaround, backreferences, octal escapes, inline flags,
// atomic groups, possessive quantifiers, unknown letter escapes, which Python rejects) throws
// RegexUnsupported, which the Sigma parser reports as SigmaUnsupported: the rule is refused, never
// approximated. The engine is still linear: none of this adds backtracking.

export class RegexUnsupported extends Error {
  readonly feature: string;
  constructor(feature: string, message: string) {
    super(message);
    this.name = "RegexUnsupported";
    this.feature = feature;
  }
}

/** NFA size limit: bounded repeats are expanded, so {1,256} costs 256 states. */
export const MAX_NFA_STATES = 8192;
/** DFA cache limit per regex; when exceeded the cache is cleared and rebuilt as needed. */
export const MAX_DFA_STATES = 4096;

// ------------------------------------------------------------------ character sets

import { PY_CASE_CLASSES, PY_DIGIT, PY_SPACE, PY_WORD } from "./pyunicode.ts";

interface CharSet {
  /** Sorted, merged inclusive ranges: [lo0, hi0, lo1, hi1, ...] over code points. */
  ranges: number[];
  neg: boolean;
}

const MAX_CP = 0x10ffff;
const hexList = (s: string): number[] => (s === "" ? [] : s.split(",").map((x) => parseInt(x, 16)));
/** Python re classes (str patterns): \d, \w, \s. */
const DIGIT = hexList(PY_DIGIT);
const WORD = hexList(PY_WORD);
const SPACE = hexList(PY_SPACE);
/** "." without flag s: everything but "\n" (Python), not JavaScript's four line terminators. */
const NEWLINE = [0x0a, 0x0a];

function normRanges(r: number[]): number[] {
  const pairs: [number, number][] = [];
  for (let i = 0; i < r.length; i += 2) pairs.push([r[i]!, r[i + 1]!]);
  pairs.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out: number[] = [];
  for (const [lo, hi] of pairs) {
    const n = out.length;
    if (n > 0 && lo <= out[n - 1]! + 1) out[n - 1] = Math.max(out[n - 1]!, hi);
    else out.push(lo, hi);
  }
  return out;
}

function complement(r: number[]): number[] {
  const out: number[] = [];
  let next = 0;
  for (let i = 0; i < r.length; i += 2) {
    if (r[i]! > next) out.push(next, r[i]! - 1);
    next = r[i + 1]! + 1;
  }
  if (next <= MAX_CP) out.push(next, MAX_CP);
  return out;
}

function inRanges(r: readonly number[], c: number): boolean {
  let lo = 0;
  let hi = (r.length >> 1) - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (c < r[mid * 2]!) hi = mid - 1;
    else if (c > r[mid * 2 + 1]!) lo = mid + 1;
    else return true;
  }
  return false;
}

/** Flag i: the characters Python's re treats as equal to c (c itself included), or null if none other. */
let CASE: Map<number, readonly number[]> | null = null;
function caseClass(c: number): readonly number[] | null {
  if (!CASE) {
    CASE = new Map();
    for (const g of PY_CASE_CLASSES.split(";")) {
      const members = hexList(g);
      for (const m of members) CASE.set(m, members);
    }
  }
  return CASE.get(c) ?? null;
}

/**
 * Round 5 (security pass 3, P3-2): code points where the class of a character can change whatever
 * the regex: the edges of Python's \\w table, and every character with a case equivalent (each is
 * an interval of its own, since flag i compares it with its equivalents). A regex adds the edges of
 * its own sets. Between two consecutive edges every character has the same class, so classOf memoises
 * per interval, a table fixed at compile time, never per code point (which grew without bound).
 */
let GLOBAL_EDGES: number[] | null = null;
function globalEdges(): number[] {
  if (GLOBAL_EDGES) return GLOBAL_EDGES;
  const e: number[] = [0, 0x0a, 0x0b, 0x80];
  for (let i = 0; i < WORD.length; i += 2) e.push(WORD[i]!, WORD[i + 1]! + 1);
  for (const g of PY_CASE_CLASSES.split(";")) for (const m of hexList(g)) e.push(m, m + 1);
  GLOBAL_EDGES = sortedUnique(e);
  return GLOBAL_EDGES;
}
function sortedUnique(a: number[]): number[] {
  a.sort((x, y) => x - y);
  const out: number[] = [];
  for (const x of a) if (x <= MAX_CP && (out.length === 0 || out[out.length - 1] !== x)) out.push(x);
  return out;
}
/** Index of the last edge at or below c (edges[0] is 0). */
function intervalOf(edges: Int32Array, c: number): number {
  let lo = 0;
  let hi = edges.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (edges[mid]! <= c) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

const WORD_TYPE = 1;
const LINE_TYPE = 2;
const OTHER_TYPE = 3;
/** A "\n" that is the last character: $ without flag m matches before it (Python). */
const FINAL_NL_TYPE = 4;
const START_OR_END = 0;

function charType(c: number): number {
  if (c === 0x0a) return LINE_TYPE;
  if (c < 128) return (c >= 0x30 && c <= 0x39) || (c >= 0x41 && c <= 0x5a) || c === 0x5f || (c >= 0x61 && c <= 0x7a) ? WORD_TYPE : OTHER_TYPE;
  return inRanges(WORD, c) ? WORD_TYPE : OTHER_TYPE;
}

// ------------------------------------------------------------------ parser (Python re syntax)

const BOL = 1;
const EOL = 2;
const WB = 3;
const NWB = 4;
/** \A and \Z: only at the start and the end of the text. */
const BOS = 5;
const EOS = 6;

type Node =
  | { t: "set"; set: number }
  | { t: "cat"; xs: Node[] }
  | { t: "alt"; xs: Node[] }
  | { t: "rep"; x: Node; min: number; max: number }
  | { t: "assert"; k: number }
  | { t: "empty" };

type Item = { kind: "char"; c: number } | { kind: "set"; ranges: number[]; neg: boolean };

class Parser {
  private pos = 0;
  readonly sets: CharSet[] = [];
  private readonly setIndex = new Map<string, number>();
  private readonly src: string;
  private readonly dotAll: boolean;
  constructor(src: string, dotAll: boolean) {
    this.src = src;
    this.dotAll = dotAll;
  }

  parse(): Node {
    const n = this.alt();
    if (this.pos < this.src.length) throw new RegexUnsupported("re:syntax", `unexpected "${this.src[this.pos]}" at ${this.pos}`);
    return n;
  }

  private peek(k = 0): string | undefined {
    return this.src[this.pos + k];
  }

  private setNode(ranges: number[], neg: boolean): Node {
    const r = normRanges(ranges);
    const key = (neg ? "^" : "") + r.join(",");
    let i = this.setIndex.get(key);
    if (i === undefined) {
      i = this.sets.length;
      this.sets.push({ ranges: r, neg });
      this.setIndex.set(key, i);
    }
    return { t: "set", set: i };
  }

  private alt(): Node {
    const xs = [this.cat()];
    while (this.peek() === "|") {
      this.pos++;
      xs.push(this.cat());
    }
    return xs.length === 1 ? xs[0]! : { t: "alt", xs };
  }

  private cat(): Node {
    const xs: Node[] = [];
    while (this.pos < this.src.length && this.peek() !== "|" && this.peek() !== ")") xs.push(this.quant());
    if (xs.length === 0) return { t: "empty" };
    return xs.length === 1 ? xs[0]! : { t: "cat", xs };
  }

  /** A {n}, {n,}, {,m}, {,} or {n,m} quantifier at the current position, or null (then "{" is a literal, as in Python). */
  private braces(): { min: number; max: number; len: number } | null {
    const m = /^\{(\d*)(,(\d*))?\}/.exec(this.src.slice(this.pos, this.pos + 24));
    if (!m || (m[1] === "" && m[2] === undefined)) return null;
    const min = m[1] === "" ? 0 : Number(m[1]);
    const max = m[2] === undefined ? min : m[3] === "" ? Infinity : Number(m[3]);
    return { min, max, len: m[0].length };
  }

  /** The code point at the current position (a surrogate pair is one character, as in Python). */
  private nextCodePoint(): number {
    const c = this.src.codePointAt(this.pos)!;
    this.pos += c > 0xffff ? 2 : 1;
    return c;
  }

  private quant(): Node {
    const atom = this.atom();
    for (;;) {
      const c = this.peek();
      let min: number;
      let max: number;
      if (c === "*") [min, max] = [0, Infinity];
      else if (c === "+") [min, max] = [1, Infinity];
      else if (c === "?") [min, max] = [0, 1];
      else if (c === "{") {
        const b = this.braces();
        if (!b) return atom;
        [min, max] = [b.min, b.max];
        this.pos += b.len - 1;
      } else return atom;
      this.pos++;
      if (atom.t === "assert") throw new RegexUnsupported("re:quantified-assertion", "a quantifier on an assertion");
      if (max < min) throw new RegexUnsupported("re:syntax", "numbers out of order in a {} quantifier");
      if (this.peek() === "?") this.pos++; // lazy: the same language, and test() only asks whether a match exists
      else if (this.peek() === "+") throw new RegexUnsupported("re:possessive", "possessive quantifier");
      return this.wrapRep(atom, min, max);
    }
  }

  private wrapRep(atom: Node, min: number, max: number): Node {
    return { t: "rep", x: atom, min, max };
  }

  private atom(): Node {
    const c = this.src[this.pos++];
    switch (c) {
      case undefined:
        throw new RegexUnsupported("re:syntax", "unexpected end");
      case "(": {
        let capture = true;
        if (this.peek() === "?") {
          const two = this.src.slice(this.pos, this.pos + 3);
          if (two.startsWith("?:")) {
            this.pos += 2;
            capture = false;
          } else if (two.startsWith("?=") || two.startsWith("?!") || two === "?<=" || two === "?<!") {
            throw new RegexUnsupported("re:lookaround", "lookahead or lookbehind");
          } else if (two.startsWith("?P=")) {
            throw new RegexUnsupported("re:backreference", "named backreference");
          } else if (/^\?P<[A-Za-z_]/.test(this.src.slice(this.pos, this.pos + 4))) {
            const close = this.src.indexOf(">", this.pos);
            if (close < 0) throw new RegexUnsupported("re:syntax", "unterminated group name");
            this.pos = close + 1;
          } else {
            throw new RegexUnsupported("re:group", `group syntax (${two}`);
          }
        }
        void capture; // test() needs no captures
        const inner = this.alt();
        if (this.src[this.pos++] !== ")") throw new RegexUnsupported("re:syntax", "unterminated group");
        return inner;
      }
      case ")":
        throw new RegexUnsupported("re:syntax", "unmatched )");
      case "[":
        return this.charClass();
      case ".":
        return this.dotAll ? this.setNode([0, MAX_CP], false) : this.setNode(NEWLINE.slice(), true);
      case "^":
        return { t: "assert", k: BOL };
      case "$":
        return { t: "assert", k: EOL };
      case "*":
      case "+":
      case "?":
        throw new RegexUnsupported("re:syntax", "nothing to repeat");
      case "{": {
        // Python: "{" that does not start a valid quantifier is a literal.
        this.pos--;
        const b = this.braces();
        this.pos++;
        if (b) throw new RegexUnsupported("re:syntax", "nothing to repeat");
        return this.setNode([0x7b, 0x7b], false);
      }
      case "\\": {
        const it = this.escape(false);
        if ("assert" in it) return { t: "assert", k: it.assert };
        return it.kind === "char" ? this.setNode([it.c, it.c], false) : this.setNode(it.ranges, it.neg);
      }
      default: {
        this.pos--;
        const code = this.nextCodePoint();
        return this.setNode([code, code], false);
      }
    }
  }

  private hex(n: number): number | null {
    const s = this.src.slice(this.pos, this.pos + n);
    if (s.length === n && /^[0-9A-Fa-f]+$/.test(s)) {
      this.pos += n;
      return parseInt(s, 16);
    }
    return null;
  }

  private escape(inClass: boolean): Item | { assert: number } {
    const e = this.src[this.pos++];
    if (e === undefined) throw new RegexUnsupported("re:syntax", "regex ends with a backslash");
    switch (e) {
      case "d": return { kind: "set", ranges: DIGIT.slice(), neg: false };
      case "D": return { kind: "set", ranges: DIGIT.slice(), neg: true };
      case "w": return { kind: "set", ranges: WORD.slice(), neg: false };
      case "W": return { kind: "set", ranges: WORD.slice(), neg: true };
      case "s": return { kind: "set", ranges: SPACE.slice(), neg: false };
      case "S": return { kind: "set", ranges: SPACE.slice(), neg: true };
      case "b": return inClass ? { kind: "char", c: 0x08 } : { assert: WB };
      case "B":
        if (inClass) throw new RegexUnsupported("re:escape", "\\B inside a class");
        return { assert: NWB };
      case "A":
        if (inClass) throw new RegexUnsupported("re:escape", "\\A inside a class");
        return { assert: BOS };
      case "Z":
        if (inClass) throw new RegexUnsupported("re:escape", "\\Z inside a class");
        return { assert: EOS };
      case "a": return { kind: "char", c: 0x07 };
      case "n": return { kind: "char", c: 0x0a };
      case "r": return { kind: "char", c: 0x0d };
      case "t": return { kind: "char", c: 0x09 };
      case "v": return { kind: "char", c: 0x0b };
      case "f": return { kind: "char", c: 0x0c };
      case "0":
        if (/[0-7]/.test(this.peek() ?? "")) throw new RegexUnsupported("re:octal", "octal escape");
        return { kind: "char", c: 0 };
      case "x": {
        const h = this.hex(2);
        if (h === null) throw new RegexUnsupported("re:escape", "\\x needs two hex digits (Python rejects it)");
        return { kind: "char", c: h };
      }
      case "u": {
        const h = this.hex(4);
        if (h === null) throw new RegexUnsupported("re:escape", "\\u needs four hex digits (Python rejects it)");
        return { kind: "char", c: h };
      }
      case "U": {
        const h = this.hex(8);
        if (h === null || h > MAX_CP) throw new RegexUnsupported("re:escape", "\\U needs eight hex digits of a code point (Python rejects it)");
        return { kind: "char", c: h };
      }
      default:
        if (/[1-9]/.test(e)) throw new RegexUnsupported(inClass ? "re:octal" : "re:backreference", inClass ? "octal escape in a class" : "backreference");
        // Python rejects an escaped ASCII letter it does not know (\\c, \\k, \\e, \\z...): refused, never guessed.
        if (/[A-Za-z]/.test(e)) throw new RegexUnsupported("re:escape", `bad escape \\${e} (Python rejects it)`);
        this.pos--;
        return { kind: "char", c: this.nextCodePoint() };
    }
  }

  private classItem(): Item {
    const c = this.src[this.pos++];
    if (c === undefined) throw new RegexUnsupported("re:syntax", "unterminated class");
    if (c === "\\") {
      const it = this.escape(true);
      if ("assert" in it) throw new RegexUnsupported("re:escape", "assertion inside a class");
      return it;
    }
    this.pos--;
    return { kind: "char", c: this.nextCodePoint() };
  }

  private charClass(): Node {
    let neg = false;
    if (this.peek() === "^") {
      neg = true;
      this.pos++;
    }
    const ranges: number[] = [];
    let first = true;
    for (;;) {
      const c = this.peek();
      if (c === undefined) throw new RegexUnsupported("re:syntax", "unterminated class");
      // Python: "]" as the first character of a class is a literal.
      if (c === "]" && !first) {
        this.pos++;
        break;
      }
      first = false;
      const a = this.classItem();
      if (this.peek() === "-" && this.peek(1) !== undefined && this.peek(1) !== "]") {
        this.pos++;
        const b = this.classItem();
        if (a.kind === "char" && b.kind === "char") {
          if (b.c < a.c) throw new RegexUnsupported("re:syntax", "range out of order in a class");
          ranges.push(a.c, b.c);
          continue;
        }
        // Python rejects a range with a class escape at either end ("bad character range").
        throw new RegexUnsupported("re:syntax", "a class escape in a character range (Python rejects it)");
      }
      if (a.kind === "char") ranges.push(a.c, a.c);
      else ranges.push(...(a.neg ? complement(normRanges(a.ranges)) : a.ranges));
    }
    return this.setNode(ranges, neg);
  }
}

// ------------------------------------------------------------------ Thompson NFA

const K_CHAR = 0;
const K_SPLIT = 1;
const K_ASSERT = 2;
const K_EPS = 3;
const K_MATCH = 4;

class Nfa {
  kind: number[] = [];
  out1: number[] = [];
  out2: number[] = [];
  arg: number[] = [];

  add(kind: number, arg = 0): number {
    if (this.kind.length >= MAX_NFA_STATES) throw new RegexUnsupported("re:too-large", `regex needs more than ${MAX_NFA_STATES} states`);
    this.kind.push(kind);
    this.out1.push(-1);
    this.out2.push(-1);
    this.arg.push(arg);
    return this.kind.length - 1;
  }
}

interface Frag {
  start: number;
  /** Dangling exits: state ids; an exit on out2 is encoded as -(id + 1). */
  outs: number[];
}

function patch(nfa: Nfa, outs: readonly number[], to: number): void {
  for (const o of outs) {
    if (o >= 0) nfa.out1[o] = to;
    else nfa.out2[-o - 1] = to;
  }
}

function build(nfa: Nfa, n: Node): Frag {
  switch (n.t) {
    case "set": {
      const s = nfa.add(K_CHAR, n.set);
      return { start: s, outs: [s] };
    }
    case "assert": {
      const s = nfa.add(K_ASSERT, n.k);
      return { start: s, outs: [s] };
    }
    case "empty": {
      const s = nfa.add(K_EPS);
      return { start: s, outs: [s] };
    }
    case "cat": {
      let f = build(nfa, n.xs[0]!);
      const start = f.start;
      for (let i = 1; i < n.xs.length; i++) {
        const g = build(nfa, n.xs[i]!);
        patch(nfa, f.outs, g.start);
        f = g;
      }
      return { start, outs: f.outs };
    }
    case "alt": {
      let f = build(nfa, n.xs[n.xs.length - 1]!);
      for (let i = n.xs.length - 2; i >= 0; i--) {
        const g = build(nfa, n.xs[i]!);
        const s = nfa.add(K_SPLIT);
        nfa.out1[s] = g.start;
        nfa.out2[s] = f.start;
        f = { start: s, outs: [...g.outs, ...f.outs] };
      }
      return f;
    }
    case "rep": {
      const { x, min, max } = n;
      const pieces: Frag[] = [];
      for (let i = 0; i < min; i++) pieces.push(build(nfa, x));
      if (max === Infinity) {
        const loop = build(nfa, x);
        const s = nfa.add(K_SPLIT);
        nfa.out1[s] = loop.start;
        patch(nfa, loop.outs, s);
        pieces.push({ start: s, outs: [-(s + 1)] });
      } else if (max > min) {
        // (x(x(x)?)?)? for max - min optional copies, built inside out.
        let tail: Frag | null = null;
        for (let i = 0; i < max - min; i++) {
          const body = build(nfa, x);
          if (tail) patch(nfa, body.outs, tail.start);
          const s = nfa.add(K_SPLIT);
          nfa.out1[s] = body.start;
          tail = { start: s, outs: [-(s + 1), ...(tail ? tail.outs : body.outs)] };
        }
        pieces.push(tail!);
      }
      if (pieces.length === 0) {
        const s = nfa.add(K_EPS);
        return { start: s, outs: [s] };
      }
      for (let i = 1; i < pieces.length; i++) patch(nfa, pieces[i - 1]!.outs, pieces[i]!.start);
      return { start: pieces[0]!.start, outs: pieces[pieces.length - 1]!.outs };
    }
  }
}

/** A literal every match must contain (from top-level concatenation), for a fast indexOf pre-check. */
function requiredLiteral(n: Node, sets: readonly CharSet[], ignoreCase: boolean): string | null {
  if (ignoreCase) return null;
  const flat: Node[] = [];
  const push = (x: Node) => (x.t === "cat" ? x.xs.forEach(push) : flat.push(x));
  push(n);
  let best = "";
  let run = "";
  for (const x of flat) {
    const s = x.t === "set" ? sets[x.set]! : null;
    if (s && !s.neg && s.ranges.length === 2 && s.ranges[0] === s.ranges[1]) {
      run += String.fromCodePoint(s.ranges[0]!);
      if (run.length > best.length) best = run;
    } else if (x.t === "assert") {
      continue;
    } else {
      run = "";
    }
  }
  return best.length >= 2 ? best : null;
}

// ------------------------------------------------------------------ lazily built DFA

interface DState {
  core: Int32Array;
  prev: number;
  /** Transition per character class: state id, -1 unknown, -2 a match was found. */
  row: Int32Array;
  /** 1 if a match ends at the end of text from this state, 0 if not, -1 unknown. */
  atEnd: number;
}

export class LinearRegex {
  readonly source: string;
  readonly flags: string;
  private readonly nfa: Nfa;
  private readonly start: number;
  private readonly sets: CharSet[];
  private readonly ignoreCase: boolean;
  private readonly multiline: boolean;
  private readonly literal: string | null;
  // character classes
  private readonly asciiClass = new Int32Array(128).fill(-1);
  /** Interval edges for code points from 128 up (built on the first such character), and the class of each interval. */
  private edges: Int32Array | null = null;
  private intervalClass: Int32Array | null = null;
  private readonly classKey = new Map<string, number>();
  private classMember: Uint8Array[] = [];
  private classType: number[] = [];
  // DFA
  private states: DState[] = [];
  private stateIndex = new Map<string, number>();
  private mark: Int32Array;
  private gen = 0;
  private stack: Int32Array;

  constructor(source: string, flags = "") {
    for (const f of flags) if (!"ims".includes(f)) throw new RegexUnsupported("re:flag", `flag ${f}`);
    this.source = source;
    this.flags = flags;
    this.ignoreCase = flags.includes("i");
    this.multiline = flags.includes("m");
    const p = new Parser(source, flags.includes("s"));
    const ast = p.parse();
    this.sets = p.sets;
    this.nfa = new Nfa();
    const f = build(this.nfa, ast);
    const match = this.nfa.add(K_MATCH);
    patch(this.nfa, f.outs, match);
    this.start = f.start;
    this.literal = requiredLiteral(ast, this.sets, this.ignoreCase);
    this.mark = new Int32Array(this.nfa.kind.length);
    this.stack = new Int32Array(this.nfa.kind.length * 2 + 4);
  }

  private member(set: number, c: number): boolean {
    const s = this.sets[set]!;
    let hit = inRanges(s.ranges, c);
    if (!hit && this.ignoreCase) {
      // Python IGNORECASE: c matches the set if any character equal to it under re's case rules is in it.
      const eq = caseClass(c);
      if (eq) for (const m of eq) if (m !== c && inRanges(s.ranges, m)) { hit = true; break; }
    }
    return hit !== s.neg;
  }

  /** The class of a "\n" that ends the text, where $ without flag m also matches. */
  private finalNewlineClass = -1;
  private finalNlClass(): number {
    if (this.finalNewlineClass >= 0) return this.finalNewlineClass;
    const m = new Uint8Array(this.sets.length);
    let key = String(FINAL_NL_TYPE) + ":";
    for (let i = 0; i < this.sets.length; i++) {
      if (this.member(i, 0x0a)) {
        m[i] = 1;
        key += i + ",";
      }
    }
    let id = this.classKey.get(key);
    if (id === undefined) {
      id = this.classMember.length;
      this.classMember.push(m);
      this.classType.push(FINAL_NL_TYPE);
      this.classKey.set(key, id);
    }
    this.finalNewlineClass = id;
    return id;
  }

  private classOf(c: number): number {
    let interval = -1;
    if (c >= 128) {
      if (!this.edges) this.buildEdges();
      interval = intervalOf(this.edges!, c);
    }
    const known = c < 128 ? this.asciiClass[c]! : this.intervalClass![interval]!;
    if (known >= 0) return known;
    const m = new Uint8Array(this.sets.length);
    let key = String(charType(c)) + ":";
    for (let i = 0; i < this.sets.length; i++) {
      if (this.member(i, c)) {
        m[i] = 1;
        key += i + ",";
      }
    }
    let id = this.classKey.get(key);
    if (id === undefined) {
      id = this.classMember.length;
      this.classMember.push(m);
      this.classType.push(charType(c));
      this.classKey.set(key, id);
    }
    if (c < 128) this.asciiClass[c] = id;
    else this.intervalClass![interval] = id;
    return id;
  }

  private buildEdges(): void {
    const own: number[] = [];
    for (const set of this.sets) for (let i = 0; i < set.ranges.length; i += 2) own.push(set.ranges[i]!, set.ranges[i + 1]! + 1);
    const edges = Int32Array.from(sortedUnique([...globalEdges(), ...own]));
    this.edges = edges;
    this.intervalClass = new Int32Array(edges.length).fill(-1);
  }

  /** Size of the per-interval class table (fixed once built; 0 before the first non-ASCII character). Exposed for tests. */
  classTableSize(): number {
    return this.intervalClass?.length ?? 0;
  }

  /**
   * Read-only view of the compiled Thompson NFA, for static analysis: engine/src/algebra decides
   * rule subsumption on exactly this program (the same states, sets and flags test() runs).
   * Additive; test() never calls it. Copies, so a caller cannot change the matcher.
   */
  program(): LinreProgram {
    return {
      kind: this.nfa.kind.slice(),
      out1: this.nfa.out1.slice(),
      out2: this.nfa.out2.slice(),
      arg: this.nfa.arg.slice(),
      start: this.start,
      sets: this.sets.map((s) => ({ ranges: s.ranges.slice(), neg: s.neg })),
      ignoreCase: this.ignoreCase,
      multiline: this.multiline,
    };
  }

  private assertHolds(k: number, prev: number, next: number): boolean {
    switch (k) {
      case BOL: return prev === START_OR_END || (this.multiline && (prev === LINE_TYPE || prev === FINAL_NL_TYPE));
      case EOL: return next === START_OR_END || next === FINAL_NL_TYPE || (this.multiline && next === LINE_TYPE);
      case BOS: return prev === START_OR_END;
      case EOS: return next === START_OR_END;
      case WB: return (prev === WORD_TYPE) !== (next === WORD_TYPE);
      default: return (prev === WORD_TYPE) === (next === WORD_TYPE);
    }
  }

  /**
   * Epsilon closure of core plus the start state (unanchored search), under the context of the
   * previous and next character types. Returns null if the closure reaches MATCH.
   */
  private nextGen(): number {
    if (++this.gen >= 0x7fffffff) {
      this.mark.fill(0);
      this.gen = 1;
    }
    return this.gen;
  }

  private closure(core: Int32Array, prev: number, next: number): number[] | null {
    const gen = this.nextGen();
    const nfa = this.nfa;
    const out: number[] = [];
    let sp = 0;
    const st = this.stack;
    const pushState = (s: number) => {
      if (s >= 0 && this.mark[s] !== gen) {
        this.mark[s] = gen;
        st[sp++] = s;
      }
    };
    pushState(this.start);
    for (let i = 0; i < core.length; i++) pushState(core[i]!);
    while (sp > 0) {
      const s = st[--sp]!;
      switch (nfa.kind[s]) {
        case K_MATCH:
          return null;
        case K_CHAR:
          out.push(s);
          break;
        case K_SPLIT:
          pushState(nfa.out1[s]!);
          pushState(nfa.out2[s]!);
          break;
        case K_EPS:
          pushState(nfa.out1[s]!);
          break;
        case K_ASSERT:
          if (this.assertHolds(nfa.arg[s]!, prev, next)) pushState(nfa.out1[s]!);
          break;
      }
    }
    return out;
  }

  private intern(core: number[], prev: number): number {
    core.sort((a, b) => a - b);
    const key = prev + ":" + core.join(",");
    const got = this.stateIndex.get(key);
    if (got !== undefined) return got;
    if (this.states.length >= MAX_DFA_STATES) {
      this.states = [];
      this.stateIndex = new Map();
    }
    const id = this.states.length;
    this.states.push({ core: Int32Array.from(core), prev, row: new Int32Array(Math.max(8, this.classMember.length)).fill(-1), atEnd: -1 });
    this.stateIndex.set(key, id);
    return id;
  }

  private transition(sid: number, cls: number): number {
    const st = this.states[sid]!;
    const cl = this.closure(st.core, st.prev, this.classType[cls]!);
    let next: number;
    if (cl === null) {
      next = -2;
    } else {
      const g = this.nextGen();
      const member = this.classMember[cls]!;
      const nfa = this.nfa;
      const core: number[] = [];
      for (const s of cl) {
        if (member[nfa.arg[s]!]) {
          const o = nfa.out1[s]!;
          if (this.mark[o] !== g) {
            this.mark[o] = g;
            core.push(o);
          }
        }
      }
      const before = this.states.length;
      next = this.intern(core, this.classType[cls]!);
      // The cache may have been cleared by intern; then sid is gone and the caller continues from next.
      if (this.states.length < before) return next;
    }
    let row = st.row;
    if (cls >= row.length) {
      const grown = new Int32Array(Math.max(cls + 1, row.length * 2)).fill(-1);
      grown.set(row);
      st.row = row = grown;
    }
    row[cls] = next;
    return next;
  }

  /** True if the regex matches anywhere in s (Python re.search semantics). */
  test(s: string): boolean {
    if (this.literal !== null && !s.includes(this.literal)) return false;
    if (this.states.length === 0 || this.stateIndex.get(START_OR_END + ":") === undefined) this.intern([], START_OR_END);
    let sid = this.stateIndex.get(START_OR_END + ":")!;
    const last = s.length - 1;
    for (let i = 0; i < s.length; i++) {
      const c = s.codePointAt(i)!;
      if (c > 0xffff) i++;
      const cls = c === 0x0a && i === last ? this.finalNlClass() : this.classOf(c);
      const row = this.states[sid]!.row;
      let next = cls < row.length ? row[cls]! : -1;
      if (next === -1) next = this.transition(sid, cls);
      if (next === -2) return true;
      sid = next;
    }
    const st = this.states[sid]!;
    if (st.atEnd === -1) st.atEnd = this.closure(st.core, st.prev, START_OR_END) === null ? 1 : 0;
    return st.atEnd === 1;
  }
}

// ------------------------------------------------------------------ static-analysis view (additive)
//
// engine/src/algebra builds automata over code points from LinearRegex.program(). These exports
// name the program's encodings and the exact helpers test() uses (character types, Python's case
// equivalences), so the analysis follows the matcher by construction. test/algebra.test.ts checks
// the analysis against test() on every SigmaHQ regex.

/** A compiled regex as data: Thompson NFA arrays, the character sets, and the flags that matter. */
export interface LinreProgram {
  kind: readonly number[];
  out1: readonly number[];
  out2: readonly number[];
  arg: readonly number[];
  start: number;
  sets: readonly { ranges: readonly number[]; neg: boolean }[];
  ignoreCase: boolean;
  multiline: boolean;
}

/** NFA state kinds in LinreProgram.kind. */
export const LINRE_KIND = { CHAR: K_CHAR, SPLIT: K_SPLIT, ASSERT: K_ASSERT, EPS: K_EPS, MATCH: K_MATCH } as const;
/** Assertion codes in LinreProgram.arg of an ASSERT state. */
export const LINRE_ASSERT = { BOL, EOL, WB, NWB, BOS, EOS } as const;
/** Character types the assertions read: START_OR_END before the first and after the last character. */
export const LINRE_TYPE = { START_OR_END, WORD: WORD_TYPE, LINE: LINE_TYPE, OTHER: OTHER_TYPE, FINAL_NL: FINAL_NL_TYPE } as const;

/** The type test() gives code point c (a "\n" that ends the text is FINAL_NL instead; test() decides that by position). */
export function linreCharType(c: number): number {
  return charType(c);
}

/** Flag i: the code points Python's re treats as equal to c (c included), or null when there are none. */
export function pyCaseEquivalents(c: number): readonly number[] | null {
  return caseClass(c);
}

/** Whether assertion k holds between a character of type prev and one of type next (LinearRegex's rule). */
export function linreAssertHolds(k: number, prev: number, next: number, multiline: boolean): boolean {
  switch (k) {
    case BOL: return prev === START_OR_END || (multiline && (prev === LINE_TYPE || prev === FINAL_NL_TYPE));
    case EOL: return next === START_OR_END || next === FINAL_NL_TYPE || (multiline && next === LINE_TYPE);
    case BOS: return prev === START_OR_END;
    case EOS: return next === START_OR_END;
    case WB: return (prev === WORD_TYPE) !== (next === WORD_TYPE);
    default: return (prev === WORD_TYPE) === (next === WORD_TYPE);
  }
}
