// Sets of code points as sorted, merged, inclusive ranges, interned so that every set has one id.
// The automata in this directory label their transitions with these sets (symbolic automata), so
// the alphabet is all of Unicode, 0 to 0x10FFFF, lone surrogates included, and a character no rule
// mentions is never dropped: it falls in the complement of every mentioned set, the "other" class.
//
// minterms() splits the alphabet into the classes a group of sets cannot tell apart. Every
// character of a class drives every automaton the same way, so one representative per class
// explores all of Unicode exactly.

export const MAX_CP = 0x10ffff;

export interface CharSet {
  readonly id: number;
  /** [lo0, hi0, lo1, hi1, ...], sorted, disjoint and non-adjacent. */
  readonly r: readonly number[];
  readonly key: string;
}

const INTERN = new Map<string, CharSet>();
const BY_ID: CharSet[] = [];

function normalize(ranges: readonly number[]): number[] {
  const pairs: [number, number][] = [];
  for (let i = 0; i < ranges.length; i += 2) {
    const lo = Math.max(0, ranges[i]!);
    const hi = Math.min(MAX_CP, ranges[i + 1]!);
    if (lo <= hi) pairs.push([lo, hi]);
  }
  pairs.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const out: number[] = [];
  for (const [lo, hi] of pairs) {
    const n = out.length;
    if (n > 0 && lo <= out[n - 1]! + 1) out[n - 1] = Math.max(out[n - 1]!, hi);
    else out.push(lo, hi);
  }
  return out;
}

function internNormalized(r: number[]): CharSet {
  const key = r.join(",");
  let s = INTERN.get(key);
  if (!s) {
    s = { id: BY_ID.length, r, key };
    INTERN.set(key, s);
    BY_ID.push(s);
  }
  return s;
}

/** The interned set of the given inclusive ranges (any order, overlaps allowed). */
export function charSet(ranges: readonly number[]): CharSet {
  return internNormalized(normalize(ranges));
}

export function charSetById(id: number): CharSet {
  const s = BY_ID[id];
  if (!s) throw new Error(`no charset ${id}`);
  return s;
}

export function fromCodePoints(cps: Iterable<number>): CharSet {
  const r: number[] = [];
  for (const c of cps) r.push(c, c);
  return charSet(r);
}

export const ALL = /*#__PURE__*/ charSet([0, MAX_CP]);
export const NONE = /*#__PURE__*/ charSet([]);

export function has(s: CharSet, c: number): boolean {
  const r = s.r;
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

export function isEmpty(s: CharSet): boolean {
  return s.r.length === 0;
}

export function complement(s: CharSet): CharSet {
  const out: number[] = [];
  let next = 0;
  for (let i = 0; i < s.r.length; i += 2) {
    if (s.r[i]! > next) out.push(next, s.r[i]! - 1);
    next = s.r[i + 1]! + 1;
  }
  if (next <= MAX_CP) out.push(next, MAX_CP);
  return internNormalized(out);
}

export function union(a: CharSet, b: CharSet): CharSet {
  if (a === b || isEmpty(b)) return a;
  if (isEmpty(a)) return b;
  return charSet([...a.r, ...b.r]);
}

export function intersect(a: CharSet, b: CharSet): CharSet {
  if (a === b) return a;
  const out: number[] = [];
  let i = 0;
  let j = 0;
  while (i < a.r.length && j < b.r.length) {
    const lo = Math.max(a.r[i]!, b.r[j]!);
    const hi = Math.min(a.r[i + 1]!, b.r[j + 1]!);
    if (lo <= hi) out.push(lo, hi);
    if (a.r[i + 1]! < b.r[j + 1]!) i += 2;
    else j += 2;
  }
  return internNormalized(out);
}

export function difference(a: CharSet, b: CharSet): CharSet {
  return intersect(a, complement(b));
}

/** Number of code points in s. */
export function size(s: CharSet): number {
  let n = 0;
  for (let i = 0; i < s.r.length; i += 2) n += s.r[i + 1]! - s.r[i]! + 1;
  return n;
}

// ------------------------------------------------------------------ representatives

/**
 * Characters a witness prefers, so witness events stay readable: letters and digits first, then
 * path and switch punctuation, then the rest of printable ASCII. Correctness never depends on the
 * choice; any member of a class drives every automaton identically.
 */
const PREFERRED: number[] = /*#__PURE__*/ [..."abcdefghijklmnopqrstuvwxyz0123456789-_./\\: ABCDEFGHIJKLMNOPQRSTUVWXYZ\"'=,;()[]{}<>!#$%&*+?@^`|~"].map((c) => c.codePointAt(0)!);

function isAwkward(c: number): boolean {
  return (c >= 0xd800 && c <= 0xdfff) || c < 0x20 || (c >= 0x7f && c < 0xa0);
}

/** A readable member of s (s must not be empty). Lone surrogates and control characters only when s holds nothing else. */
export function representative(s: CharSet): number {
  for (const c of PREFERRED) if (has(s, c)) return c;
  for (let i = 0; i < s.r.length; i += 2) {
    const lo = s.r[i]!;
    const hi = s.r[i + 1]!;
    for (let c = lo; c <= hi && c <= lo + 0x40; c++) if (!isAwkward(c)) return c;
    if (hi > 0xdfff && lo < 0xd800) return 0xe000 <= hi ? Math.max(0xe000, lo) : lo;
  }
  for (let i = 0; i < s.r.length; i += 2) {
    const lo = s.r[i]!;
    const hi = s.r[i + 1]!;
    if (!(lo >= 0xd800 && hi <= 0xdfff)) {
      for (let c = lo; c <= hi; c++) if (!(c >= 0xd800 && c <= 0xdfff)) return c;
    }
  }
  return s.r[0]!;
}

// ------------------------------------------------------------------ minterms

/**
 * One class of the partition, kept as its representative only: every member drives every automaton
 * the same way, so the search never needs the class's ranges (which, for classes cut by Python's \\w
 * table, run to thousands of numbers and would make the memo table grow without bound).
 */
export interface Minterm {
  rep: number;
}

const MINTERM_CACHE = new Map<string, Minterm[]>();

export function clearMintermCache(): void {
  MINTERM_CACHE.clear();
}
const MINTERM_CACHE_MAX = 20000;

/**
 * The partition of all code points by membership in the given sets: two characters share a
 * minterm exactly when every set holds both or neither. Classes are returned with a
 * representative each. Memoised on the set ids, since a product automaton asks the same
 * question in many states.
 */
export function minterms(sets: readonly CharSet[]): Minterm[] {
  const ids = [...new Set(sets.map((s) => s.id))].sort((a, b) => a - b);
  const key = ids.join(",");
  const hit = MINTERM_CACHE.get(key);
  if (hit) return hit;
  const uniq = ids.map((i) => BY_ID[i]!).filter((s) => s.r.length > 0 && s !== ALL);
  let out: Minterm[];
  if (uniq.length === 0) {
    out = [{ rep: representative(ALL) }];
  } else {
    const pts = new Set<number>([0, MAX_CP + 1]);
    for (const s of uniq) for (let i = 0; i < s.r.length; i += 2) pts.add(s.r[i]!).add(s.r[i + 1]! + 1);
    const b = [...pts].sort((x, y) => x - y);
    const nInt = b.length - 1;
    // Signature per elementary interval [b[j], b[j+1] - 1]: which sets contain it.
    const sig: string[] = new Array<string>(nInt).fill("");
    const index = (c: number): number => {
      let lo = 0;
      let hi = b.length - 1;
      while (lo < hi) {
        const mid = (lo + hi + 1) >> 1;
        if (b[mid]! <= c) lo = mid;
        else hi = mid - 1;
      }
      return lo;
    };
    uniq.forEach((s, k) => {
      const tag = k.toString(36) + ".";
      for (let i = 0; i < s.r.length; i += 2) {
        const end = s.r[i + 1]! + 1;
        for (let j = index(s.r[i]!); j < nInt && b[j]! < end; j++) sig[j] += tag;
      }
    });
    const groups = new Map<string, number[]>();
    for (let j = 0; j < nInt; j++) {
      const g = groups.get(sig[j]!);
      if (g) g.push(b[j]!, b[j + 1]! - 1);
      else groups.set(sig[j]!, [b[j]!, b[j + 1]! - 1]);
    }
    // Groups hold disjoint elementary intervals in ascending order; adjacent ones are merged.
    out = [...groups.values()].map((r) => {
      const merged: number[] = [];
      for (let i = 0; i < r.length; i += 2) {
        const n = merged.length;
        if (n > 0 && r[i]! === merged[n - 1]! + 1) merged[n - 1] = r[i + 1]!;
        else merged.push(r[i]!, r[i + 1]!);
      }
      return { rep: representative({ id: -1, r: merged, key: "" }) };
    });
    // Deterministic order: by representative's preference rank, then code point.
    const rank = (c: number) => {
      const i = PREFERRED.indexOf(c);
      return i >= 0 ? i : PREFERRED.length + c;
    };
    out.sort((x, y) => rank(x.rep) - rank(y.rep));
  }
  if (MINTERM_CACHE.size >= MINTERM_CACHE_MAX) MINTERM_CACHE.clear();
  MINTERM_CACHE.set(key, out);
  return out;
}
