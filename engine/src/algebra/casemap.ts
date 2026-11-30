// The two case foldings the engine uses, as data the automata can apply exactly.
//
// 1. Sigma string values without |cased compare String.prototype.toLowerCase() of the field with
//    the lowercased value (compile.ts, view.ts). The table here is read from the running
//    toLowerCase itself, once, over every code point, so it is the same Unicode version and the
//    same special casing the matcher uses. toLowerCase is a per-character map except for one
//    context rule, Final_Sigma (U+03A3 lowers to U+03C2 at the end of a word and to U+03C3
//    elsewhere). The automata treat U+03A3 per character and refuse (AlgebraUndecided) any value
//    that tells U+03C2 from U+03C3, the only case where the context could change an answer.
//    test/algebra.test.ts checks the per-character model against toLowerCase on random text.
//
// 2. The re modifier with flag i uses Python's case equivalences (linre.ts); pyClosure() widens a
//    regex set by exactly the rule LinearRegex.member() applies.
import { PY_CASE_CLASSES } from "../sigma/pyunicode.ts";
import { pyCaseEquivalents } from "../sigma/linre.ts";
import { type CharSet, MAX_CP, charSet, complement, has, intersect, union, fromCodePoints } from "./charset.ts";

export const CAPITAL_SIGMA = 0x3a3;
export const SMALL_SIGMA = 0x3c3;
export const FINAL_SIGMA = 0x3c2;

interface LowerTable {
  /** Code points whose lowercase is one other code point. */
  one: Map<number, number>;
  /** Code points whose lowercase is several code points (U+0130 in current Unicode). */
  many: Map<number, number[]>;
  /** Every code point toLowerCase changes. */
  changed: CharSet;
  /** Code points with a multi-character lowercase, each its own class for the automata. */
  multi: CharSet;
}

let TABLE: LowerTable | null = null;

function table(): LowerTable {
  if (TABLE) return TABLE;
  const one = new Map<number, number>();
  const many = new Map<number, number[]>();
  for (let c = 0; c <= MAX_CP; c++) {
    if (c === 0xd800) c = 0xe000; // a lone surrogate lowercases to itself
    const s = String.fromCodePoint(c);
    const l = s.toLowerCase();
    if (l === s) continue;
    const cps = Array.from(l, (x) => x.codePointAt(0)!);
    if (cps.length === 1) one.set(c, cps[0]!);
    else many.set(c, cps);
  }
  TABLE = {
    one,
    many,
    changed: fromCodePoints([...one.keys(), ...many.keys()]),
    multi: fromCodePoints(many.keys()),
  };
  return TABLE;
}

/** toLowerCase of one code point, as code points (U+03A3 gives U+03C3, its form outside Final_Sigma). */
export function lowerCodePoints(c: number): readonly number[] {
  const t = table();
  const o = t.one.get(c);
  if (o !== undefined) return [o];
  return t.many.get(c) ?? [c];
}

/** Code points whose lowercase is more than one code point. */
export function multiLowerSet(): CharSet {
  return table().multi;
}

let SINGLETONS: CharSet[] | null = null;
/** Each multi-character-lowercase code point as its own set, so each gets its own class. */
export function multiLowerSingletons(): readonly CharSet[] {
  if (!SINGLETONS) SINGLETONS = [...table().many.keys()].map((c) => charSet([c, c]));
  return SINGLETONS;
}

const INV_CACHE = new Map<number, CharSet>();

/**
 * Preimage of a set of lowercase characters: every code point whose lowercase is exactly one
 * code point and that code point is in p. Code points with multi-character lowercase are never
 * included (an automaton steps them through each character of their lowercase instead).
 */
export function lowerPreimage(p: CharSet): CharSet {
  const hit = INV_CACHE.get(p.id);
  if (hit) return hit;
  const t = table();
  const kept = intersect(p, complement(t.changed));
  const extra: number[] = [];
  for (const [c, l] of t.one) if (has(p, l)) extra.push(c, c);
  const out = union(kept, charSet(extra));
  INV_CACHE.set(p.id, out);
  return out;
}

// ------------------------------------------------------------------ Python re flag i

let PY_KEYS: number[] | null = null;
function pyKeys(): number[] {
  if (PY_KEYS) return PY_KEYS;
  const keys = new Set<number>();
  for (const g of PY_CASE_CLASSES.split(";")) for (const m of g.split(",")) if (m !== "") keys.add(parseInt(m, 16));
  PY_KEYS = [...keys].sort((a, b) => a - b);
  return PY_KEYS;
}

/**
 * The code points LinearRegex.member() counts as in a set under flag i: the set itself, plus every
 * code point one of whose Python case equivalents (other than itself) is in the set.
 */
export function pyClosure(s: CharSet): CharSet {
  const extra: number[] = [];
  for (const c of pyKeys()) {
    if (has(s, c)) continue;
    const eq = pyCaseEquivalents(c);
    if (!eq) continue;
    for (const m of eq) {
      if (m !== c && has(s, m)) {
        extra.push(c, c);
        break;
      }
    }
  }
  return extra.length === 0 ? s : union(s, charSet(extra));
}
