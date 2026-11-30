// Sigma string values: wildcard parsing exactly as pySigma's SigmaString does it, plus the
// value modifiers that transform strings (contains, startswith, endswith, windash, base64,
// base64offset, wide). Patterns compile to plain string operations where possible.
import { SigmaInvalid, SigmaUnsupported } from "./errors.ts";
import { base64Encode, utf8Encode } from "../util/encoding.ts";

export type PatPart =
  | { k: "lit"; s: string }
  | { k: "any" }
  | { k: "one" }
  | { k: "class"; chars: string };

export type Pattern = PatPart[];

/**
 * Parse a Sigma string: '*' and '?' are wildcards; a backslash escapes '*', '?' or a backslash;
 * any other backslash is literal, and a trailing backslash is literal (pySigma semantics).
 */
export function parseSigmaString(s: string): Pattern {
  const out: Pattern = [];
  let acc = "";
  let escaped = false;
  const flush = () => {
    if (acc !== "") {
      out.push({ k: "lit", s: acc });
      acc = "";
    }
  };
  for (const c of s) {
    if (escaped) {
      if (c === "*" || c === "?" || c === "\\") acc += c;
      else acc += "\\" + c;
      escaped = false;
    } else if (c === "\\") {
      escaped = true;
    } else if (c === "*") {
      flush();
      out.push({ k: "any" });
    } else if (c === "?") {
      flush();
      out.push({ k: "one" });
    } else {
      acc += c;
    }
  }
  if (escaped) acc += "\\";
  flush();
  return normalize(out);
}

/** Merge adjacent literals and collapse runs of '*'. */
export function normalize(p: Pattern): Pattern {
  const out: Pattern = [];
  for (const part of p) {
    const last = out[out.length - 1];
    if (part.k === "lit") {
      if (part.s === "") continue;
      if (last && last.k === "lit") {
        out[out.length - 1] = { k: "lit", s: last.s + part.s };
        continue;
      }
    }
    if (part.k === "any" && last && last.k === "any") continue;
    out.push(part);
  }
  return out;
}

export function isPlain(p: Pattern): boolean {
  return p.every((x) => x.k === "lit");
}

export function plainText(p: Pattern): string {
  return p.map((x) => (x.k === "lit" ? x.s : "")).join("");
}

export function modContains(p: Pattern): Pattern {
  const out = p.slice();
  if (out[0]?.k !== "any") out.unshift({ k: "any" });
  if (out[out.length - 1]?.k !== "any") out.push({ k: "any" });
  return normalize(out);
}

export function modStartswith(p: Pattern): Pattern {
  const out = p.slice();
  if (out[out.length - 1]?.k !== "any") out.push({ k: "any" });
  return normalize(out);
}

export function modEndswith(p: Pattern): Pattern {
  const out = p.slice();
  if (out[0]?.k !== "any") out.unshift({ k: "any" });
  return normalize(out);
}

/** The five characters Sigma's windash modifier treats as interchangeable flag prefixes. */
export const WINDASH_CHARS = "-/" + String.fromCharCode(0x2013, 0x2014, 0x2015);

const WORD = /[\p{L}\p{N}_]/u;
const isWordChar = (c: string | undefined) => c !== undefined && WORD.test(c);

/**
 * windash: a '-' or '/' that starts a word (pySigma regex \B[-/]\b, applied per literal part)
 * may be any of '-', '/', en dash, em dash or horizontal bar. Represented as a character class,
 * which is equivalent to pySigma's expansion into every combination.
 */
export function modWindash(p: Pattern): Pattern {
  const out: Pattern = [];
  for (const part of p) {
    if (part.k !== "lit") {
      out.push(part);
      continue;
    }
    const chars = [...part.s];
    let acc = "";
    for (let i = 0; i < chars.length; i++) {
      const c = chars[i]!;
      if ((c === "-" || c === "/") && !isWordChar(chars[i - 1]) && isWordChar(chars[i + 1])) {
        if (acc) out.push({ k: "lit", s: acc });
        acc = "";
        out.push({ k: "class", chars: WINDASH_CHARS });
      } else {
        acc += c;
      }
    }
    if (acc) out.push({ k: "lit", s: acc });
  }
  return normalize(out);
}

function requirePlain(p: Pattern, mod: string): string {
  if (!isPlain(p)) {
    throw new SigmaInvalid(`${mod}: base64 encoding of values with wildcards is not allowed`);
  }
  return plainText(p);
}

/** Bytes of a value: wide (UTF-16LE) values are carried as text with NULs interleaved, as pySigma does. */
function valueBytes(text: string): Uint8Array {
  return utf8Encode(text);
}

export function modBase64(p: Pattern): Pattern[] {
  return [[{ k: "lit", s: base64Encode(valueBytes(requirePlain(p, "base64"))) }]];
}

/** pySigma's SigmaBase64OffsetModifier: three alignments, trimmed so they match inside longer blobs. */
export function modBase64Offset(p: Pattern): Pattern[] {
  const text = requirePlain(p, "base64offset");
  const bytes = valueBytes(text);
  const len = [...text].length;
  const startOffsets = [0, 2, 3];
  const endOffsets = [null, -3, -2] as const;
  const out: Pattern[] = [];
  for (let i = 0; i < 3; i++) {
    const padded = new Uint8Array(i + bytes.length);
    padded.fill(0x20, 0, i);
    padded.set(bytes, i);
    const enc = base64Encode(padded);
    const end = endOffsets[(len + i) % 3]!;
    const s = enc.slice(startOffsets[i]!, end === null ? undefined : enc.length + end);
    out.push([{ k: "lit", s }]);
  }
  return out;
}

/** wide / utf16le: each ASCII character followed by NUL (pySigma's SigmaWideModifier). */
export function modWide(p: Pattern): Pattern {
  return p.map((part) => {
    if (part.k === "class") throw new SigmaUnsupported("wide+windash", "wide after windash is not supported");
    if (part.k !== "lit") return part;
    let s = "";
    for (const c of part.s) {
      if (c.charCodeAt(0) > 0x7f) throw new SigmaUnsupported("wide-non-ascii", "wide modifier on non-ASCII text is not supported");
      s += c + "\u0000";
    }
    return { k: "lit", s };
  });
}

const RX_SPECIAL = /[\\^$.*+?()[\]{}|/]/g;
export function escapeRegExp(s: string): string {
  return s.replace(RX_SPECIAL, "\\$&");
}

export type StrTest = (s: string) => boolean;

/** Compile a pattern into the cheapest equivalent test over an (already case-folded) string. */
export function compilePattern(p: Pattern, lowerCase: boolean): StrTest {
  const parts: Pattern = lowerCase
    ? p.map((x) => (x.k === "lit" ? { k: "lit", s: x.s.toLowerCase() } : x.k === "class" ? { k: "class", chars: x.chars.toLowerCase() } : x))
    : p;
  const n = parts.length;
  const lit = (i: number) => (parts[i] as { k: "lit"; s: string }).s;
  const isLit = (i: number) => parts[i]?.k === "lit";
  const isAny = (i: number) => parts[i]?.k === "any";
  if (n === 0) return (s) => s === "";
  if (n === 1 && isLit(0)) {
    const L = lit(0);
    return (s) => s === L;
  }
  if (n === 1 && isAny(0)) return () => true;
  if (n === 2 && isLit(0) && isAny(1)) {
    const L = lit(0);
    return (s) => s.startsWith(L);
  }
  if (n === 2 && isAny(0) && isLit(1)) {
    const L = lit(1);
    return (s) => s.endsWith(L);
  }
  if (n === 3 && isAny(0) && isLit(1) && isAny(2)) {
    const L = lit(1);
    return (s) => s.includes(L);
  }
  return compileGlob(parts);
}

// ------------------------------------------------------------------ linear-time glob matching
//
// A Sigma value with wildcards is a glob anchored at both ends: literal and single-character parts
// separated by '*'. It is matched without any regular expression, so attacker-controlled text can
// never trigger backtracking. Segments between stars have a fixed length, so the leftmost
// occurrence of each segment, taken in order, is a match whenever any match exists. Each segment is
// found with indexOf when it is all literal, or with the bit-parallel Shift-And algorithm (Baeza-Yates
// and Gonnet, 1992) when it holds '?' or a windash class: O(n * ceil(m / 31)) for text length n and
// segment length m, with no dependence on the text's content. '?' matches one code point, as the
// previous RegExp compilation (flag u) did.

/** One character position of a segment: a code point, any code point, or a set of code points. */
type GlobChar = { k: "cp"; cp: number } | { k: "one" } | { k: "set"; cps: ReadonlySet<number> };

interface GlobSegment {
  chars: GlobChar[];
  /** The segment as plain text when every position is a literal (fast path through indexOf). */
  literal: string | null;
  /** Shift-And tables when the segment has 1 to 31 positions. */
  cpMask: Map<number, number> | null;
  anyMask: number;
  setMasks: { cps: ReadonlySet<number>; bit: number }[];
}

type Text = string | Uint32Array;
const HAS_SURROGATE = /[\uD800-\uDFFF]/;
// One-entry cache: a ruleset tests the same (view-cached) field string against many patterns.
let lastString: string | null = null;
let lastText: Text = "";

function toText(s: string): Text {
  if (s === lastString) return lastText;
  const t: Text = HAS_SURROGATE.test(s) ? Uint32Array.from(s, (c) => c.codePointAt(0)!) : s;
  lastString = s;
  lastText = t;
  return t;
}
const textLen = (t: Text) => t.length;
const cpAt = (t: Text, i: number) => (typeof t === "string" ? t.charCodeAt(i) : t[i]!);

function makeSegment(chars: GlobChar[]): GlobSegment {
  const literal = chars.every((c) => c.k === "cp") ? String.fromCodePoint(...chars.map((c) => (c as { cp: number }).cp)) : null;
  const seg: GlobSegment = { chars, literal, cpMask: null, anyMask: 0, setMasks: [] };
  if (chars.length <= 31) {
    const cpMask = new Map<number, number>();
    chars.forEach((c, i) => {
      const bit = 1 << i;
      if (c.k === "cp") cpMask.set(c.cp, (cpMask.get(c.cp) ?? 0) | bit);
      else if (c.k === "one") seg.anyMask |= bit;
      else seg.setMasks.push({ cps: c.cps, bit });
    });
    seg.cpMask = cpMask;
  }
  return seg;
}

function charOk(g: GlobChar, cp: number): boolean {
  return g.k === "one" || (g.k === "cp" ? g.cp === cp : g.cps.has(cp));
}

function segmentAt(seg: GlobSegment, t: Text, pos: number): boolean {
  const m = seg.chars.length;
  if (pos < 0 || pos + m > textLen(t)) return false;
  for (let k = 0; k < m; k++) if (!charOk(seg.chars[k]!, cpAt(t, pos + k))) return false;
  return true;
}

/** Leftmost start of seg within t[from, to), or -1. */
function segmentFind(seg: GlobSegment, t: Text, from: number, to: number): number {
  const m = seg.chars.length;
  if (to - from < m) return -1;
  if (seg.literal !== null && typeof t === "string") {
    const p = t.indexOf(seg.literal, from);
    return p >= 0 && p + m <= to ? p : -1;
  }
  if (seg.cpMask) {
    const accept = 1 << (m - 1);
    let d = 0;
    for (let i = from; i < to; i++) {
      const cp = cpAt(t, i);
      let mask = (seg.cpMask.get(cp) ?? 0) | seg.anyMask;
      for (const s of seg.setMasks) if (s.cps.has(cp)) mask |= s.bit;
      d = ((d << 1) | 1) & mask;
      if (d & accept) return i - m + 1;
    }
    return -1;
  }
  // Longer than 31 positions: check each start (O(n * m), still independent of backtracking).
  for (let p = from; p + m <= to; p++) if (segmentAt(seg, t, p)) return p;
  return -1;
}

function compileGlob(parts: Pattern): StrTest {
  const segs: GlobSegment[] = [];
  let cur: GlobChar[] = [];
  const leadingAny = parts[0]?.k === "any";
  const trailingAny = parts[parts.length - 1]?.k === "any";
  for (const part of parts) {
    if (part.k === "any") {
      if (cur.length > 0) segs.push(makeSegment(cur));
      cur = [];
    } else if (part.k === "lit") {
      for (const ch of part.s) cur.push({ k: "cp", cp: ch.codePointAt(0)! });
    } else if (part.k === "one") {
      cur.push({ k: "one" });
    } else {
      cur.push({ k: "set", cps: new Set([...part.chars].map((c) => c.codePointAt(0)!)) });
    }
  }
  if (cur.length > 0) segs.push(makeSegment(cur));
  return (s) => {
    const t = toText(s);
    const n = textLen(t);
    if (segs.length === 0) return leadingAny || n === 0;
    if (!leadingAny && !trailingAny && segs.length === 1) return n === segs[0]!.chars.length && segmentAt(segs[0]!, t, 0);
    let start = 0;
    let end = n;
    let first = 0;
    let last = segs.length;
    if (!leadingAny) {
      const s0 = segs[0]!;
      if (!segmentAt(s0, t, 0)) return false;
      start = s0.chars.length;
      first = 1;
    }
    if (!trailingAny) {
      const sl = segs[segs.length - 1]!;
      if (sl.chars.length > end - start || !segmentAt(sl, t, end - sl.chars.length)) return false;
      end -= sl.chars.length;
      last -= 1;
    }
    for (let k = first; k < last; k++) {
      const p = segmentFind(segs[k]!, t, start, end);
      if (p < 0) return false;
      start = p + segs[k]!.chars.length;
    }
    return true;
  };
}

/** Encode a literal string as a Sigma value (escape wildcards and backslashes that need it). */
export function encodeSigmaLiteral(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "*" || c === "?") out += "\\" + c;
    else if (c === "\\") {
      const next = s[i + 1];
      out += next === "*" || next === "?" || next === "\\" ? "\\\\" : "\\";
    } else out += c;
  }
  return out;
}

/**
 * Any of many literal needles, found in one pass over long text: needles are bucketed by their
 * first two code units, so each position costs one map lookup instead of one scan per needle.
 * Short text keeps the native per-needle search, which is faster there. Linear in the text.
 */
export function compileMultiContains(needles: readonly string[], lowerCase: boolean): StrTest {
  const ns = lowerCase ? needles.map((n) => n.toLowerCase()) : needles.slice();
  if (ns.some((n) => n.length === 0)) return () => true;
  const single = new Set<number>();
  const byKey = new Map<number, string[]>();
  for (const n of ns) {
    if (n.length === 1) {
      single.add(n.charCodeAt(0));
      continue;
    }
    const k = n.charCodeAt(0) * 65536 + n.charCodeAt(1);
    const list = byKey.get(k);
    if (list) list.push(n);
    else byKey.set(k, [n]);
  }
  const LONG = 2048;
  return (s) => {
    if (s.length < LONG) {
      for (const n of ns) if (s.includes(n)) return true;
      return false;
    }
    const L = s.length;
    for (let i = 0; i < L; i++) {
      const c = s.charCodeAt(i);
      if (single.has(c)) return true;
      if (i + 1 < L) {
        const list = byKey.get(c * 65536 + s.charCodeAt(i + 1));
        if (list) for (const n of list) if (s.startsWith(n, i)) return true;
      }
    }
    return false;
  };
}
