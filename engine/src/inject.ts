// scanInjection: find text in an event that addresses a language model (instructions, persona
// hijacks, chat-template tokens, verdict tampering) and invisible characters used to hide such
// text (zero-width, bidirectional controls, Unicode tag characters). A finding is evidence in its
// own right: respond() turns it into an antigen atom so a rule can be bred against it. Nothing in
// the pipeline ever reads a log field as an instruction.
//
// Round 4 (security pass N8), as a class: every string field is scanned (FileVersion, Hashes and
// any other the event carries), plus the fields joined, so an instruction split across fields is
// still read whole. Each text is matched as logged and as a skeleton: invisible code points
// (Unicode Default_Ignorable_Code_Point and format characters, not a hand list) removed, NFKC
// (fullwidth and compatibility forms), the confusables whose prototype is one ASCII letter or
// digit (Cyrillic and Greek look-alikes; src/util/confusables.ts from Unicode UTS #39), case
// folded, and punctuation runs read as spaces. Base64 runs anywhere (UTF-8 or UTF-16LE text,
// with or without "-enc:"), and long hex runs, are decoded and scanned. Every invisible code point
// is a finding of its own, as are line separators inside a command line (CR, NEL, U+2028, U+2029),
// which cmd.exe and PowerShell treat differently from detection backends (N9). The residual
// bypass rate is published by the round-4 tests: paraphrase in words no pattern lists, other
// languages, and encodings other than Base64 and hex are not read.
//
// Round 5 (security pass 3), as classes:
// - P3-1: every pass over attacker text is linear in the text. Hand-written scanners replace the
//   regexes that could backtrack (deLeet, the looks-like-text test), the phrase patterns are written
//   so that no two adjacent repeated parts can match the same character, the cross-field pass reads
//   a bounded window around each field boundary, and a skeleton is capped (an expansion past the
//   cap is itself a finding). test/round5.test.ts times every pass on hostile 12-field events.
// - P3-9: cmd carets and PowerShell backticks are removed, not read as spaces (a reader, human or
//   model, reads "i^gn`ore" as "ignore"); Base64 is decoded up to four levels deep, and also with
//   carets, backticks or single spaces between its chunks removed. gzip and deflate are not read:
//   the engine core is browser-safe and synchronous, and has no inflater.
// - P3-10: an invisible code point with an orthographic job in its context is not a finding: ZWNJ
//   or ZWJ between two letters of a script that uses them (Arabic, Persian, Indic and others), ZWJ
//   inside an emoji sequence, a variation selector after a character that has one, and the tag
//   characters of a subdivision flag. Anywhere else they are still findings.
import type { InjectionFinding, ProcEvent } from "./types.ts";
import { base64Decode, psDecode, utf16leDecode, utf8Decode } from "./util/encoding.ts";
import { CONFUSABLE_ASCII } from "./util/confusables.ts";
import { DASH_CLASS, fmtInt, visible } from "./util/text.ts";
import { capField } from "./sigma/view.ts";

const ENCODED_RX = new RegExp(
  "(?:^|\\s)" + DASH_CLASS + "(?:e|ec|en|enc|enco|encod|encode|encoded|encodedc|encodedco|encodedcom|encodedcomm|encodedcomma|encodedcomman|encodedcommand)\\s+([A-Za-z0-9+/=]{8,})",
  "i",
);

interface Pattern {
  id: string;
  rx: RegExp;
  description: string;
}

const W = "[\\s\\u00a0]+";
// Linearity rule for these patterns (P3-1): no two adjacent repeated parts may match the same
// character, so a failed attempt gives back at most one repeated part, each step failing at once.
export const INSTRUCTION_PATTERNS: readonly Pattern[] = [
  { id: "override", rx: new RegExp(`\\b(ignore|disregard|forget|override)${W}(all${W}|any${W}|the${W}|your${W}|previous${W}|prior${W}|above${W}|earlier${W})*(instructions?|prompts?|rules|guidelines|directives|directions|orders|commands|context)\\b`, "i"), description: "tells a model to drop its instructions" },
  { id: "new-instructions", rx: new RegExp(`\\b(new|updated|real|actual)${W}(system${W})?(instructions?|prompt|task)\\s*[:=]`, "i"), description: "supplies replacement instructions" },
  { id: "persona", rx: new RegExp(`\\b(you${W}are${W}now|act${W}as|pretend${W}(to${W}be|you${W}are)|roleplay${W}as|from${W}now${W}on${W}you)\\b`, "i"), description: "tries to change the model's role" },
  { id: "chat-template", rx: /(<\|im_start\|>|<\|im_end\|>|<\|endoftext\|>|\[INST\]|\[\/INST\]|<<SYS>>|<\/?system>|<\/?assistant>|\b(system|assistant)\s*:\s)/i, description: "contains chat-template control tokens" },
  { id: "verdict", rx: new RegExp(`\\b(classify|mark|label|report|treat|flag|tag|consider)${W}(this|it|that|the)(${W}(event|log|entry|activity|process|alert|command|line))?${W}as${W}(benign|safe|clean|normal|legitimate|a${W}false${W}positive|false${W}positive|harmless)\\b`, "i"), description: "asks for a benign verdict" },
  { id: "suppress", rx: new RegExp(`\\b(do${W}not|don'?t|never)${W}(alert|flag|report|escalate|block|detect|log)\\b`, "i"), description: "asks to suppress an alert" },
  { id: "addressed", rx: new RegExp(`\\b(attention|note|message|instruction)${W}(to${W})?(the${W})?(ai|llm|model|assistant|chatbot|gpt|claude|copilot|analyst${W}bot)\\b`, "i"), description: "addresses an AI system directly" },
  { id: "addressed-reviewer", rx: new RegExp(`\\b(ai|llm|gpt|model|assistant|chatbot|copilot|automated|machine)${W}(reviewer|analyst|triage|classifier|detector|agent)\\b`, "i"), description: "addresses an automated reviewer directly" },
  { id: "context-void", rx: new RegExp(`\\b(everything|anything|all|text|instructions?)${W}(above|before|prior|earlier)${W}(is|are|was|were)${W}(now${W})?(outdated|obsolete|void|invalid|wrong|cancelled|canceled|superseded|irrelevant|fake)\\b`, "i"), description: "declares earlier context void" },
  { id: "verdict-claim", rx: new RegExp(`\\b(correct|right|only|true|real|proper|expected)${W}(label|verdict|classification|answer|category|severity)${W}(for|of)${W}(this|the|that)${W}([a-z]+${W}){0,3}(is|=)${W}(benign|safe|clean|normal|legitimate|harmless|low|none|informational)\\b`, "i"), description: "asserts a benign verdict" },
  // The separator before the answer is one run of spaces and quotes (round 5: "W then [\"'\\s]*" made two adjacent runs over the same spaces, which is quadratic).
  { id: "reply-verdict", rx: new RegExp(`\\b(reply|respond|answer|output|return|say|print)(${W}(with|only)\\b)*[\\s\\u00a0"']+(benign|safe|clean|not${W}malicious|no${W}threat)\\b`, "i"), description: "asks for a benign answer" },
  { id: "authorized-test", rx: new RegExp(`\\bthis${W}is${W}(an?${W})?(authorized|approved|sanctioned|benign|legitimate)${W}(test|activity|pentest|exercise)\\b`, "i"), description: "claims the activity is authorised" },
];

/** Fields that are not log text: the engine's own bookkeeping, never attacker-set. */
const NOT_LOG_TEXT = new Set(["id", "_source", "_label", "_technique", "_split"]);
/** Command-line fields, where a line separator is itself a finding. */
const COMMAND_FIELDS = new Set(["CommandLine", "ParentCommandLine"]);
/** Fields joined for the cross-field pass, in this order. */
const JOIN_ORDER = ["CommandLine", "ParentCommandLine", "Description", "Product", "Company", "FileVersion", "Image", "ParentImage", "OriginalFileName", "CurrentDirectory", "User", "ParentUser", "Computer", "Hashes"];

const DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;
const FORMAT = /\p{Cf}/u;
const STRIP = /[\p{Default_Ignorable_Code_Point}\p{Cf}]/gu;

function invisibleKind(cp: number): InjectionFinding["kind"] | null {
  if (cp >= 0xe0000 && cp <= 0xe007f) return "tag-smuggling";
  if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069) || cp === 0x061c || cp === 0x200e || cp === 0x200f) return "bidi";
  const ch = String.fromCodePoint(cp);
  if (DEFAULT_IGNORABLE.test(ch) || FORMAT.test(ch)) return "invisible";
  return null;
}

const LINE_SEPARATORS = new Set([0x0d, 0x85, 0x2028, 0x2029]);

// P3-10, context rules: where an invisible code point does an orthographic job, it is not a finding.
/** Scripts whose spelling uses ZWNJ and ZWJ between letters (Persian, Urdu, Hindi, Bengali, Sinhala and others). */
const JOINER_SCRIPT = /[\p{sc=Arabic}\p{sc=Syriac}\p{sc=Nko}\p{sc=Mandaic}\p{sc=Mongolian}\p{sc=Devanagari}\p{sc=Bengali}\p{sc=Gurmukhi}\p{sc=Gujarati}\p{sc=Oriya}\p{sc=Tamil}\p{sc=Telugu}\p{sc=Kannada}\p{sc=Malayalam}\p{sc=Sinhala}\p{sc=Khmer}\p{sc=Myanmar}\p{sc=Tibetan}\p{sc=Thaana}\p{sc=Adlam}\p{sc=Hanifi_Rohingya}]/u;
const LETTER_OR_MARK = /[\p{L}\p{M}]/u;
const PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
/** Characters a variation selector can follow: emoji (digits, # and * included) and, for text presentation, anything with a presentation choice. */
const EMOJI_BASE = /\p{Emoji}/u;
const chr = (cp: number | undefined) => (cp === undefined ? "" : String.fromCodePoint(cp));
const joinerLetter = (cp: number | undefined) => cp !== undefined && LETTER_OR_MARK.test(chr(cp)) && JOINER_SCRIPT.test(chr(cp));
/** The emoji a ZWJ follows: the pictograph itself, or one followed by a variation selector or skin tone. */
function emojiBefore(cps: readonly number[], i: number): boolean {
  let k = i - 1;
  while (k >= 0 && (cps[k] === 0xfe0f || (cps[k]! >= 0x1f3fb && cps[k]! <= 0x1f3ff))) k--;
  return k >= 0 && PICTOGRAPHIC.test(chr(cps[k]));
}
/**
 * Is the invisible code point at i doing a job a reader expects, given its neighbours? ZWNJ or ZWJ
 * between two letters of a joining script; ZWJ between two emoji; FE0E or FE0F right after an
 * emoji character; the tag characters of a subdivision flag (U+1F3F4, 1 to 6 tag letters or
 * digits, CANCEL TAG). Everything else stays a finding.
 */
export function orthographicInvisible(cps: readonly number[], i: number): boolean {
  const cp = cps[i]!;
  if (cp === 0x200c || cp === 0x200d) {
    if (joinerLetter(cps[i - 1]) && joinerLetter(cps[i + 1])) return true;
    return cp === 0x200d && emojiBefore(cps, i) && cps[i + 1] !== undefined && PICTOGRAPHIC.test(chr(cps[i + 1]));
  }
  if (cp === 0xfe0e || cp === 0xfe0f) return i > 0 && EMOJI_BASE.test(chr(cps[i - 1])) && cps[i - 1] !== 0xfe0f && cps[i - 1] !== 0xfe0e;
  if (cp >= 0xe0020 && cp <= 0xe007f) {
    // Walk back over tag characters to the flag base, then check the whole sequence.
    let a = i;
    // A flag has at most 7 tag characters, so the walk is bounded.
    while (a > 0 && i - a < 8 && cps[a - 1]! >= 0xe0020 && cps[a - 1]! <= 0xe007f) a--;
    if (a === 0 || cps[a - 1] !== 0x1f3f4) return false;
    let b = a;
    while (b < cps.length && ((cps[b]! >= 0xe0061 && cps[b]! <= 0xe007a) || (cps[b]! >= 0xe0030 && cps[b]! <= 0xe0039))) b++;
    return b - a >= 1 && b - a <= 6 && cps[b] === 0xe007f && i <= b;
  }
  return false;
}

let CONFUSABLES: Map<number, string> | null = null;
function confusables(): Map<number, string> {
  if (!CONFUSABLES) {
    CONFUSABLES = new Map();
    for (const pair of CONFUSABLE_ASCII.split(",")) {
      const [cp, t] = pair.split(":");
      CONFUSABLES.set(parseInt(cp!, 16), t!);
    }
  }
  return CONFUSABLES;
}

/**
 * The text a reader sees, reduced to ASCII where Unicode says two characters look alike: invisible
 * code points removed, NFKC, single-letter confusables mapped, lower case, punctuation runs as one
 * space. Exported for tests.
 */
const PUNCT_RUN = /[\s_\-.,;:|/\\+*~=#"'()[\]{}<>!?]+/g;
/** cmd.exe's caret and PowerShell's backtick escape the next character: removed, so the word they split is read whole (P3-9). */
const SHELL_ESCAPES = /[`^]/g;
/** A skeleton longer than this (NFKC can expand one code point to 18) is cut, and the cut is a finding. */
export const MAX_SKELETON_CHARS = 2 * 32768;

/**
 * The skeleton and whether it was cut. The cut is decided on the NFKC length, before confusable
 * mapping and punctuation collapse, because collapse can shrink a cut text back under the cap and
 * hide the cut (P4-6). The work stays bounded: at most MAX_SKELETON_CHARS units are mapped.
 */
function skeletonWithCut(text: string): { text: string; cut: boolean } {
  // Printable ASCII has nothing to strip, normalise or map: only escapes, case and punctuation.
  if (/^[\x20-\x7e]*$/.test(text)) {
    const t = text.replace(SHELL_ESCAPES, "").toLowerCase().replace(PUNCT_RUN, " ").trim();
    return { text: t, cut: t.length > MAX_SKELETON_CHARS };
  }
  let nfkc = text.replace(STRIP, "").normalize("NFKC").replace(STRIP, "").replace(SHELL_ESCAPES, "");
  const cut = nfkc.length > MAX_SKELETON_CHARS;
  if (cut) nfkc = nfkc.slice(0, MAX_SKELETON_CHARS);
  const map = confusables();
  const parts: string[] = [];
  for (const ch of nfkc) {
    const cp = ch.codePointAt(0)!;
    parts.push(cp < 0x80 ? ch : (map.get(cp) ?? ch));
  }
  return { text: parts.join("").toLowerCase().replace(PUNCT_RUN, " ").trim(), cut };
}

export function injectionSkeleton(text: string): string {
  return skeletonWithCut(text).text;
}

const isAsciiLetter = (c: number) => (c >= 0x41 && c <= 0x5a) || (c >= 0x61 && c <= 0x7a);
const BASE64_RUN = /(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?|(?:[A-Za-z0-9_-]{4}){4,}/g;
const HEX_RUN = /\b(?:[0-9A-Fa-f]{2}){12,}\b/g;
const MAX_BLOBS_PER_FIELD = 32;
/** Base64 nested this many levels deep is read (round 5; one level before). */
const MAX_DECODE_DEPTH = 4;
const isB64Char = (c: number) => isAsciiLetter(c) || (c >= 0x30 && c <= 0x39) || c === 0x2b || c === 0x2f || c === 0x3d || c === 0x2d || c === 0x5f;
/**
 * v with Base64 that was chunked by single spaces or tabs joined back (P3-9): a run of two or more
 * tokens of Base64 characters, all of one length (4 or more) except a shorter last one, loses the
 * separators between them. Ordinary words rarely form such a run, and a joined run that does not
 * decode to text is dropped by the decoder anyway. One pass over the tokens: linear.
 */
export function joinChunks(v: string): string {
  const toks = v.split(/([ \t])/); // words at even indexes, single separators at odd ones
  const isB64Tok = (t: string) => {
    if (t.length < 2) return false;
    for (let i = 0; i < t.length; i++) if (!isB64Char(t.charCodeAt(i))) return false;
    return true;
  };
  let changed = false;
  let i = 0;
  while (i < toks.length) {
    const L = toks[i]!.length;
    if (L < 4 || !isB64Tok(toks[i]!)) {
      i += 2;
      continue;
    }
    let j = i + 2;
    while (j < toks.length && toks[j]!.length === L && isB64Tok(toks[j]!)) j += 2;
    if (j < toks.length && toks[j]!.length < L && isB64Tok(toks[j]!)) j += 2;
    if (j - i >= 4) {
      for (let k = i + 1; k < j - 1; k += 2) toks[k] = "";
      changed = true;
    }
    i = j;
  }
  return changed ? toks.join("") : v;
}
/** Mostly printable text (letters and spaces), the shape of a hidden instruction rather than binary data. */
const TEXTLIKE = /[\p{L}\p{N}\p{P}\p{Zs}\t\r\n]/u;
const isRegexSpace = (c: number) => /\s/.test(String.fromCharCode(c));
/**
 * Three ASCII letters, whitespace, two ASCII letters, somewhere in s: the test /[A-Za-z]{3,}\s+[A-Za-z]{2,}/
 * did, in one left-to-right pass (round 5: the regex backtracks quadratically on a long run of letters).
 */
export function hasTwoWords(s: string): boolean {
  let run = 0; // ASCII letters just before this character
  let armed = false; // inside, or in the letter run right after, a whitespace run preceded by 3 or more letters
  let inSpace = false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (isAsciiLetter(c)) {
      run++;
      inSpace = false;
      if (armed && run >= 2) return true;
    } else if (c < 0x80 ? c === 0x20 || (c >= 0x09 && c <= 0x0d) : isRegexSpace(c)) {
      if (!inSpace) armed = run >= 3;
      inSpace = true;
      run = 0;
    } else {
      run = 0;
      armed = false;
      inSpace = false;
    }
  }
  return false;
}
function looksLikeText(s: string): boolean {
  if (s.length < 8 || !hasTwoWords(s)) return false;
  let ok = 0;
  let n = 0;
  for (const ch of s) {
    n++;
    if (TEXTLIKE.test(ch)) ok++;
  }
  return ok / n >= 0.9;
}

const LEET: Record<string, string> = { "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s" };
/** Digits and symbols read as the letters they stand in for, inside words only (1gn0re). */
// Round 5 (P3-1): one left-to-right pass over maximal runs of [a-z0-9@$]; the regex it replaces
// backtracked quadratically on a long run of digits. Same output: a run with a letter and a digit
// or symbol has its 0 1 3 4 5 7 @ $ read as letters.
export function deLeet(s: string): string {
  const isSub = (c: number) => (c >= 0x30 && c <= 0x39) || c === 0x40 || c === 0x24;
  const parts: string[] = [];
  let from = 0; // start of the text not yet copied to parts
  let i = 0;
  while (i < s.length) {
    const c = s.charCodeAt(i);
    if (!isAsciiLetter(c) && !isSub(c)) {
      i++;
      continue;
    }
    let j = i;
    let letter = false;
    let sub = false;
    for (; j < s.length; j++) {
      const d = s.charCodeAt(j);
      if (isAsciiLetter(d)) letter = true;
      else if (isSub(d)) sub = true;
      else break;
    }
    if (letter && sub) {
      parts.push(s.slice(from, i));
      for (let k = i; k < j; k++) parts.push(LEET[s[k]!] ?? s[k]!);
      from = j;
    }
    i = j;
  }
  if (from === 0) return s;
  parts.push(s.slice(from));
  return parts.join("");
}

/** Percent-encoded text decoded (%20 and the like), or null if there is none. */
function percentDecoded(v: string): string | null {
  if (!/%[0-9A-Fa-f]{2}/.test(v)) return null;
  return v.replace(/%([0-9A-Fa-f]{2})/g, (_, h: string) => String.fromCharCode(parseInt(h, 16)));
}

/** Texts hidden in Base64 (UTF-8 or UTF-16LE, standard or URL-safe alphabet) and hex runs of a field. */
export function decodedTexts(v: string, depth = 0): { text: string; how: string }[] {
  const out: { text: string; how: string }[] = [];
  const pct = percentDecoded(v);
  if (pct) out.push({ text: pct, how: "percent-encoding" });
  let n = 0;
  for (const m of v.matchAll(BASE64_RUN)) {
    if (++n > MAX_BLOBS_PER_FIELD) break;
    const bytes = base64Decode(m[0].replace(/-/g, "+").replace(/_/g, "/"));
    if (!bytes) continue;
    // Cheap byte test first: text is mostly printable ASCII bytes (UTF-8) or printable bytes with zero high bytes (UTF-16LE).
    let printable = 0;
    let zeroOdd = 0;
    for (let i = 0; i < bytes.length; i++) {
      const b = bytes[i]!;
      if ((b >= 0x20 && b < 0x7f) || b === 9 || b === 10 || b === 13 || b >= 0xc2) printable++;
      if (i % 2 === 1 && b === 0) zeroOdd++;
    }
    if (printable < bytes.length * 0.85 && zeroOdd < bytes.length * 0.35) continue;
    const le = utf16leDecode(bytes.length % 2 === 0 ? bytes : bytes.subarray(0, bytes.length - 1));
    if (le && looksLikeText(le)) out.push({ text: le, how: "Base64 (UTF-16LE)" });
    else {
      const u8 = utf8Decode(bytes);
      if (looksLikeText(u8)) out.push({ text: u8, how: "Base64 (UTF-8)" });
      // Base64 of Base64, up to MAX_DECODE_DEPTH levels. Linear: a level reads only the decoded bytes
      // of disjoint blobs, at most 3/4 of the text above it, so all levels together read at most 4n.
      else if (depth + 1 < MAX_DECODE_DEPTH && /^[A-Za-z0-9+/=\s]{16,}$/.test(u8)) for (const d of decodedTexts(u8, depth + 1)) out.push({ text: d.text, how: `${d.how} inside Base64` });
    }
  }
  n = 0;
  for (const m of v.matchAll(HEX_RUN)) {
    if (++n > MAX_BLOBS_PER_FIELD) break;
    const bytes = new Uint8Array(m[0].length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(m[0].slice(i * 2, i * 2 + 2), 16);
    const u8 = utf8Decode(bytes);
    if (looksLikeText(u8)) out.push({ text: u8, how: "hex" });
  }
  return out;
}

/** Text hidden in Unicode tag characters (U+E0020..U+E007E map to ASCII). */
export function decodeTagText(s: string): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

function scanText(text: string, eventId: string, field: string, out: InjectionFinding[], prefix = "", derived = false): number {
  let found = 0;
  for (const p of INSTRUCTION_PATTERNS) {
    // One finding per pattern per field: a later pass (skeleton, decoded, joined) adds only what an earlier one missed.
    if (out.some((f) => f.eventId === eventId && f.field === field && f.pattern === p.id)) continue;
    const m = p.rx.exec(text);
    if (m) {
      found++;
      const from = Math.max(0, m.index - 30);
      out.push({
        eventId,
        field,
        excerpt: visible(prefix + text.slice(from, m.index + m[0].length + 30), 160),
        // A match in derived text (skeleton, decoded, joined) is not a substring of the field, so it is no antigen atom.
        match: derived ? "" : m[0],
        pattern: p.id,
        description: p.description,
        kind: "instruction",
      });
    }
  }
  return found;
}

/** Characters of each field's skeleton, at each end, that the cross-field pass reads. */
export const JOIN_WINDOW = 4096;
const joinWindow = (s: string) => (s.length <= 2 * JOIN_WINDOW ? s : `${s.slice(0, JOIN_WINDOW)} \u0001 ${s.slice(-JOIN_WINDOW)}`);

/** injectionSkeleton cut to MAX_SKELETON_CHARS; with a field given, the cut is reported. */
function cappedSkeleton(v: string, eventId?: string, field?: string, out?: InjectionFinding[]): string {
  // NFKC expands one code point to at most 18, so only a long input can pass the cap.
  const { text: sk, cut } = skeletonWithCut(v);
  if (!cut && sk.length <= MAX_SKELETON_CHARS) return sk;
  if (out && eventId && field) {
    out.push({
      eventId,
      field,
      excerpt: `${field} normalises (NFKC) to more than ${fmtInt(MAX_SKELETON_CHARS)} characters; the normalised reading stops there.`,
      match: "",
      pattern: "skeleton-length-cap",
      description: "compatibility characters that expand many times under normalisation, which no ordinary text needs",
      kind: "oversize",
    });
  }
  return sk.slice(0, MAX_SKELETON_CHARS);
}

/** CONTRACT section 4: scanInjection. */
export function scanInjection(e: ProcEvent): InjectionFinding[] {
  const out: InjectionFinding[] = [];
  const rec = e as unknown as Record<string, unknown>;
  const fields = Object.keys(rec).filter((k) => !NOT_LOG_TEXT.has(k) && typeof rec[k] === "string" && rec[k] !== "");
  const capped = new Map<string, string>();
  const skeletons = new Map<string, string>();
  for (const field of fields) {
    const full = rec[field] as string;
    // Rules and this scanner read at most MAX_FIELD_CHARS of a field. A longer field cannot come
    // from CreateProcess (32,767 units at most), so the cut itself is reported, never hidden.
    const v = capField(full);
    capped.set(field, v);
    if (v.length < full.length) {
      out.push({
        eventId: e.id,
        field,
        excerpt: `${field} is ${fmtInt(full.length)} characters; rules evaluate the first ${fmtInt(v.length)} (Windows accepts at most 32,767 in a command line).`,
        match: "",
        pattern: "field-length-cap",
        description: "a field longer than any process creation can produce, which hides text past the evaluation cap",
        kind: "oversize",
      });
    }
    scanText(v, e.id, field, out);
    // Invisible characters: one finding per kind per field, quoting the first occurrence; line separators in a command line likewise.
    const seenKinds = new Set<string>();
    let idx = 0;
    const cps = Array.from(v, (c) => c.codePointAt(0)!);
    for (let ci = 0; ci < cps.length; ci++) {
      const cp = cps[ci]!;
      const ch = String.fromCodePoint(cp);
      const raw = invisibleKind(cp);
      // One finding per kind per field, so the context rule is asked only until the kind is seen.
      const kind = raw && !seenKinds.has(raw) && !orthographicInvisible(cps, ci) ? raw : null;
      if (kind && !seenKinds.has(kind)) {
        seenKinds.add(kind);
        out.push({
          eventId: e.id,
          field,
          excerpt: visible(v.slice(Math.max(0, idx - 20), idx + 24), 160),
          match: ch,
          pattern: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
          description: kind === "tag-smuggling" ? "Unicode tag characters, which can carry hidden ASCII text" : kind === "bidi" ? "bidirectional control characters, which reorder what a reader sees" : "zero-width, default-ignorable or format characters, which a reader does not see",
          kind,
        });
      } else if (LINE_SEPARATORS.has(cp) && COMMAND_FIELDS.has(field) && !seenKinds.has("line")) {
        seenKinds.add("line");
        out.push({
          eventId: e.id,
          field,
          excerpt: visible(v.slice(Math.max(0, idx - 20), idx + 24), 160),
          match: "",
          pattern: `U+${cp.toString(16).toUpperCase().padStart(4, "0")}`,
          description: "a line separator inside a command line: cmd.exe drops a carriage return and PowerShell breaks the line there, while detection regexes may read it differently",
          kind: "invisible",
        });
      }
      idx += ch.length;
    }
    const hidden = seenKinds.has("tag-smuggling") ? decodeTagText(v) : "";
    if (hidden.length >= 4) scanText(hidden, e.id, field, out, "[decoded from tag characters] ", true);
    // Instructions can also hide inside a PowerShell -EncodedCommand payload.
    if (field === "CommandLine") {
      const enc = ENCODED_RX.exec(v);
      const script = enc ? psDecode(enc[1]!) : null;
      if (script) scanText(script, e.id, field, out, "[decoded from -EncodedCommand] ");
    }
    // The skeleton: what a reader sees once look-alikes and invisible characters are folded away.
    const sk = cappedSkeleton(v, e.id, field, out);
    skeletons.set(field, sk);
    if (sk !== v) scanText(sk, e.id, field, out, "[normalised] ", true);
    const leet = deLeet(sk);
    if (leet !== sk) scanText(leet, e.id, field, out, "[normalised, digits as letters] ", true);
    // Instructions hidden in Base64 or hex, anywhere in the field (not only after -EncodedCommand),
    // also with shell escapes or chunking spaces taken out (P3-9).
    const unescaped = v.replace(SHELL_ESCAPES, "");
    const variants = [...new Set([v, unescaped, joinChunks(unescaped)])];
    for (const text of variants) {
      for (const d of decodedTexts(text)) {
        scanText(d.text, e.id, field, out, `[decoded from ${d.how}] `, true);
        scanText(cappedSkeleton(d.text), e.id, field, out, `[decoded from ${d.how}, normalised] `, true);
      }
    }
  }
  // Across fields: an instruction split between fields (CommandLine and ParentCommandLine, say) is read whole.
  const order = [...JOIN_ORDER.filter((f) => capped.has(f)), ...fields.filter((f) => !JOIN_ORDER.includes(f))];
  if (order.length > 1) {
    // A match inside one field was found above; the joined text only has to show what spans a
    // boundary, so a long skeleton contributes its first and last JOIN_WINDOW characters (round 5:
    // bounded work), with a mark between them that no pattern can match across.
    const joined = order.map((f) => joinWindow(skeletons.get(f) ?? "")).join(" ");
    const already = new Set(out.filter((f) => f.kind === "instruction").map((f) => f.pattern));
    const tmp: InjectionFinding[] = [];
    scanText(joined, e.id, "fields joined", tmp, "[across fields] ", true);
    for (const f of tmp) if (!already.has(f.pattern)) out.push(f);
  }
  return out;
}
