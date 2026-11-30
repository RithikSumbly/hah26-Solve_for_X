// Numeric shape features of a process event and normalised command-line tokens.
import type { ProcEvent } from "../types.ts";
import { shannonEntropy } from "../util/text.ts";
import { capField } from "../sigma/view.ts";

export const FEATURE_NAMES = [
  "log_length",
  "entropy",
  "digit_ratio",
  "symbol_ratio",
  "log_base64_run",
  "log_token_count",
  "image_path_depth",
] as const;

export interface ShapeFacts {
  length: number;
  entropy: number;
  digitRatio: number;
  symbolRatio: number;
  base64Run: number;
  tokenCount: number;
  pathDepth: number;
}

export function shapeFacts(e: ProcEvent): ShapeFacts {
  const s = capField(e.CommandLine ?? "");
  const n = s.length;
  let digits = 0;
  let symbols = 0;
  for (const c of s) {
    if (c >= "0" && c <= "9") digits++;
    else if (!/[A-Za-z\s]/.test(c)) symbols++;
  }
  let run = 0;
  let best = 0;
  for (const c of s) {
    if (/[A-Za-z0-9+/=]/.test(c)) {
      run++;
      if (run > best) best = run;
    } else run = 0;
  }
  const tokens = s.split(/\s+/).filter(Boolean).length;
  const depth = (e.Image.match(/[\\/]/g) ?? []).length;
  return {
    length: n,
    entropy: shannonEntropy(s),
    digitRatio: n ? digits / n : 0,
    symbolRatio: n ? symbols / n : 0,
    base64Run: best,
    tokenCount: tokens,
    pathDepth: depth,
  };
}

export function featureVector(f: ShapeFacts): number[] {
  return [
    Math.log1p(f.length),
    f.entropy,
    f.digitRatio,
    f.symbolRatio,
    Math.log1p(f.base64Run),
    Math.log1p(f.tokenCount),
    f.pathDepth,
  ];
}

const GUID = /\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?/g;
const IPV4 = /\b\d{1,3}(?:\.\d{1,3}){3}\b/g;
// The scheme is bounded (no real one is longer than 32 characters), so a long run of letters and
// dots cannot make the search quadratic (security review C1, same class as the Sigma wildcards).
const URL = /\b([a-z][a-z0-9+.-]{0,31}):\/\/([^\/\s"'`]+)[^\s"'`]*/g;

const isDotColon = (c: number) => c === 0x2e || c === 0x3a;
const isDigit = (c: number) => c >= 0x30 && c <= 0x39;

/** tok without leading and trailing "." and ":" (the regex ^[.:]+|[.:]+$, in linear time). */
export function trimDotsColons(tok: string): string {
  let a = 0;
  let b = tok.length;
  while (a < b && isDotColon(tok.charCodeAt(a))) a++;
  while (b > a && isDotColon(tok.charCodeAt(b - 1))) b--;
  return a === 0 && b === tok.length ? tok : tok.slice(a, b);
}

/**
 * Replace every version-like run (the regex \d+(?:\.\d+){2,}, global) with "<ver>", in linear
 * time. A match can only start at the first digit of a digit run (starting later reaches the same
 * dots), so each run is checked once and the scan never revisits text.
 */
export function replaceVersions(tok: string): string {
  let out = "";
  let last = 0;
  let i = 0;
  const n = tok.length;
  while (i < n) {
    if (!isDigit(tok.charCodeAt(i))) {
      i++;
      continue;
    }
    const start = i;
    while (i < n && isDigit(tok.charCodeAt(i))) i++;
    let end = i;
    let groups = 0;
    let j = i;
    while (j + 1 < n && tok.charCodeAt(j) === 0x2e && isDigit(tok.charCodeAt(j + 1))) {
      j++;
      while (j < n && isDigit(tok.charCodeAt(j))) j++;
      groups++;
      end = j;
    }
    if (groups >= 2) {
      out += tok.slice(last, start) + "<ver>";
      last = end;
      i = end;
    }
  }
  return last === 0 ? tok : out + tok.slice(last);
}

function normaliseToken(raw: string): string | null {
  let tok = trimDotsColons(raw);
  // A path stands for its file name: the folders around it differ per host and per install.
  if (/[\\\/]/.test(tok) && /[a-z]/.test(tok)) {
    const segs = tok.split(/[\\\/]+/).filter(Boolean);
    tok = segs[segs.length - 1] ?? "";
  }
  if (tok.length < 2) return null;
  if (/^0x[0-9a-f]+$/.test(tok) || /^[0-9a-f]{16,}$/.test(tok)) return "<hex>";
  if (/^\d+$/.test(tok)) return "<n>";
  if (/^[a-z0-9+\/]{40,}={0,2}$/i.test(tok)) return "<b64>";
  tok = replaceVersions(tok)
    .replace(/[a-z0-9]{1,6}~\d+/g, "<short>")
    .replace(/\d{4,}/g, "<n>");
  return tok;
}

/**
 * Normalised command-line tokens: lowercased, split on blanks, quotes and shell punctuation,
 * with per-host variable parts replaced so that frequencies describe behaviour, not instances:
 * GUIDs, IPs, hex values, version numbers, long digit runs and 8.3 short names become
 * placeholders, a path becomes its file name and a URL becomes its scheme and host.
 */
export function cmdTokens(cmd: string): string[] {
  const s = capField(cmd)
    .toLowerCase()
    .replace(GUID, " <guid> ")
    .replace(IPV4, "<ip>")
    .replace(URL, " $1://$2 ");
  const out = new Set<string>();
  for (const raw of s.split(/[\s"'`,;|&(){}<>=\[\]]+/)) {
    const tok = normaliseToken(raw);
    if (tok !== null) out.add(tok);
  }
  return [...out];
}
