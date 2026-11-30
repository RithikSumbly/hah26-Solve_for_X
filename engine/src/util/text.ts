// Windows command-line helpers. The argv splitter follows the documented
// CommandLineToArgvW / MSVC CRT rules, and keeps character spans so mutations can edit
// one argument without disturbing the rest of the line.

export interface ArgSpan {
  /** The argument after quote and backslash processing. */
  value: string;
  /** Raw text of the argument as written. */
  raw: string;
  start: number;
  end: number;
}

const isWs = (c: string | undefined) => c === " " || c === "\t";

/** '-', '/', and the three Unicode dashes Windows tools accept as switch characters (built from code points so the source stays ASCII). */
export const DASH_CHARS = "-/" + String.fromCharCode(0x2013, 0x2014, 0x2015);
/** Regex character class source for DASH_CHARS. */
export const DASH_CLASS = "[-/" + String.fromCharCode(0x2013, 0x2014, 0x2015) + "]";

/**
 * Split a command line into arguments. argv[0] follows the program-name rule (quotes delimit,
 * no backslash escapes); the rest follow the CRT rules: 2n backslashes + quote = n backslashes
 * and a quote toggle, 2n+1 backslashes + quote = n backslashes and a literal quote, and a
 * doubled quote inside a quoted run is a literal quote.
 */
export function splitArgs(cmd: string): ArgSpan[] {
  const out: ArgSpan[] = [];
  let i = 0;
  const n = cmd.length;
  while (i < n && isWs(cmd[i])) i++;
  if (i >= n) return out;
  // argv[0]
  {
    const start = i;
    let value = "";
    let inQuote = false;
    while (i < n) {
      const c = cmd[i]!;
      if (c === '"') {
        inQuote = !inQuote;
        i++;
        continue;
      }
      if (!inQuote && isWs(c)) break;
      value += c;
      i++;
    }
    out.push({ value, raw: cmd.slice(start, i), start, end: i });
  }
  while (i < n) {
    while (i < n && isWs(cmd[i])) i++;
    if (i >= n) break;
    const start = i;
    let value = "";
    let inQuote = false;
    while (i < n) {
      const c = cmd[i]!;
      if (c === "\\") {
        let j = i;
        while (j < n && cmd[j] === "\\") j++;
        const count = j - i;
        if (cmd[j] === '"') {
          value += "\\".repeat(Math.floor(count / 2));
          if (count % 2 === 1) {
            value += '"';
            i = j + 1;
          } else {
            i = j;
          }
        } else {
          value += "\\".repeat(count);
          i = j;
        }
        continue;
      }
      if (c === '"') {
        if (inQuote && cmd[i + 1] === '"') {
          value += '"';
          i += 2;
          continue;
        }
        inQuote = !inQuote;
        i++;
        continue;
      }
      if (!inQuote && isWs(c)) break;
      value += c;
      i++;
    }
    out.push({ value, raw: cmd.slice(start, i), start, end: i });
  }
  return out;
}

/** Quote one argument so splitArgs (and the CRT) reads it back unchanged. */
export function quoteArg(arg: string): string {
  if (arg.length > 0 && !/[\s"]/.test(arg)) return arg;
  let out = '"';
  let backslashes = 0;
  for (const c of arg) {
    if (c === "\\") {
      backslashes++;
      continue;
    }
    if (c === '"') {
      out += "\\".repeat(backslashes * 2 + 1) + '"';
    } else {
      out += "\\".repeat(backslashes) + c;
    }
    backslashes = 0;
  }
  out += "\\".repeat(backslashes * 2) + '"';
  return out;
}

export function basename(path: string | undefined | null): string {
  if (!path) return "";
  const m = /[^\\/]*$/.exec(path);
  return m ? m[0] : path;
}

export function dirname(path: string): string {
  const i = Math.max(path.lastIndexOf("\\"), path.lastIndexOf("/"));
  return i >= 0 ? path.slice(0, i) : "";
}

/** Lowercased basename without surrounding quotes. */
export function exeName(path: string | undefined | null): string {
  return basename((path ?? "").replace(/^"+|"+$/g, "")).toLowerCase();
}

/**
 * The program identity of an event, the one function the engine and the service share (round 5,
 * security pass 3 P3-11): OriginalFileName, trimmed, when it is present and not "-" (Sysmon writes
 * "-" when the PE has no version resource); otherwise the file name of Image, outer quotes removed.
 * Lower case. Two events run the same program exactly when their identities are equal: seeds are
 * grouped by it, and the service groups and deduplicates responses by it.
 */
export function programIdentity(e: { OriginalFileName?: unknown; Image?: unknown }): string {
  const ofn = typeof e.OriginalFileName === "string" ? e.OriginalFileName.trim() : "";
  if (ofn !== "" && ofn !== "-") return ofn.toLowerCase();
  return exeName(typeof e.Image === "string" ? e.Image.trim() : "");
}
const PS_NAMES = new Set(["powershell.exe", "pwsh.exe", "powershell_ise.exe"]);
const PS_ORIGINAL = new Set(["powershell.exe", "pwsh.dll", "pwsh.exe", "powershell_ise.exe"]);

/** True if the event is a PowerShell host, judged by OriginalFileName first, then Image. */
export function isPowerShell(image: string, originalFileName?: string): boolean {
  if (originalFileName && PS_ORIGINAL.has(originalFileName.toLowerCase())) return true;
  return PS_NAMES.has(exeName(image));
}

export function isCmd(image: string, originalFileName?: string): boolean {
  if (originalFileName && originalFileName.toLowerCase() === "cmd.exe") return true;
  return exeName(image) === "cmd.exe";
}

/** Shannon entropy in bits per character. */
export function shannonEntropy(s: string): number {
  if (s.length === 0) return 0;
  const counts = new Map<string, number>();
  for (const c of s) counts.set(c, (counts.get(c) ?? 0) + 1);
  let h = 0;
  const n = [...s].length;
  for (const k of counts.values()) {
    const p = k / n;
    h -= p * Math.log2(p);
  }
  return h;
}

/** Make invisible and control characters visible as <U+XXXX>, and cap length. */
const INVISIBLE_CP = /^[\p{Default_Ignorable_Code_Point}\p{Cf}]$/u;

export function visible(s: string, max = 200): string {
  let out = "";
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    // Control, format and default-ignorable characters (round 4: the Unicode properties, not a hand list), and line separators.
    const invisible = cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029 || INVISIBLE_CP.test(ch);
    out += invisible ? `<U+${cp.toString(16).toUpperCase().padStart(4, "0")}>` : ch;
    if (out.length > max) return out.slice(0, max) + "...";
  }
  return out;
}

export function fmtInt(n: number): string {
  return Math.round(n).toLocaleString("en-US");
}

export function fmtPct(x: number | null, digits = 1): string {
  if (x === null || !Number.isFinite(x)) return "n/a";
  return `${(x * 100).toFixed(digits)}%`;
}
