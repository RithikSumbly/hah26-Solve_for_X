/**
 * Text helpers for Sigma YAML that need no YAML library: a line diff, document splitting for imports, and the exception edit.
 * An exception is added as a named selection and `and not <name>` on the rule's condition, so it is a plain Sigma change that the
 * engine's own parser then compiles (and the gate measures). Anything this module cannot edit exactly it refuses, in words.
 */
export const EXC_PREFIX = "mth_exc_";
export const EXC_NAME = /mth_exc_([0-9a-f]{12})/g;

export const FIELDS = ["Image", "OriginalFileName", "Product", "Company", "Description", "FileVersion", "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "ParentImage", "ParentCommandLine", "ParentUser", "Computer"] as const;
export const OPS = ["equals", "contains", "startswith", "endswith"] as const;
export interface Cond { field: string; op: (typeof OPS)[number]; value: string }
export interface Scope { host_glob?: string | undefined; conditions?: Cond[] | undefined }

export class YamlRefusal extends Error {
  readonly code: string;
  constructor(code: string, message: string) { super(message); this.code = code; }
}

/** The longest line an imported rule may carry (characters). Every text helper here is linear anyway; this keeps one line from being a megabyte. */
export const MAX_LINE_CHARS = 8192;
/** The longest value yamlField returns (a title or a level is short; the rest of a long line is cut). */
const FIELD_MAX = 200;

/** A top-level scalar of the rule text. Scans lines with no backtracking pattern over untrusted text, trims in code, and cuts the value at 200 characters. */
export function yamlField(yaml: string, key: string): string | null {
  const head = `${key}:`;
  let at = 0;
  while (at <= yaml.length) {
    let end = yaml.indexOf("\n", at);
    if (end < 0) end = yaml.length;
    if (yaml.startsWith(head, at)) {
      // Only the start of the value is looked at: skip leading blanks, then take at most FIELD_MAX characters before trimming the end.
      let from = at + head.length;
      while (from < end && /\s/.test(yaml[from]!)) from++;
      const v = yaml.slice(from, Math.min(end, from + FIELD_MAX + 1)).trimEnd();
      if (v) return v.slice(0, FIELD_MAX).replace(/^['"]|['"]$/g, "");
    }
    at = end + 1;
  }
  return null;
}

/** The longest line of the text, in characters, found without a pattern. */
export function longestLine(text: string): number {
  let at = 0, max = 0;
  while (at <= text.length) {
    let end = text.indexOf("\n", at);
    if (end < 0) end = text.length;
    if (end - at > max) max = end - at;
    at = end + 1;
  }
  return max;
}

/** ATT&CK technique ids from the rule's tags (`attack.t1059.001` gives `T1059.001`). One line at a time, so blank space across lines never backtracks. */
export function techniquesOf(yaml: string): string[] {
  const out = new Set<string>();
  const re = /^[ \t]*-[ \t]*['"]?attack\.(t\d{4}(?:\.\d{3})?)['"]?[ \t\r]*$/i;
  let at = 0;
  while (at <= yaml.length) {
    let end = yaml.indexOf("\n", at);
    if (end < 0) end = yaml.length;
    if (end - at <= 200) { const m = yaml.slice(at, end).match(re); if (m) out.add(m[1]!.toUpperCase()); }
    at = end + 1;
  }
  return [...out];
}

/** Splits pasted text into documents at `---` lines; empty parts are dropped. */
export function splitDocuments(text: string): string[] {
  const out: string[] = [];
  let cur: string[] = [];
  for (const line of text.replace(/\r\n?/g, "\n").split("\n")) {
    if (/^---\s*$/.test(line)) { if (cur.join("").trim()) out.push(cur.join("\n").replace(/\s+$/, "") + "\n"); cur = []; } else cur.push(line);
  }
  if (cur.join("").trim()) out.push(cur.join("\n").replace(/\s+$/, "") + "\n");
  return out;
}

/** Cheap structure check before the engine's real parse: a title, a detection block and a logsource. Returns a refusal or null. */
export function shapeProblem(yaml: string, maxBytes: number): string | null {
  if (Buffer.byteLength(yaml, "utf8") > maxBytes) return `The rule is larger than the ${maxBytes} byte limit.`;
  if (yaml.includes("\u0000")) return "The rule contains a NUL byte.";
  if (longestLine(yaml) > MAX_LINE_CHARS) return `The rule has a line longer than ${MAX_LINE_CHARS} characters.`;
  if (!/^title:\s*\S/m.test(yaml)) return "The rule has no title: line.";
  if (!/^detection:\s*$/m.test(yaml)) return "The rule has no detection: block.";
  if (!/^logsource:\s*$/m.test(yaml)) return "The rule has no logsource: block.";
  return null;
}

export interface DiffLine { op: "eq" | "add" | "del"; line: string; a: number | null; b: number | null }
export interface Diff { lines: DiffLine[]; added: number; removed: number; identical: boolean; minimal: boolean }

/** A line diff: common prefix and suffix are trimmed, the middle is an LCS (or, when it is very large, shown as replaced). */
export function lineDiff(from: string, to: string): Diff {
  const A = from.split("\n"), B = to.split("\n");
  let s = 0;
  while (s < A.length && s < B.length && A[s] === B[s]) s++;
  let ea = A.length, eb = B.length;
  while (ea > s && eb > s && A[ea - 1] === B[eb - 1]) { ea--; eb--; }
  const a = A.slice(s, ea), b = B.slice(s, eb);
  const mid: DiffLine[] = [];
  let minimal = true;
  if (a.length * b.length > 4_000_000) {
    minimal = false;
    a.forEach((l, i) => mid.push({ op: "del", line: l, a: s + i + 1, b: null }));
    b.forEach((l, i) => mid.push({ op: "add", line: l, a: null, b: s + i + 1 }));
  } else {
    const w = b.length + 1;
    const L = new Uint32Array((a.length + 1) * w);
    for (let i = a.length - 1; i >= 0; i--) for (let j = b.length - 1; j >= 0; j--) L[i * w + j] = a[i] === b[j] ? L[(i + 1) * w + j + 1]! + 1 : Math.max(L[(i + 1) * w + j]!, L[i * w + j + 1]!);
    let i = 0, j = 0;
    while (i < a.length || j < b.length) {
      if (i < a.length && j < b.length && a[i] === b[j]) { mid.push({ op: "eq", line: a[i]!, a: s + i + 1, b: s + j + 1 }); i++; j++; }
      else if (j >= b.length || (i < a.length && L[(i + 1) * w + j]! >= L[i * w + j + 1]!)) { mid.push({ op: "del", line: a[i]!, a: s + i + 1, b: null }); i++; }
      else { mid.push({ op: "add", line: b[j]!, a: null, b: s + j + 1 }); j++; }
    }
  }
  const lines: DiffLine[] = [
    ...A.slice(0, s).map((l, i) => ({ op: "eq" as const, line: l, a: i + 1, b: i + 1 })),
    ...mid,
    ...A.slice(ea).map((l, i) => ({ op: "eq" as const, line: l, a: ea + i + 1, b: eb + i + 1 })),
  ];
  const added = lines.filter((l) => l.op === "add").length, removed = lines.filter((l) => l.op === "del").length;
  return { lines, added, removed, identical: added === 0 && removed === 0, minimal };
}

const q = (v: string) => `'${v.replace(/'/g, "''")}'`;

/** The Sigma selection lines (field conditions are ANDed) for a scope. */
export function scopeLines(scope: Scope, indent: string): string[] {
  const conds: Cond[] = [];
  if (scope.host_glob !== undefined) {
    const g = scope.host_glob.trim();
    if (!g || /[?\[\]]/.test(g) || g.slice(1, -1).includes("*") || g === "*" || g === "**") throw new YamlRefusal("rejected", "Rejected. A host glob is one name with a * at the start, the end or both, for example web-*, *.corp.local or *build*.");
    const star0 = g.startsWith("*"), star1 = g.endsWith("*");
    const core = g.replace(/^\*/, "").replace(/\*$/, "");
    if (!core) throw new YamlRefusal("rejected", "Rejected. The host glob names nothing.");
    conds.push({ field: "Computer", op: star0 && star1 ? "contains" : star0 ? "endswith" : star1 ? "startswith" : "equals", value: core });
  }
  for (const c of scope.conditions ?? []) conds.push(c);
  if (!conds.length) throw new YamlRefusal("rejected", "Rejected. An exception needs a host glob or at least one field condition: an exception with no scope would hide the whole rule.");
  const seen = new Map<string, number>();
  const lines: string[] = [];
  for (const c of conds) {
    if (!(FIELDS as readonly string[]).includes(c.field)) throw new YamlRefusal("rejected", `Rejected. ${JSON.stringify(c.field)} is not a field an exception can use. Use ${FIELDS.join(", ")}.`);
    if (!(OPS as readonly string[]).includes(c.op)) throw new YamlRefusal("rejected", `Rejected. The operator ${JSON.stringify(c.op)} is not one of ${OPS.join(", ")}.`);
    if (!c.value.length || c.value.length > 300 || /[\u0000-\u001f]/.test(c.value)) throw new YamlRefusal("rejected", "Rejected. A condition value is 1 to 300 characters on one line.");
    const key = `${c.field}|${c.op}`;
    seen.set(key, (seen.get(key) ?? 0) + 1);
    if (seen.get(key)! > 1) throw new YamlRefusal("rejected", `Rejected. ${c.field} ${c.op} appears twice in one scope; use one condition per field and operator.`);
    lines.push(`${indent}${c.field}${c.op === "equals" ? "" : `|${c.op}`}: ${q(c.value)}`);
  }
  return lines;
}

interface Block { start: number; end: number; indent: string; cond: number }

function detection(lines: string[]): Block {
  const start = lines.findIndex((l) => /^detection:\s*$/.test(l));
  if (start < 0) throw new YamlRefusal("unsupported_shape", "The rule has no detection: block.");
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) if (/^\S/.test(lines[i]!) && !/^#/.test(lines[i]!)) { end = i; break; }
  const first = lines.slice(start + 1, end).find((l) => l.trim() && !l.trim().startsWith("#"));
  const indent = first?.match(/^(\s+)/)?.[1] ?? "  ";
  let cond = -1;
  for (let i = start + 1; i < end; i++) if (lines[i]!.startsWith(`${indent}condition:`) ) cond = i;
  if (cond < 0) throw new YamlRefusal("unsupported_shape", "The detection block has no condition: line this module can edit.");
  return { start, end, indent, cond };
}

function condValue(line: string, indent: string): string {
  let v = line.slice(indent.length + "condition:".length).trim();
  if (!v || /^[|>\[-]/.test(v)) throw new YamlRefusal("unsupported_shape", "The condition is not a single-line expression, so an exception cannot be added to it exactly. Edit the rule text directly instead.");
  if (/\s#/.test(v)) throw new YamlRefusal("unsupported_shape", "The condition carries a comment, so an exception cannot be added to it exactly.");
  if ((v.startsWith("'") && v.endsWith("'")) || (v.startsWith('"') && v.endsWith('"'))) v = v.slice(1, -1);
  if (/\bof\s+(them|\*)/i.test(v)) throw new YamlRefusal("unsupported_shape", "The condition uses 'of them' or 'of *', which would count the exception selection too. Edit the rule text directly instead.");
  return v;
}

/** The rule with one more exception: a selection named mth_exc_<id> and `and not` on the condition. */
export function addException(yaml: string, id12: string, scope: Scope): string {
  const lines = yaml.replace(/\r\n?/g, "\n").replace(/\n+$/, "").split("\n");
  const d = detection(lines);
  const name = `${EXC_PREFIX}${id12}`;
  if (yaml.includes(name)) throw new YamlRefusal("rejected", "Rejected. That exception is already in the rule.");
  const base = condValue(lines[d.cond]!, d.indent);
  const next = /^\(.*\)(?: and not mth_exc_[0-9a-f]{12})+$/.test(base) ? `${base} and not ${name}` : `(${base}) and not ${name}`;
  const block = [`${d.indent}${name}:`, ...scopeLines(scope, `${d.indent}  `)];
  lines.splice(d.cond, 1, ...block, `${d.indent}condition: ${next}`);
  return lines.join("\n") + "\n";
}

/** The rule without one exception (its selection block and its `and not` term). */
export function removeException(yaml: string, id12: string): string {
  const lines = yaml.replace(/\r\n?/g, "\n").replace(/\n+$/, "").split("\n");
  const name = `${EXC_PREFIX}${id12}`;
  const at = lines.findIndex((l) => l.trim() === `${name}:`);
  if (at < 0) throw new YamlRefusal("not_found", "That exception is not in the rule text.");
  const ind = lines[at]!.match(/^(\s*)/)![1]!.length;
  let end = at + 1;
  while (end < lines.length && (lines[end]!.trim() === "" || lines[end]!.match(/^(\s*)/)![1]!.length > ind)) end++;
  lines.splice(at, end - at);
  const d = detection(lines);
  let v = condValue(lines[d.cond]!, d.indent).replace(` and not ${name}`, "");
  if (!/mth_exc_[0-9a-f]{12}/.test(v)) v = v.replace(/^\((.*)\)$/, "$1");
  lines[d.cond] = `${d.indent}condition: ${v}`;
  return lines.join("\n") + "\n";
}
