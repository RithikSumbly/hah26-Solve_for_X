/**
 * A small YAML reader for Sigma correlation rules, and nothing else. A feature may not import a YAML library (SEAM rule 3), and the
 * full language is more than a rule needs and a risk (anchors, tags and merge keys are where YAML parsers have been attacked).
 * Supported: documents split by `---`, comments, block mappings and sequences, flow lists and flow maps of scalars, quoted and plain
 * scalars, and `|` / `>` block text. Refused with a line number: tabs, anchors (&), aliases (*), tags (!), merge keys (<<), duplicate
 * keys, mappings inside sequences, and anything nested deeper than MAX_DEPTH. Numbers, true, false and null are typed; the rest
 * are strings.
 */
export type Y = string | number | boolean | null | Y[] | { [k: string]: Y };
export class YamlError extends Error {
  line: number;
  constructor(line: number, message: string) { super(`line ${line}: ${message}`); this.line = line; }
}
const MAX_DEPTH = 6;
const MAX_LINES = 600;


function stripComment(s: string): string {
  let q: string | null = null;
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) { if (c === q && !(q === '"' && s[i - 1] === "\\")) q = null; } else if (c === '"' || c === "'") { if (i === 0 || /[\s:\[{,-]/.test(s[i - 1]!)) q = c; } else if (c === "#" && (i === 0 || /\s/.test(s[i - 1]!))) return s.slice(0, i);
  }
  return s;
}

function scalar(raw: string, n: number): Y {
  const s = raw.trim();
  if (s === "") return null;
  if (/^[&*!]/.test(s)) throw new YamlError(n, `${s[0] === "&" ? "anchors" : s[0] === "*" ? "aliases" : "tags"} are not supported`);
  if (s[0] === '"') {
    if (s.length < 2 || !s.endsWith('"')) throw new YamlError(n, "unterminated double-quoted text");
    try { return JSON.parse(s) as string; } catch { throw new YamlError(n, "bad escape in double-quoted text"); }
  }
  if (s[0] === "'") {
    if (s.length < 2 || !s.endsWith("'")) throw new YamlError(n, "unterminated single-quoted text");
    return s.slice(1, -1).replace(/''/g, "'");
  }
  if (s[0] === "[" || s[0] === "{") return flow(s, n);
  if (s === "true" || s === "false") return s === "true";
  if (s === "null" || s === "~") return null;
  if (/^-?(0|[1-9][0-9]*)$/.test(s) && s.length < 16) return Number(s);
  return s;
}

function splitTop(s: string, n: number): string[] {
  const out: string[] = [];
  let depth = 0, q: string | null = null, cur = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (q) { cur += c; if (c === q) q = null; continue; }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === "[" || c === "{") depth++;
    if (c === "]" || c === "}") depth--;
    if (depth < 0) throw new YamlError(n, "unbalanced brackets");
    if (c === "," && depth === 0) { out.push(cur); cur = ""; continue; }
    cur += c;
  }
  if (q || depth !== 0) throw new YamlError(n, "unbalanced brackets or quotes");
  if (cur.trim() !== "" || out.length) out.push(cur);
  return out;
}

function flow(s: string, n: number): Y {
  if (s[0] === "[") {
    if (!s.endsWith("]")) throw new YamlError(n, "a flow list must close on the same line");
    return splitTop(s.slice(1, -1), n).map((x) => { const v = scalar(x, n); if (v !== null && typeof v === "object") throw new YamlError(n, "nested flow collections are not supported"); return v; });
  }
  if (!s.endsWith("}")) throw new YamlError(n, "a flow map must close on the same line");
  const o: Record<string, Y> = {};
  for (const part of splitTop(s.slice(1, -1), n)) {
    const i = part.indexOf(":");
    if (i < 1) throw new YamlError(n, "a flow map entry is key: value");
    const k = String(scalar(part.slice(0, i), n));
    if (Object.hasOwn(o, k)) throw new YamlError(n, `duplicate key ${k}`);
    const v = scalar(part.slice(i + 1), n);
    if (v !== null && typeof v === "object") throw new YamlError(n, "nested flow collections are not supported");
    o[k] = v;
  }
  return o;
}

/** `key: rest` or null. The key may be quoted. */
function keyOf(text: string): { key: string; rest: string } | null {
  let key: string, from: number;
  if (text[0] === '"' || text[0] === "'") {
    const q = text[0]!;
    let i = 1;
    while (i < text.length && !(text[i] === q && text[i - 1] !== "\\")) i++;
    if (i >= text.length) return null;
    key = text.slice(1, i); from = i + 1;
    if (text[from] !== ":") return null;
  } else {
    const m = text.match(/^([^\s:#][^:#]*?):(?=\s|$)/);
    if (!m) return null;
    key = m[1]!; from = m[0].length - 1;
  }
  return { key, rest: text.slice(from + 1).trim() };
}

function prepare(src: string): { n: number; indent: number; text: string; raw: string }[] {
  const raw = src.replace(/\r\n?/g, "\n").split("\n");
  if (raw.length > MAX_LINES) throw new YamlError(MAX_LINES + 1, `more than ${MAX_LINES} lines`);
  return raw.map((l, i) => ({ n: i + 1, indent: l.length - l.trimStart().length, text: l, raw: l }));
}

class P {
  i = 0;
  readonly lines: { n: number; indent: number; text: string; raw: string }[];
  constructor(lines: { n: number; indent: number; text: string; raw: string }[]) { this.lines = lines; }
  skip(): void { while (this.i < this.lines.length) { const t = stripComment(this.lines[this.i]!.raw).trim(); if (t === "") this.i++; else break; } }
  peek() { this.skip(); const l = this.lines[this.i]; return l ? { n: l.n, indent: l.indent, text: stripComment(l.raw).trim(), raw: l.raw } : null; }

  block(indent: number, depth: number): Y {
    if (depth > MAX_DEPTH) throw new YamlError(this.lines[this.i]?.n ?? 0, `nesting deeper than ${MAX_DEPTH}`);
    const first = this.peek();
    if (!first) return null;
    if (/^-(\s|$)/.test(first.text)) return this.seq(first.indent, depth);
    return this.map(first.indent, depth);
  }
  seq(indent: number, depth: number): Y {
    const out: Y[] = [];
    for (;;) {
      const l = this.peek();
      if (!l || l.indent !== indent || !/^-(\s|$)/.test(l.text)) break;
      const rest = l.text.slice(1).trim();
      this.i++;
      if (rest === "") { const nx = this.peek(); if (nx && nx.indent > indent) out.push(this.block(nx.indent, depth + 1)); else out.push(null); continue; }
      if (keyOf(rest) && !/^["'\[{]/.test(rest)) throw new YamlError(l.n, "a mapping inside a list is not supported here");
      out.push(scalar(rest, l.n));
    }
    return out;
  }
  map(indent: number, depth: number): Y {
    const out: Record<string, Y> = {};
    for (;;) {
      const l = this.peek();
      if (!l || l.indent < indent) break;
      if (l.indent > indent) throw new YamlError(l.n, "unexpected indentation");
      if (/^-(\s|$)/.test(l.text)) break;
      const k = keyOf(l.text);
      if (!k) throw new YamlError(l.n, "expected key: value");
      if (k.key === "<<") throw new YamlError(l.n, "merge keys are not supported");
      if (Object.hasOwn(out, k.key)) throw new YamlError(l.n, `duplicate key ${k.key}`);
      this.i++;
      if (k.rest === "|" || k.rest === ">" || /^[|>][+-]?$/.test(k.rest)) { out[k.key] = this.text(indent, k.rest[0] === ">"); continue; }
      if (k.rest !== "") { out[k.key] = scalar(k.rest, l.n); continue; }
      const nx = this.peek();
      if (nx && (nx.indent > indent || (nx.indent === indent && /^-(\s|$)/.test(nx.text)))) out[k.key] = this.block(nx.indent, depth + 1);
      else out[k.key] = null;
    }
    return out;
  }
  text(parent: number, fold: boolean): string {
    const parts: string[] = [];
    let ind = -1;
    while (this.i < this.lines.length) {
      const l = this.lines[this.i]!;
      if (l.raw.trim() === "") { parts.push(""); this.i++; continue; }
      if (l.indent <= parent) break;
      if (ind < 0) ind = l.indent;
      parts.push(l.raw.slice(Math.min(ind, l.indent)));
      this.i++;
    }
    while (parts.length && parts[parts.length - 1] === "") parts.pop();
    return fold ? parts.join(" ").replace(/ {2,}/g, " ") : parts.join("\n");
  }
}

/** Splits a stream into documents at lines that are exactly `---`. */
export function splitDocuments(src: string): string[] {
  const docs: string[][] = [[]];
  for (const l of src.replace(/\r\n?/g, "\n").split("\n")) {
    if (/^---\s*$/.test(l)) docs.push([]);
    else if (/^\.\.\.\s*$/.test(l)) continue;
    else docs[docs.length - 1]!.push(l);
  }
  return docs.map((d) => d.join("\n")).filter((d) => d.split("\n").some((l) => stripComment(l).trim() !== ""));
}

export function parseYaml(src: string): Y {
  if (src.includes("\t")) {
    const n = src.split("\n").findIndex((l) => l.includes("\t")) + 1;
    throw new YamlError(n, "tabs are not allowed; indent with spaces");
  }
  const p = new P(prepare(src));
  const top = p.peek();
  if (!top) return null;
  const v = p.block(top.indent, 0);
  const rest = p.peek();
  if (rest) throw new YamlError(rest.n, "unexpected content after the document");
  return v;
}
