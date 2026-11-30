// Sigma rule parser for the subset this engine evaluates. Anything outside the subset throws
// SigmaUnsupported (valid Sigma we do not implement) or SigmaInvalid (not a valid rule), so a
// rule is never matched with semantics we did not write down.
import { parseAllDocuments } from "yaml";
import { SigmaInvalid, SigmaUnsupported } from "./errors.ts";
import {
  type Pattern,
  modBase64,
  modBase64Offset,
  modContains,
  modEndswith,
  modStartswith,
  modWide,
  modWindash,
  parseSigmaString,
} from "./pattern.ts";
import { resolveField } from "./view.ts";
import { LinearRegex, RegexUnsupported } from "./linre.ts";

export type SigmaValue =
  | { kind: "str"; pattern: Pattern }
  | { kind: "re"; source: string; flags: string }
  | { kind: "num"; n: number }
  | { kind: "null" }
  | { kind: "exists"; want: boolean }
  | { kind: "fieldref"; field: string };

export interface DetectionItem {
  /** Field as written in the rule. */
  field: string;
  /** Field in the event schema's spelling. */
  resolved: string;
  known: boolean;
  modifiers: string[];
  /** Outer list: the values as written. Inner list: alternatives produced by modifiers (OR). */
  values: SigmaValue[][];
  all: boolean;
  cased: boolean;
}

export type Selection =
  | { kind: "map"; items: DetectionItem[] }
  | { kind: "list"; maps: Selection[] };

export type Cond =
  | { op: "and" | "or"; args: Cond[] }
  | { op: "not"; arg: Cond }
  | { op: "ref"; name: string }
  | { op: "of"; quant: "1" | "all"; pattern: string; names: string[] };

export interface SigmaRule {
  id: string;
  title: string;
  status?: string;
  level?: string;
  description?: string;
  author?: string;
  tags: string[];
  references: string[];
  falsepositives: string[];
  logsource: { category?: string; product?: string; service?: string };
  selections: Record<string, Selection>;
  selectionOrder: string[];
  condition: Cond;
  conditionText: string[];
  /** Fields referenced that are not in the Sysmon EID 1 schema (they evaluate as absent). */
  unknownFields: string[];
  raw: Record<string, unknown>;
}

const SUPPORTED_MODIFIERS = new Set([
  "contains",
  "startswith",
  "endswith",
  "all",
  "re",
  "i",
  "m",
  "s",
  "windash",
  "cased",
  "exists",
  "base64",
  "base64offset",
  "wide",
  "utf16le",
  "fieldref",
]);

const KNOWN_UNSUPPORTED = new Set([
  "utf16be",
  "utf16",
  "cidr",
  "lt",
  "lte",
  "gt",
  "gte",
  "expand",
  "neq",
  "minute",
  "hour",
  "day",
  "week",
  "month",
  "year",
]);

function isRecord(x: unknown): x is Record<string, unknown> {
  return typeof x === "object" && x !== null && !Array.isArray(x);
}

function strList(x: unknown): string[] {
  if (x === undefined || x === null) return [];
  if (Array.isArray(x)) return x.map((v) => String(v));
  return [String(x)];
}

/** Working state while modifiers are applied left to right. */
type Work =
  | { kind: "str"; alts: Pattern[] }
  | { kind: "re"; source: string; flags: string };

function applyModifiers(raw: string, modifiers: string[], where: string): SigmaValue[] {
  let w: Work = { kind: "str", alts: [parseSigmaString(raw)] };
  let touched = false;
  for (const m of modifiers) {
    switch (m) {
      case "all":
      case "cased":
        break;
      case "contains":
      case "startswith":
      case "endswith": {
        if (w.kind === "re") throw new SigmaUnsupported(`re+${m}`, `${where}: ${m} after re is not supported`);
        const f = m === "contains" ? modContains : m === "startswith" ? modStartswith : modEndswith;
        w = { kind: "str", alts: w.alts.map(f) };
        touched = true;
        break;
      }
      case "windash": {
        if (w.kind === "re") throw new SigmaUnsupported("re+windash", `${where}: windash after re is not supported`);
        w = { kind: "str", alts: w.alts.map(modWindash) };
        touched = true;
        break;
      }
      case "base64":
      case "base64offset": {
        if (w.kind === "re") throw new SigmaUnsupported(`re+${m}`, `${where}: ${m} after re is not supported`);
        const f = m === "base64" ? modBase64 : modBase64Offset;
        w = { kind: "str", alts: w.alts.flatMap(f) };
        touched = true;
        break;
      }
      case "wide":
      case "utf16le": {
        if (w.kind === "re") throw new SigmaUnsupported(`re+${m}`, `${where}: ${m} after re is not supported`);
        w = { kind: "str", alts: w.alts.map(modWide) };
        touched = true;
        break;
      }
      case "re": {
        if (touched || w.kind === "re") {
          throw new SigmaUnsupported("re-after-transform", `${where}: re must be the first value modifier`);
        }
        w = { kind: "re", source: raw, flags: "" };
        break;
      }
      case "i":
      case "m":
      case "s": {
        if (w.kind !== "re") throw new SigmaInvalid(`${where}: modifier '${m}' is only valid after re`);
        if (!w.flags.includes(m)) w = { kind: "re", source: w.source, flags: w.flags + m };
        break;
      }
      default:
        throw new SigmaUnsupported(`modifier:${m}`);
    }
  }
  if (w.kind === "re") {
    return [{ kind: "re", ...translateRegex(w.source, w.flags, where) }];
  }
  return w.alts.map((pattern) => ({ kind: "str", pattern }));
}

/**
 * Prepare a Sigma regex for the linear-time engine, which follows Python's re (round 4, N9): the
 * syntax and semantics of pySigma's reference backend, so the source is no longer translated to
 * JavaScript. Sigma regexes are case-sensitive unless the i flag is given (sub-modifier |i or a
 * leading (?i)). Constructs the engine cannot run exactly throw.
 */
export function translateRegex(source: string, flags: string, where: string): { source: string; flags: string } {
  let src = source;
  let fl = flags;
  const lead = /^\(\?([imsx]+)\)/.exec(src);
  if (lead) {
    for (const f of lead[1]!) {
      if (f === "x") throw new SigmaUnsupported("re:verbose", `${where}: verbose regex (?x) is not supported`);
      if (!fl.includes(f)) fl += f;
    }
    src = src.slice(lead[0].length);
  }
  if (/\(\?[aiLmsux-]+[):]/.test(src)) throw new SigmaUnsupported("re:inline-flags", `${where}: inline regex flags are not supported`);
  if (/\(\?>|\(\?\||\(\?R\)|\(\?\d|[*+?}]\+/.test(src)) {
    throw new SigmaUnsupported("re:pcre-construct", `${where}: atomic groups, possessive quantifiers or recursion are not supported`);
  }
  if ((/\\+$/.exec(src)?.[0].length ?? 0) % 2 === 1) throw new SigmaInvalid(`${where}: regex ends with a backslash`);
  try {
    // Evaluation always uses the linear-time engine; a construct it cannot run exactly refuses the rule.
    new LinearRegex(src, fl);
  } catch (e) {
    if (e instanceof RegexUnsupported) throw new SigmaUnsupported(e.feature, `${where}: ${e.message} is not supported by the linear-time regex engine`);
    throw e;
  }
  return { source: src, flags: fl };
}

function parseValue(raw: unknown, modifiers: string[], where: string): SigmaValue[] {
  if (modifiers.includes("fieldref")) {
    if (modifiers.some((m) => m !== "fieldref" && m !== "cased" && m !== "all")) {
      throw new SigmaUnsupported("fieldref+modifier", `${where}: fieldref combined with string modifiers is not supported`);
    }
    if (typeof raw !== "string" || raw === "") throw new SigmaInvalid(`${where}: fieldref needs a field name`);
    return [{ kind: "fieldref", field: resolveField(raw).field }];
  }
  if (modifiers.includes("exists")) {
    if (modifiers.some((m) => m !== "exists")) {
      throw new SigmaUnsupported("exists+modifier", `${where}: exists cannot be combined with other modifiers`);
    }
    if (typeof raw !== "boolean") throw new SigmaInvalid(`${where}: exists needs true or false`);
    return [{ kind: "exists", want: raw }];
  }
  if (raw === null) {
    if (modifiers.some((m) => m !== "all")) throw new SigmaUnsupported("null+modifier", `${where}: modifiers on null`);
    return [{ kind: "null" }];
  }
  if (typeof raw === "number") {
    if (modifiers.some((m) => m !== "all")) {
      throw new SigmaUnsupported("number+modifier", `${where}: string modifiers on a number`);
    }
    if (!Number.isFinite(raw)) throw new SigmaInvalid(`${where}: non-finite number`);
    return [{ kind: "num", n: raw }];
  }
  if (typeof raw === "boolean") throw new SigmaUnsupported("boolean-value", `${where}: boolean value`);
  if (typeof raw === "string") return applyModifiers(raw, modifiers, where);
  throw new SigmaUnsupported("nested-value", `${where}: nested lists or maps as values`);
}

function parseItem(key: string, raw: unknown, sel: string, unknown: Set<string>): DetectionItem {
  const pieces = key.split("|");
  const field = pieces[0]!;
  const modifiers = pieces.slice(1);
  const where = `${sel}.${key}`;
  if (field === "") throw new SigmaUnsupported("keyword-with-modifier", `${where}: modifiers without a field (keyword search)`);
  for (const m of modifiers) {
    if (!SUPPORTED_MODIFIERS.has(m)) {
      throw new SigmaUnsupported(`modifier:${m}`, `${where}: modifier '${m}' is ${KNOWN_UNSUPPORTED.has(m) ? "not implemented" : "unknown"}`);
    }
  }
  const list = Array.isArray(raw) ? raw : [raw];
  if (list.length === 0) throw new SigmaInvalid(`${where}: empty value list`);
  const { field: resolved, known } = resolveField(field);
  if (!known) unknown.add(field);
  return {
    field,
    resolved,
    known,
    modifiers,
    values: list.map((v) => parseValue(v, modifiers, where)),
    all: modifiers.includes("all"),
    cased: modifiers.includes("cased"),
  };
}

function parseSelection(name: string, body: unknown, unknown: Set<string>): Selection {
  if (isRecord(body)) {
    const keys = Object.keys(body);
    if (keys.length === 0) throw new SigmaInvalid(`${name}: empty selection`);
    return { kind: "map", items: keys.map((k) => parseItem(k, body[k], name, unknown)) };
  }
  if (Array.isArray(body)) {
    if (body.length === 0) throw new SigmaInvalid(`${name}: empty selection list`);
    if (body.every(isRecord)) {
      return { kind: "list", maps: body.map((m, i) => parseSelection(`${name}[${i}]`, m, unknown)) };
    }
    throw new SigmaUnsupported("keywords", `${name}: keyword (full-text) search lists are not supported`);
  }
  if (typeof body === "string" || typeof body === "number") {
    throw new SigmaUnsupported("keywords", `${name}: keyword (full-text) search is not supported`);
  }
  throw new SigmaInvalid(`${name}: selection must be a map or a list of maps`);
}

// ------------------------------------------------------------------ condition parser

type Tok = { t: "(" | ")" | "word"; v: string };

function tokenize(cond: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  while (i < cond.length) {
    const c = cond[i]!;
    if (/\s/.test(c)) {
      i++;
      continue;
    }
    if (c === "(" || c === ")") {
      out.push({ t: c, v: c });
      i++;
      continue;
    }
    if (c === "|") throw new SigmaUnsupported("aggregation", `condition '${cond}': aggregation pipes are not supported`);
    const m = /^[A-Za-z0-9_\-*.]+/.exec(cond.slice(i));
    if (!m) throw new SigmaUnsupported("condition-syntax", `condition '${cond}': unexpected '${c}'`);
    out.push({ t: "word", v: m[0] });
    i += m[0].length;
  }
  return out;
}

const RESERVED = new Set(["and", "or", "not", "of", "them", "1", "all", "any"]);

function parseCondition(text: string, selections: string[]): Cond {
  const toks = tokenize(text);
  let pos = 0;
  const peek = () => toks[pos];
  const word = (v: string) => peek()?.t === "word" && peek()!.v === v;

  const resolvePattern = (pattern: string): string[] => {
    if (pattern === "them") return selections.filter((s) => !s.startsWith("_"));
    if (!/^[A-Za-z0-9_\-*.]+$/.test(pattern)) throw new SigmaUnsupported("condition-syntax", `bad pattern '${pattern}'`);
    const rx = new RegExp("^" + pattern.split("*").map((p) => p.replace(/[.\-]/g, "\\$&")).join(".*") + "$");
    return selections.filter((s) => rx.test(s));
  };

  const parseOr = (): Cond => {
    const args = [parseAnd()];
    while (word("or")) {
      pos++;
      args.push(parseAnd());
    }
    return args.length === 1 ? args[0]! : { op: "or", args };
  };
  const parseAnd = (): Cond => {
    const args = [parseNot()];
    while (word("and")) {
      pos++;
      args.push(parseNot());
    }
    return args.length === 1 ? args[0]! : { op: "and", args };
  };
  const parseNot = (): Cond => {
    if (word("not")) {
      pos++;
      return { op: "not", arg: parseNot() };
    }
    return parseAtom();
  };
  const parseAtom = (): Cond => {
    const tk = peek();
    if (!tk) throw new SigmaInvalid(`condition '${text}': unexpected end`);
    if (tk.t === "(") {
      pos++;
      const inner = parseOr();
      if (peek()?.t !== ")") throw new SigmaInvalid(`condition '${text}': missing ')'`);
      pos++;
      return inner;
    }
    if (tk.t === ")") throw new SigmaInvalid(`condition '${text}': unexpected ')'`);
    const next = toks[pos + 1];
    if (next?.t === "word" && next.v === "of") {
      const q = tk.v;
      if (q !== "1" && q !== "all" && q !== "any") {
        throw new SigmaUnsupported("quantifier", `condition '${text}': quantifier '${q} of' is not supported`);
      }
      pos += 2;
      const pt = peek();
      if (!pt || pt.t !== "word") throw new SigmaInvalid(`condition '${text}': 'of' needs a pattern`);
      pos++;
      const names = resolvePattern(pt.v);
      if (names.length === 0) throw new SigmaInvalid(`condition '${text}': '${pt.v}' matches no selection`);
      return { op: "of", quant: q === "all" ? "all" : "1", pattern: pt.v, names };
    }
    if (RESERVED.has(tk.v)) throw new SigmaInvalid(`condition '${text}': unexpected '${tk.v}'`);
    if (!selections.includes(tk.v)) throw new SigmaInvalid(`condition '${text}': undefined selection '${tk.v}'`);
    pos++;
    return { op: "ref", name: tk.v };
  };

  const ast = parseOr();
  if (pos !== toks.length) throw new SigmaInvalid(`condition '${text}': unexpected '${toks[pos]!.v}'`);
  return ast;
}

// ------------------------------------------------------------------ rule

export function parseSigma(yamlText: string): SigmaRule {
  let docs;
  try {
    docs = parseAllDocuments(yamlText, { version: "1.1", uniqueKeys: true, prettyErrors: false });
  } catch (e) {
    throw new SigmaInvalid(`YAML parse error: ${(e as Error).message}`);
  }
  if (!Array.isArray(docs)) throw new SigmaInvalid("YAML parse error");
  const real = docs.filter((d) => d.contents !== null);
  if (real.length !== 1) {
    throw new SigmaUnsupported("multi-document", "multi-document rule collections are not supported");
  }
  const doc = real[0]!;
  if (doc.errors.length > 0) throw new SigmaInvalid(`YAML parse error: ${doc.errors[0]!.message}`);
  const obj = doc.toJS({ maxAliasCount: 100 }) as unknown;
  if (!isRecord(obj)) throw new SigmaInvalid("a Sigma rule must be a YAML map");
  return parseSigmaObject(obj);
}

export function parseSigmaObject(obj: Record<string, unknown>): SigmaRule {
  if (obj["correlation"] !== undefined || obj["type"] === "correlation") {
    throw new SigmaUnsupported("correlation", "correlation rules are not supported");
  }
  if (obj["filter"] !== undefined && obj["detection"] === undefined) {
    throw new SigmaUnsupported("filter-rule", "Sigma filter rules are not supported");
  }
  if (obj["action"] !== undefined) throw new SigmaUnsupported("action", "rule collection actions are not supported");
  const title = obj["title"];
  if (typeof title !== "string" || title.trim() === "") throw new SigmaInvalid("missing title");
  const det = obj["detection"];
  if (!isRecord(det)) throw new SigmaInvalid("missing detection");
  if (det["timeframe"] !== undefined) throw new SigmaUnsupported("timeframe", "timeframe is not supported");
  const condRaw = det["condition"];
  if (condRaw === undefined) throw new SigmaInvalid("missing detection.condition");
  const conds = Array.isArray(condRaw) ? condRaw : [condRaw];
  if (conds.length === 0 || !conds.every((c) => typeof c === "string")) throw new SigmaInvalid("condition must be a string or list of strings");
  const unknown = new Set<string>();
  const selections: Record<string, Selection> = {};
  const order: string[] = [];
  for (const [name, body] of Object.entries(det)) {
    if (name === "condition") continue;
    selections[name] = parseSelection(name, body, unknown);
    order.push(name);
  }
  if (order.length === 0) throw new SigmaInvalid("detection has no selections");
  const parsed = (conds as string[]).map((c) => parseCondition(c, order));
  const condition: Cond = parsed.length === 1 ? parsed[0]! : { op: "or", args: parsed };
  const ls = isRecord(obj["logsource"]) ? (obj["logsource"] as Record<string, unknown>) : {};
  const rawId = obj["id"];
  const optStr = (k: string) => (typeof obj[k] === "string" ? (obj[k] as string) : undefined);
  const out: SigmaRule = {
    id: typeof rawId === "string" && rawId !== "" ? rawId : `untitled:${title}`,
    title,
    tags: strList(obj["tags"]),
    references: strList(obj["references"]),
    falsepositives: strList(obj["falsepositives"]),
    logsource: {},
    selections,
    selectionOrder: order,
    condition,
    conditionText: conds as string[],
    unknownFields: [...unknown].sort(),
    raw: obj,
  };
  const status = optStr("status");
  const level = optStr("level");
  const description = optStr("description");
  const author = optStr("author");
  if (status !== undefined) out.status = status;
  if (level !== undefined) out.level = level;
  if (description !== undefined) out.description = description;
  if (author !== undefined) out.author = author;
  if (typeof ls["category"] === "string") out.logsource.category = ls["category"];
  if (typeof ls["product"] === "string") out.logsource.product = ls["product"];
  if (typeof ls["service"] === "string") out.logsource.service = ls["service"];
  return out;
}
