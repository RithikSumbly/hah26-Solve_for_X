// A parsed Sigma rule as a boolean formula over atoms, in negation normal form.
//
// An atom is one detection item: a predicate on one field's value, where the value is a string
// or absent (written here as bottom: the field is missing or null). Its language combines the
// item's values exactly as compile.ts does (a list is "any of", |all is "every one of", modifier
// expansions such as windash or base64offset are "any of"). fieldref is the one item that relates
// two fields; it is its own atom kind, solved in solve.ts.
//
// The event domain is explicit (Domain): which fields exist, which are always present, and which
// values a field can hold. SCHEMA_DOMAIN is CONTRACT section 3: Sysmon EID 1 with Image,
// CommandLine and UtcTime always present, numeric ids as decimal integers, and any field outside
// the schema absent (the engine evaluates such fields as absent; parse.ts records them).
import type { Cond, DetectionItem, Selection, SigmaRule, SigmaValue } from "../sigma/parse.ts";
import type { Pattern } from "../sigma/pattern.ts";
import { PROC_FIELDS } from "../types.ts";
import { canonicalIntegerMachine, globMachine, regexMachine } from "./automata.ts";
import { AlgebraUndecided } from "./errors.ts";
import { FALSE, type Lang, TRUE, land, langKey, lnot, lor, mlang } from "./lang.ts";

/** A predicate on one field: bottom says whether "absent" satisfies it, lang which strings do. */
export interface FieldPred {
  bottom: boolean;
  lang: Lang;
}

export interface FieldAtom {
  kind: "field";
  id: number;
  field: string;
  pred: FieldPred;
  key: string;
  /** The item as written, for reports. */
  text: string;
}

/** fieldref: both fields present and equal (after toLowerCase unless cased). */
export interface RefAtom {
  kind: "ref";
  id: number;
  a: string;
  b: string;
  cased: boolean;
  key: string;
  text: string;
}

export type Atom = FieldAtom | RefAtom;

export type Formula =
  | { t: "lit"; atom: Atom; pos: boolean }
  | { t: "and"; xs: Formula[] }
  | { t: "or"; xs: Formula[] }
  | { t: "const"; v: boolean };

export interface Domain {
  name: string;
  /** Fields an event may carry; any other field is always absent. */
  fields: ReadonlySet<string>;
  /** Fields every event carries. */
  required: ReadonlySet<string>;
  /** Extra constraint on a field's string values (numeric fields). */
  valueLang: ReadonlyMap<string, Lang>;
  /** Fields whose witness value is written back as a number. */
  numeric: ReadonlySet<string>;
}

const NUMERIC_FIELDS = new Set(["ProcessId", "ParentProcessId"]);

function schemaDomain(): Domain {
  return {
    name: "sysmon-eid1 (CONTRACT section 3)",
    fields: new Set<string>(PROC_FIELDS),
    required: new Set(["UtcTime", "Image", "CommandLine"]),
    valueLang: new Map([...NUMERIC_FIELDS].map((f) => [f, mlang(canonicalIntegerMachine())] as [string, Lang])),
    numeric: NUMERIC_FIELDS,
  };
}

export const SCHEMA_DOMAIN: Domain = /*#__PURE__*/ schemaDomain();

/** ProcEvent members outside the Sigma field schema: a rule naming one would read real event metadata. */
const META_FIELDS = new Set(["id", "_source", "_label", "_technique", "_split", "_count", "_mutation"]);

function checkFieldName(name: string): void {
  if (META_FIELDS.has(name)) {
    throw new AlgebraUndecided("metadata-field", `field ${name} is event metadata, which the engine would read from the event object`);
  }
  if (name in Object.prototype) {
    throw new AlgebraUndecided("prototype-field", `field ${name} resolves through the event object's prototype in the engine`);
  }
}

// ------------------------------------------------------------------ atoms

const ATOMS = new Map<string, Atom>();
let NEXT_ATOM = 0;

export function predKey(p: FieldPred): string {
  return (p.bottom ? "B" : "b") + langKey(p.lang);
}

export function fieldAtom(field: string, pred: FieldPred, text: string): FieldAtom {
  const key = `F:${field}:${predKey(pred)}`;
  const got = ATOMS.get(key);
  if (got) return got as FieldAtom;
  const a: FieldAtom = { kind: "field", id: NEXT_ATOM++, field, pred, key, text };
  ATOMS.set(key, a);
  return a;
}

function refAtom(x: string, y: string, cased: boolean, text: string): RefAtom {
  const [a, b] = x < y ? [x, y] : [y, x];
  const key = `R:${a}:${b}:${cased ? "c" : "i"}`;
  const got = ATOMS.get(key);
  if (got) return got as RefAtom;
  const r: RefAtom = { kind: "ref", id: NEXT_ATOM++, a, b, cased, key, text };
  ATOMS.set(key, r);
  return r;
}

export const predOr = (ps: FieldPred[]): FieldPred => ({ bottom: ps.some((p) => p.bottom), lang: lor(...ps.map((p) => p.lang)) });
export const predAnd = (ps: FieldPred[]): FieldPred => ({ bottom: ps.every((p) => p.bottom), lang: land(...ps.map((p) => p.lang)) });
export const predNot = (p: FieldPred): FieldPred => ({ bottom: !p.bottom, lang: lnot(p.lang) });

function valuePred(v: SigmaValue, fold: boolean): FieldPred {
  switch (v.kind) {
    case "str":
      return { bottom: false, lang: mlang(globMachine([v.pattern], fold)) };
    case "re":
      return { bottom: false, lang: mlang(regexMachine(v.source, v.flags)) };
    case "num": {
      // compile.ts: a number equals a numeric field or the string String(n), case-sensitively.
      const lit: Pattern = [{ k: "lit", s: String(v.n) }];
      return { bottom: false, lang: mlang(globMachine([lit], false)) };
    }
    case "null":
      return { bottom: true, lang: FALSE };
    case "exists":
      return v.want ? { bottom: false, lang: TRUE } : { bottom: true, lang: FALSE };
    case "fieldref":
      throw new Error("fieldref handled by itemFormula");
  }
}

/** Alternatives combined with "any of": every string value becomes one machine (one NFA union). */
function anyOf(alts: readonly SigmaValue[], fold: boolean): FieldPred {
  const strs: Pattern[] = [];
  const rest: FieldPred[] = [];
  for (const v of alts) {
    if (v.kind === "str") strs.push(v.pattern);
    else rest.push(valuePred(v, fold));
  }
  if (strs.length > 0) rest.unshift({ bottom: false, lang: mlang(globMachine(strs, fold)) });
  return predOr(rest);
}

function itemText(item: DetectionItem): string {
  const key = [item.field, ...item.modifiers].join("|");
  const vals = item.values.map((alts) => {
    const v = alts[0]!;
    switch (v.kind) {
      case "str": return JSON.stringify(v.pattern.map((p) => (p.k === "lit" ? p.s : p.k === "any" ? "*" : p.k === "one" ? "?" : `[${p.chars}]`)).join(""));
      case "re": return `/${v.source}/${v.flags}`;
      case "num": return String(v.n);
      case "null": return "null";
      case "exists": return String(v.want);
      case "fieldref": return v.field;
    }
  });
  return `${key}: ${vals.length === 1 ? vals[0] : `[${vals.join(", ")}]`}`;
}

/** The item's predicate on its field (not for fieldref items). */
export function itemPred(item: DetectionItem): FieldPred {
  const fold = !item.cased;
  if (!item.all) return anyOf(item.values.flat(), fold);
  return predAnd(item.values.map((alts) => anyOf(alts, fold)));
}

function itemFormula(item: DetectionItem, dom: Domain): Formula {
  checkFieldName(item.field);
  const field = item.known ? item.resolved : item.field;
  const text = itemText(item);
  const first = item.values[0]?.[0];
  if (first?.kind === "fieldref") {
    const lits: Formula[] = item.values.map((alts) => {
      const ors: Formula[] = alts.map((v) => {
        if (v.kind !== "fieldref") throw new Error("mixed fieldref item");
        checkFieldName(v.field);
        // A field outside the domain is always absent, and fieldref needs both fields present.
        if (!dom.fields.has(field) || !dom.fields.has(v.field)) return { t: "const", v: false };
        return { t: "lit", atom: refAtom(field, v.field, item.cased, text), pos: true };
      });
      return mkOr(ors);
    });
    return item.all ? mkAnd(lits) : mkOr(lits);
  }
  const pred = itemPred(item);
  if (!dom.fields.has(field)) return { t: "const", v: pred.bottom };
  return { t: "lit", atom: fieldAtom(field, pred, text), pos: true };
}

// ------------------------------------------------------------------ formulas

export function mkAnd(xs: Formula[]): Formula {
  const out: Formula[] = [];
  for (const x of xs) {
    if (x.t === "const") {
      if (!x.v) return { t: "const", v: false };
      continue;
    }
    if (x.t === "and") out.push(...x.xs);
    else out.push(x);
  }
  if (out.length === 0) return { t: "const", v: true };
  return out.length === 1 ? out[0]! : { t: "and", xs: out };
}

export function mkOr(xs: Formula[]): Formula {
  const out: Formula[] = [];
  for (const x of xs) {
    if (x.t === "const") {
      if (x.v) return { t: "const", v: true };
      continue;
    }
    if (x.t === "or") out.push(...x.xs);
    else out.push(x);
  }
  if (out.length === 0) return { t: "const", v: false };
  return out.length === 1 ? out[0]! : { t: "or", xs: out };
}

export function negate(f: Formula): Formula {
  switch (f.t) {
    case "const": return { t: "const", v: !f.v };
    case "lit": return { t: "lit", atom: f.atom, pos: !f.pos };
    case "and": return mkOr(f.xs.map(negate));
    case "or": return mkAnd(f.xs.map(negate));
  }
}

function selectionFormula(sel: Selection, dom: Domain): Formula {
  if (sel.kind === "map") return mkAnd(sel.items.map((it) => itemFormula(it, dom)));
  return mkOr(sel.maps.map((m) => selectionFormula(m, dom)));
}

export function condFormula(c: Cond, sels: Record<string, Formula>): Formula {
  switch (c.op) {
    case "ref": return sels[c.name]!;
    case "not": return negate(condFormula(c.arg, sels));
    case "and": return mkAnd(c.args.map((x) => condFormula(x, sels)));
    case "or": return mkOr(c.args.map((x) => condFormula(x, sels)));
    case "of": {
      const xs = c.names.map((n) => sels[n]!);
      return c.quant === "all" ? mkAnd(xs) : mkOr(xs);
    }
  }
}

export function selectionFormulas(rule: SigmaRule, dom: Domain): Record<string, Formula> {
  const sels: Record<string, Formula> = {};
  for (const name of rule.selectionOrder) sels[name] = selectionFormula(rule.selections[name]!, dom);
  return sels;
}

/** The rule's detection as a formula (throws AlgebraUndecided for a field the domain cannot model). */
export function ruleFormula(rule: SigmaRule, dom: Domain = SCHEMA_DOMAIN): Formula {
  return condFormula(rule.condition, selectionFormulas(rule, dom));
}

/**
 * Merge every group of sibling literals on the same field into one literal whose predicate is
 * their boolean combination: a field's sub-question is then one product automaton, and the
 * search below branches only where the formula really spans several fields.
 */
export function simplify(f: Formula): Formula {
  if (f.t !== "and" && f.t !== "or") return f;
  const kids = f.xs.map(simplify);
  const flat = f.t === "and" ? mkAnd(kids) : mkOr(kids);
  if (flat.t !== f.t) return flat;
  const byField = new Map<string, { atom: FieldAtom; pos: boolean }[]>();
  const rest: Formula[] = [];
  for (const x of flat.xs) {
    if (x.t === "lit" && x.atom.kind === "field") {
      const list = byField.get(x.atom.field);
      const lit = { atom: x.atom, pos: x.pos };
      if (list) list.push(lit);
      else byField.set(x.atom.field, [lit]);
    } else rest.push(x);
  }
  const merged: Formula[] = [];
  for (const [field, lits] of byField) {
    if (lits.length === 1) {
      merged.push({ t: "lit", atom: lits[0]!.atom, pos: lits[0]!.pos });
      continue;
    }
    const preds = lits.map((l) => (l.pos ? l.atom.pred : predNot(l.atom.pred)));
    const pred = f.t === "and" ? predAnd(preds) : predOr(preds);
    const text = lits.map((l) => (l.pos ? l.atom.text : `not ${l.atom.text}`)).join(f.t === "and" ? " and " : " or ");
    merged.push({ t: "lit", atom: fieldAtom(field, pred, text), pos: true });
  }
  return f.t === "and" ? mkAnd([...merged, ...rest]) : mkOr([...merged, ...rest]);
}

/** Number of literal occurrences (a size measure for reports and for choosing small narrowings). */
export function formulaSize(f: Formula): number {
  if (f.t === "lit") return 1;
  if (f.t === "const") return 0;
  return f.xs.reduce((n, x) => n + formulaSize(x), 0);
}
