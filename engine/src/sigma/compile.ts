// Compile a parsed Sigma rule into closures over an EventView. Literal values are lowercased
// once at compile time; event fields are lowercased once per event by the view.
import type { ProcEvent } from "../types.ts";
import { LinearRegex } from "./linre.ts";
import { compileMultiContains, compilePattern } from "./pattern.ts";
import type { Cond, DetectionItem, Selection, SigmaRule, SigmaValue } from "./parse.ts";
import { EventView } from "./view.ts";

export type ViewTest = (v: EventView) => boolean;

export interface CompiledRule {
  id: string;
  title: string;
  level?: string;
  rule: SigmaRule;
  /** Evaluate on a raw event (allocates a view; use testView inside loops over many rules). */
  test(e: ProcEvent): boolean;
  testView(v: EventView): boolean;
}

function compileValue(val: SigmaValue, field: string, cased: boolean): ViewTest {
  switch (val.kind) {
    case "null":
      return (v) => v.raw(field) === undefined || v.raw(field) === null;
    case "exists":
      return val.want
        ? (v) => v.raw(field) !== undefined && v.raw(field) !== null
        : (v) => v.raw(field) === undefined || v.raw(field) === null;
    case "fieldref": {
      // Equality with another field of the same event; an absent field never equals anything.
      const other = val.field;
      if (cased) {
        return (v) => {
          const a = v.str(field);
          return a !== null && a === v.str(other);
        };
      }
      return (v) => {
        const a = v.lower(field);
        return a !== null && a === v.lower(other);
      };
    }
    case "num": {
      const n = val.n;
      const ns = String(n);
      return (v) => {
        const x = v.raw(field);
        if (typeof x === "number") return x === n;
        if (typeof x === "string") return x === ns;
        return false;
      };
    }
    case "re": {
      // Linear-time engine: a crafted field can never make a rule backtrack (security review C1).
      const rx = new LinearRegex(val.source, val.flags);
      return (v) => {
        const s = v.str(field);
        return s !== null && rx.test(s);
      };
    }
    case "str": {
      const t = compilePattern(val.pattern, !cased);
      if (cased) {
        return (v) => {
          const s = v.str(field);
          return s !== null && t(s);
        };
      }
      return (v) => {
        const s = v.lower(field);
        return s !== null && t(s);
      };
    }
  }
}

/** The literal of a contains pattern (any, lit, any), or null. */
function containsLiteral(val: SigmaValue): string | null {
  if (val.kind !== "str") return null;
  const p = val.pattern;
  return p.length === 3 && p[0]!.k === "any" && p[1]!.k === "lit" && p[2]!.k === "any" ? p[1]!.s : null;
}

function compileItem(item: DetectionItem): ViewTest {
  // Many plain contains values (OR): one pass over long fields instead of one scan per value.
  if (!item.all && item.values.length >= 8 && item.values.every((alts) => alts.length === 1 && containsLiteral(alts[0]!) !== null)) {
    const test = compileMultiContains(item.values.map((alts) => containsLiteral(alts[0]!)!), !item.cased);
    const field = item.resolved;
    if (item.cased) {
      return (v) => {
        const s = v.str(field);
        return s !== null && test(s);
      };
    }
    return (v) => {
      const s = v.lower(field);
      return s !== null && test(s);
    };
  }
  const groups = item.values.map((alts) => {
    const tests = alts.map((a) => compileValue(a, item.resolved, item.cased));
    return tests.length === 1 ? tests[0]! : (v: EventView) => tests.some((t) => t(v));
  });
  if (groups.length === 1) return groups[0]!;
  if (item.all) return (v) => groups.every((g) => g(v));
  return (v) => groups.some((g) => g(v));
}

function compileSelection(sel: Selection): ViewTest {
  if (sel.kind === "map") {
    const items = sel.items.map(compileItem);
    if (items.length === 1) return items[0]!;
    return (v) => {
      for (const it of items) if (!it(v)) return false;
      return true;
    };
  }
  const maps = sel.maps.map(compileSelection);
  return (v) => {
    for (const m of maps) if (m(v)) return true;
    return false;
  };
}

function compileCond(c: Cond, sels: Record<string, ViewTest>): ViewTest {
  switch (c.op) {
    case "ref":
      return sels[c.name]!;
    case "not": {
      const a = compileCond(c.arg, sels);
      return (v) => !a(v);
    }
    case "and": {
      const args = c.args.map((x) => compileCond(x, sels));
      return (v) => {
        for (const a of args) if (!a(v)) return false;
        return true;
      };
    }
    case "or": {
      const args = c.args.map((x) => compileCond(x, sels));
      return (v) => {
        for (const a of args) if (a(v)) return true;
        return false;
      };
    }
    case "of": {
      const args = c.names.map((n) => sels[n]!);
      if (c.quant === "all") {
        return (v) => {
          for (const a of args) if (!a(v)) return false;
          return true;
        };
      }
      return (v) => {
        for (const a of args) if (a(v)) return true;
        return false;
      };
    }
  }
}

export function compileRule(rule: SigmaRule): CompiledRule {
  const sels: Record<string, ViewTest> = {};
  for (const name of rule.selectionOrder) sels[name] = compileSelection(rule.selections[name]!);
  const top = compileCond(rule.condition, sels);
  const out: CompiledRule = {
    id: rule.id,
    title: rule.title,
    rule,
    test: (e) => top(new EventView(e)),
    testView: top,
  };
  if (rule.level !== undefined) out.level = rule.level;
  return out;
}

/** CONTRACT section 4: compile(rule) returns a predicate over events. */
export function compile(rule: SigmaRule): (e: ProcEvent) => boolean {
  return compileRule(rule).test;
}

/** Ids of rules that fire on the event (CONTRACT section 4: knownBy). */
export function knownBy(rules: readonly CompiledRule[], e: ProcEvent | EventView): string[] {
  const v = e instanceof EventView ? e : new EventView(e);
  const out: string[] = [];
  for (const r of rules) if (r.testView(v)) out.push(r.id);
  return out;
}

export { EventView };
