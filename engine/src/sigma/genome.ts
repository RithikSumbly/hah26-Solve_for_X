// Read a genome (AND of clauses, each an OR of detection items) back out of a Sigma rule that
// renderRule wrote. Used to re-enter selection from a memory antibody when only its YAML was kept.
// Anything renderRule cannot have produced (wildcards in a value, "or"/"not" conditions, "1 of")
// is refused with SigmaUnsupported rather than approximated.
import type { Clause, Gene, Genome } from "../types.ts";
import { SigmaUnsupported } from "./errors.ts";
import { parseSigma } from "./parse.ts";
import { isPlain, parseSigmaString, plainText } from "./pattern.ts";

function literal(value: unknown, re: boolean, where: string): string {
  if (typeof value === "number") return String(value);
  if (typeof value !== "string") throw new SigmaUnsupported(`memory genome: ${where} holds a non-string value`, "memory-genome");
  if (re) return value;
  const p = parseSigmaString(value);
  if (!isPlain(p)) throw new SigmaUnsupported(`memory genome: ${where} uses a wildcard, which a bred rule never does`, "memory-genome");
  return p.length === 0 ? "" : plainText(p);
}

function genesOfMap(map: Record<string, unknown>, where: string): { clauses: Clause[]; genes: Gene[] } {
  const clauses: Clause[] = [];
  const genes: Gene[] = [];
  for (const [key, raw] of Object.entries(map)) {
    const [field, ...mods] = key.split("|");
    if (!field) throw new SigmaUnsupported(`memory genome: empty field in ${where}`, "memory-genome");
    const all = mods.includes("all");
    const modifiers = mods.filter((m) => m !== "all");
    const re = modifiers.includes("re");
    const values = (Array.isArray(raw) ? raw : [raw]).map((v, i) => literal(v, re, `${where}.${key}[${i}]`));
    if (all) {
      // renderRule merges single-value conditions on one field into "|all": each value is its own AND clause.
      for (const v of values) clauses.push({ genes: [{ field, modifiers, values: [v] }] });
    } else {
      const g: Gene = { field, modifiers, values };
      genes.push(g);
      clauses.push({ genes: [g] });
    }
  }
  return { clauses, genes };
}

/** Split on a keyword at parenthesis depth 0. */
function splitTop(text: string, word: "and" | "or"): string[] {
  const parts: string[] = [];
  let depth = 0;
  let start = 0;
  const rx = new RegExp(`^\\s${word}\\s`, "i");
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (depth === 0 && c === " " && rx.test(text.slice(i))) {
      parts.push(text.slice(start, i).trim());
      start = i + word.length + 2;
      i = start - 1;
    }
  }
  parts.push(text.slice(start).trim());
  return parts;
}

const unwrap = (t: string): string => {
  let s = t.trim();
  while (s.startsWith("(") && s.endsWith(")") && splitTop(s.slice(1, -1), "and").length >= 1 && balanced(s.slice(1, -1))) s = s.slice(1, -1).trim();
  return s;
};
function balanced(t: string): boolean {
  let d = 0;
  for (const c of t) {
    if (c === "(") d++;
    else if (c === ")" && --d < 0) return false;
  }
  return d === 0;
}

/** A renamed-binary pair as renderRule writes it: "mismatchN and not filter_mismatchN". */
function mismatchGene(term: string, det: Record<string, unknown>): Gene | null {
  const m = /^(mismatch\d+)\s+and\s+not\s+(filter_mismatch\d+)$/i.exec(unwrap(term));
  if (!m) return null;
  const sel = det[m[1]!] as Record<string, unknown> | undefined;
  const flt = det[m[2]!] as Record<string, unknown> | undefined;
  const ofn = sel?.["OriginalFileName"];
  const img = flt?.["Image|endswith"];
  if (typeof ofn !== "string" || typeof img !== "string") throw new SigmaUnsupported(`memory genome: ${term} is not a renamed-binary pair`, "memory-genome");
  const value = literal(ofn, false, m[1]!);
  if (literal(img, false, m[2]!) !== "\\" + value) throw new SigmaUnsupported(`memory genome: ${m[2]} does not filter the file name ${value}`, "memory-genome");
  return { field: "OriginalFileName", modifiers: ["mismatch"], values: [value] };
}

/** The genome of a rule written by renderRule. Throws SigmaUnsupported for any other shape. */
export function genomeFromYaml(yaml: string): Genome {
  const rule = parseSigma(yaml);
  const det = (rule.raw as { detection?: Record<string, unknown> }).detection ?? {};
  const cond = det.condition;
  const condText = Array.isArray(cond) ? (cond.length === 1 ? cond[0] : null) : cond;
  if (typeof condText !== "string") throw new SigmaUnsupported("memory genome: the condition must be one expression", "memory-genome");
  const names = splitTop(condText.trim(), "and");
  const clauses: Clause[] = [];
  const selectionClause = (name: string): Clause[] => {
    const sel = det[name];
    if (Array.isArray(sel)) {
      // A list of one-key maps: one clause whose detection items are alternatives (OR).
      const genes: Gene[] = [];
      sel.forEach((m, i) => {
        if (!m || typeof m !== "object" || Array.isArray(m)) throw new SigmaUnsupported(`memory genome: ${name}[${i}] is not a map`, "memory-genome");
        const got = genesOfMap(m as Record<string, unknown>, `${name}[${i}]`);
        if (got.genes.length !== got.clauses.length) throw new SigmaUnsupported(`memory genome: ${name}[${i}] uses |all inside an alternative`, "memory-genome");
        genes.push(...got.genes);
      });
      return [{ genes }];
    }
    if (sel && typeof sel === "object") return genesOfMap(sel as Record<string, unknown>, name).clauses;
    throw new SigmaUnsupported(`memory genome: selection ${name} is missing`, "memory-genome");
  };
  for (const term of names) {
    if (/^[A-Za-z0-9_]+$/.test(term)) {
      clauses.push(...selectionClause(term));
      continue;
    }
    const pair = mismatchGene(term, det);
    if (pair) {
      clauses.push({ genes: [pair] });
      continue;
    }
    // "(alt1 or (mismatchN and not filter_mismatchN) or ...)": one clause of alternatives.
    const alts = term.startsWith("(") ? splitTop(unwrap(term), "or") : [];
    if (alts.length < 2) throw new SigmaUnsupported(`memory genome: condition "${condText}" is not an AND of selections`, "memory-genome");
    const genes: Gene[] = [];
    for (const alt of alts) {
      const g = mismatchGene(alt, det);
      if (g) genes.push(g);
      else if (/^[A-Za-z0-9_]+$/.test(alt)) {
        const cl = selectionClause(alt);
        if (cl.length !== 1) throw new SigmaUnsupported(`memory genome: ${alt} is not a list of alternatives`, "memory-genome");
        genes.push(...cl[0]!.genes);
      } else throw new SigmaUnsupported(`memory genome: condition "${condText}" is not an AND of selections`, "memory-genome");
    }
    clauses.push({ genes });
  }
  return { clauses };
}
