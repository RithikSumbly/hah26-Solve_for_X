// Render a genome (AND of clauses, each an OR of detection items) as an idiomatic Sigma rule.
// The output is parsed back by parseSigma before any candidate is evaluated, so the YAML is
// the single source of truth for what a candidate does.
import type { Clause, Gene, Genome, WinnerCondition } from "../types.ts";
import { encodeSigmaLiteral } from "./pattern.ts";

// Control characters and the two Unicode line separators cannot sit in a single-quoted YAML scalar.
const NEEDS_DOUBLE_QUOTES = new RegExp("[\\x00-\\x08\\x0a-\\x1f\\x7f" + String.fromCharCode(0x2028, 0x2029) + "]");

/** YAML scalar: single-quoted unless the text needs escapes, then JSON-style double-quoted. */
export function yamlScalar(s: string): string {
  if (NEEDS_DOUBLE_QUOTES.test(s)) return JSON.stringify(s);
  return "'" + s.replace(/'/g, "''") + "'";
}

/**
 * A field-comparison gene: OriginalFileName is <value> while the Image file name is not. It is
 * kept as a Gene with the marker modifier "mismatch" and one program name per value, and rendered
 * as plain Sigma (a selection on OriginalFileName and a filter on Image|endswith, joined by
 * "selection and not filter"), so the engine's matcher and pySigma evaluate it the same way. The
 * fieldref modifier is not used: it compares whole field values, and an Image path is never equal
 * to a bare file name.
 */
export const MISMATCH = "mismatch";
export const isMismatchGene = (g: Gene): boolean => g.field === "OriginalFileName" && g.modifiers.includes(MISMATCH);
export const hasMismatch = (g: Genome): boolean => g.clauses.some((c) => c.genes.some(isMismatchGene));

export function geneKey(g: Gene): string {
  return [g.field, ...g.modifiers].join("|");
}

/** Values are written verbatim for re (a regex), and Sigma-escaped otherwise. */
export function geneValueText(g: Gene, v: string): string {
  return g.modifiers.includes("re") ? v : encodeSigmaLiteral(v);
}

export function canonicalGenomeKey(g: Genome): string {
  const clauses = g.clauses
    .map((c) => c.genes.map((x) => `${geneKey(x)}=${JSON.stringify([...x.values].sort())}`).sort().join(" OR "))
    .sort();
  return clauses.join(" AND ");
}

export function genomeComplexity(g: Genome): { complexity: number; genes: number; values: number } {
  let genes = 0;
  let values = 0;
  let c = 0;
  for (const cl of g.clauses) {
    for (const x of cl.genes) {
      genes++;
      values += x.values.length;
      c += 1 + 0.25 * (x.values.length - 1);
      if (x.modifiers.includes("re")) c += 0.5;
      if (x.modifiers.includes("base64offset")) c += 0.5;
    }
  }
  return { complexity: c, genes, values };
}

function andable(g: Gene): boolean {
  return g.values.length === 1 || g.modifiers.includes("all");
}

interface Rendered {
  detection: string;
  condition: string;
}

function renderGeneLines(g: Gene, indent: string, listItem: boolean): string[] {
  const key = geneKey(g);
  const lead = listItem ? `${indent}- ` : indent;
  const cont = listItem ? `${indent}  ` : indent;
  if (g.values.length === 1) return [`${lead}${key}: ${yamlScalar(geneValueText(g, g.values[0]!))}`];
  return [`${lead}${key}:`, ...g.values.map((v) => `${cont}    - ${yamlScalar(geneValueText(g, v))}`)];
}

function renderDetection(genome: Genome): Rendered {
  const main: Gene[] = [];
  const extra: Clause[] = [];
  for (const cl of genome.clauses) {
    if (cl.genes.length === 1 && !isMismatchGene(cl.genes[0]!)) {
      const g = cl.genes[0]!;
      const existing = main.find((m) => geneKey({ ...m, modifiers: m.modifiers.filter((x) => x !== "all") }) === geneKey({ ...g, modifiers: g.modifiers.filter((x) => x !== "all") }));
      if (existing && andable(existing) && andable(g) && !g.modifiers.includes("re") && !existing.modifiers.includes("exists")) {
        const mods = existing.modifiers.includes("all") ? existing.modifiers : [...existing.modifiers, "all"];
        const merged: Gene = { field: existing.field, modifiers: mods, values: [...existing.values, ...g.values] };
        main[main.indexOf(existing)] = merged;
      } else if (main.some((m) => geneKey(m) === geneKey(g))) {
        extra.push(cl);
      } else {
        main.push(g);
      }
    } else {
      extra.push(cl);
    }
  }
  const lines: string[] = [];
  const names: string[] = [];
  if (main.length > 0) {
    lines.push("  selection:");
    for (const g of main) lines.push(...renderGeneLines(g, "    ", false));
    names.push("selection");
  }
  let pair = 0;
  extra.forEach((cl, i) => {
    const plain = cl.genes.filter((g) => !isMismatchGene(g));
    const mism = cl.genes.filter(isMismatchGene);
    const terms: string[] = [];
    if (plain.length > 0) {
      const name = `selection_alt${i + 1}`;
      lines.push(`  ${name}:`);
      for (const g of plain) lines.push(...renderGeneLines(g, "    ", true));
      terms.push(name);
    }
    for (const g of mism) {
      for (const v of g.values) {
        pair++;
        lines.push(`  mismatch${pair}:`, `    OriginalFileName: ${yamlScalar(encodeSigmaLiteral(v))}`);
        lines.push(`  filter_mismatch${pair}:`, `    Image|endswith: ${yamlScalar(encodeSigmaLiteral("\\" + v))}`);
        terms.push(`(mismatch${pair} and not filter_mismatch${pair})`);
      }
    }
    names.push(terms.length > 1 ? `(${terms.join(" or ")})` : terms[0]!);
  });
  return { detection: lines.join("\n"), condition: names.join(" and ") };
}

export interface RuleMeta {
  id: string;
  title: string;
  description: string;
  author: string;
  tags: string[];
  level: "low" | "medium" | "high" | "critical";
  falsepositives: string[];
  references?: string[];
}

export function renderRule(meta: RuleMeta, genome: Genome): string {
  const d = renderDetection(genome);
  const out = [
    `title: ${yamlScalar(meta.title)}`,
    `id: ${meta.id}`,
    `status: experimental`,
    `description: ${yamlScalar(meta.description)}`,
    `author: ${yamlScalar(meta.author)}`,
  ];
  if (meta.references && meta.references.length > 0) {
    out.push("references:", ...meta.references.map((r) => `  - ${yamlScalar(r)}`));
  }
  if (meta.tags.length > 0) out.push("tags:", ...meta.tags.map((t) => `  - ${t}`));
  out.push(
    "logsource:",
    "  category: process_creation",
    "  product: windows",
    "detection:",
    d.detection,
    `  condition: ${d.condition}`,
    "falsepositives:",
    ...(meta.falsepositives.length > 0 ? meta.falsepositives : ["Unknown"]).map((f) => `  - ${yamlScalar(f)}`),
    `level: ${meta.level}`,
  );
  return out.join("\n") + "\n";
}

const MOD_TEXT: Record<string, string> = {
  contains: "contains",
  startswith: "starts with",
  endswith: "ends with",
  re: "matches",
  windash: "(any dash)",
  base64offset: "(base64 at any offset)",
  wide: "(UTF-16LE)",
  all: "",
  i: "",
  cased: "(case-sensitive)",
};

export function geneText(g: Gene): string {
  if (isMismatchGene(g)) return `OriginalFileName is ${g.values.map((v) => JSON.stringify(v)).join(" or ")} but the Image file name is not`;
  const mods = g.modifiers.map((m) => MOD_TEXT[m] ?? m).filter(Boolean);
  const verb = mods.length > 0 ? mods.join(" ") : "is";
  const joiner = g.modifiers.includes("all") ? " and " : " or ";
  return `${g.field} ${verb} ${g.values.map((v) => JSON.stringify(v)).join(joiner)}`;
}

export function winnerConditions(genome: Genome): WinnerCondition[] {
  const out: WinnerCondition[] = [];
  genome.clauses.forEach((cl, ci) => {
    cl.genes.forEach((g, gi) => {
      out.push({
        id: `c${ci + 1}${cl.genes.length > 1 ? String.fromCharCode(97 + gi) : ""}`,
        field: g.field,
        modifiers: g.modifiers,
        values: g.values,
        any: !g.modifiers.includes("all"),
        text: geneText(g) + (cl.genes.length > 1 && gi < cl.genes.length - 1 ? ", or" : ""),
      });
    });
  });
  return out;
}
