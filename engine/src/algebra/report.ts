// Plain-data and plain-text views of algebra results, shared by the CLI, the bench, the service and
// the console. Browser-safe.
import type { Coverage, Narrowing, PairVerdict, QueryResult, RuleRef, RulesetReport, WitnessEvent } from "./relate.ts";

/** A witness as JSON: the fields it sets (others are absent) and what the engine fired on it. */
export interface WitnessJson {
  fields: Record<string, string | number>;
  fires?: { a: boolean; b: boolean };
}

export type QueryJson = { result: "unsat" } | { result: "sat"; witness: WitnessJson } | { result: "undecided"; code: string; reason: string };

export interface PairJson {
  rule: RuleRef;
  relation: PairVerdict["relation"];
  /** For "subsumed-by" and "equivalent" nothing; otherwise an event the candidate fires and this rule does not. */
  candidateOnly?: QueryJson;
  /** An event this rule fires and the candidate does not (absent when the candidate covers the rule). */
  ruleOnly?: QueryJson;
  /** An event both fire (overlaps). */
  both?: QueryJson;
  ms: number;
}

export interface NarrowingJson {
  rule: RuleRef;
  exclusion: string;
  size: number;
  related: Narrowing["related"];
  benignWitness: WitnessJson;
  removesOverlap: boolean;
  keeps: QueryJson;
  seedsKept: Narrowing["seedsKept"];
  /** The condition to ship instead, in Sigma syntax, with the added selection copied from the rule. */
  narrowedCondition: string;
  addedSelection: { name: string; body: unknown };
}

export interface ReportJson {
  candidate: RulesetReport["candidate"];
  domain: string;
  compared: number;
  unmodelled: RulesetReport["unmodelled"];
  counts: { subsumedBy: number; equivalent: number; subsumes: number; overlaps: number; disjoint: number; undecided: number };
  subsumedBy: PairJson[];
  equivalent: PairJson[];
  subsumes: PairJson[];
  overlaps: PairJson[];
  disjoint: RuleRef[];
  undecided: PairJson[];
  coverage: (Omit<Coverage, "witness"> & { witness?: WitnessJson }) | null;
  narrowings: NarrowingJson[];
  ms: number;
  faults: number;
}

export function witnessJson(w: WitnessEvent, fires?: { a: boolean; b: boolean }): WitnessJson {
  return fires ? { fields: w.fields, fires } : { fields: w.fields };
}

export function queryJson(q: QueryResult): QueryJson {
  if (q.result === "sat") return { result: "sat", witness: witnessJson(q.witness, q.fires) };
  if (q.result === "undecided") return { result: "undecided", code: q.code, reason: q.reason };
  return { result: "unsat" };
}

/** A verdict from the candidate's side (the candidate is rule A of the pair). */
export function pairJson(v: PairVerdict, limitWitnesses = true): PairJson {
  const out: PairJson = { rule: v.b, relation: v.relation, ms: Math.round(v.ms * 1000) / 1000 };
  const keep = !limitWitnesses || v.relation !== "overlaps";
  if (v.bCoversA.result !== "unsat" && keep) out.candidateOnly = queryJson(v.bCoversA);
  if (v.aCoversB.result !== "unsat" && keep) out.ruleOnly = queryJson(v.aCoversB);
  if (v.overlap.result === "sat" || v.overlap.result === "undecided") out.both = queryJson(v.overlap);
  return out;
}

export function narrowingJson(n: Narrowing): NarrowingJson {
  // The candidate's own condition as written (derived rules keep the candidate's raw document).
  const det = n.narrowed.raw["detection"] as Record<string, unknown> | undefined;
  const c = det?.["condition"];
  const original = typeof c === "string" ? c : Array.isArray(c) ? (c as string[]).map((x) => `(${x})`).join(" or ") : "selection";
  return {
    rule: n.rule,
    exclusion: n.exclusion,
    size: n.size,
    related: n.related,
    benignWitness: witnessJson(n.benignWitness),
    removesOverlap: n.removesOverlap,
    keeps: queryJson(n.keeps),
    seedsKept: n.seedsKept,
    narrowedCondition: `(${original}) and not __sigmahq_${n.exclusion}`,
    addedSelection: { name: `__sigmahq_${n.exclusion}`, body: n.exclusionBody },
  };
}

/** The whole report as plain JSON. Overlaps keep their rule and one witness firing both; pass all=false to cap the list. */
export function reportJson(r: RulesetReport, opts: { maxOverlaps?: number } = {}): ReportJson {
  const cap = opts.maxOverlaps ?? Infinity;
  return {
    candidate: r.candidate,
    domain: r.domain,
    compared: r.compared,
    unmodelled: r.unmodelled,
    counts: { subsumedBy: r.subsumedBy.length, equivalent: r.equivalent.length, subsumes: r.subsumes.length, overlaps: r.overlaps.length, disjoint: r.disjoint.length, undecided: r.undecided.length },
    subsumedBy: r.subsumedBy.map((v) => pairJson(v)),
    equivalent: r.equivalent.map((v) => pairJson(v)),
    subsumes: r.subsumes.map((v) => pairJson(v)),
    overlaps: r.overlaps.slice(0, cap).map((v) => pairJson(v)),
    disjoint: r.disjoint,
    undecided: r.undecided.map((v) => pairJson(v, false)),
    coverage: r.coverage ? { ...r.coverage, ...(r.coverage.witness ? { witness: witnessJson(r.coverage.witness) } : {}) } : null,
    narrowings: r.narrowings.map(narrowingJson),
    ms: Math.round(r.ms),
    faults: r.faults,
  };
}

// ------------------------------------------------------------------ text

/** Show a value with its backslashes as written (Windows paths stay readable); invisible characters escaped. */
export function showValue(v: string | number): string {
  if (typeof v === "number") return String(v);
  let out = "";
  for (const ch of v) {
    const c = ch.codePointAt(0)!;
    if (ch === '"') out += '\\"';
    else if (c < 0x20 || (c >= 0x7f && c < 0xa0) || (c >= 0xd800 && c <= 0xdfff) || c === 0x2028 || c === 0x2029 || c === 0xfeff || (c >= 0x200b && c <= 0x200f)) out += `\\u{${c.toString(16)}}`;
    else out += ch;
  }
  return `"${out}"`;
}

export function showWitness(fields: Record<string, string | number>): string {
  const keys = Object.keys(fields);
  if (keys.length === 0) return "(every field absent)";
  return keys.map((k) => `${k}=${showValue(fields[k]!)}`).join("  ");
}

const fired = (b: boolean) => (b ? "fires" : "does not fire");

function witnessLine(q: QueryResult, who: { a: string; b: string }): string {
  if (q.result === "sat") return `witness  ${showWitness(q.witness.fields)}   engine: ${who.a} ${fired(q.fires.a)}, ${who.b} ${fired(q.fires.b)}`;
  if (q.result === "undecided") return `undecided (${q.code}): ${q.reason}`;
  return "none";
}

/** Human-readable report lines for one candidate against a rule set. */
export function formatReport(r: RulesetReport, opts: { all?: boolean; source?: string; show?: number } = {}): string[] {
  const show = opts.all ? Infinity : opts.show ?? 5;
  const L: string[] = [];
  const who = { a: "candidate", b: "rule" };
  L.push(`Rule algebra (domain: ${r.domain})`);
  L.push(`Candidate  ${r.candidate.id}  ${r.candidate.title}`);
  if (r.candidate.undecided) L.push(`           not modelled (${r.candidate.undecided.code}): ${r.candidate.undecided.reason}`);
  else L.push(`           ${r.candidate.empty === true ? "can never fire (decided)" : r.candidate.empty === false ? "can fire" : "satisfiability undecided"}`);
  const modelled = r.compared;
  L.push(`Against    ${modelled + r.unmodelled.length} rules${opts.source ? ` from ${opts.source}` : ""} (${modelled} modelled, ${r.unmodelled.length} not), ${(r.ms / 1000).toFixed(2)} s, ${modelled > 0 ? (r.ms / modelled).toFixed(2) : "0"} ms per rule`);
  for (const u of r.unmodelled.slice(0, show)) L.push(`  not modelled ${u.id}: ${u.reason}`);
  L.push("");
  const block = (title: string, vs: PairVerdict[], line: (v: PairVerdict) => string[]) => {
    L.push(`${title}: ${vs.length === 0 ? "none" : vs.length}`);
    for (const v of vs.slice(0, show)) {
      L.push(`  ${v.b.id}  ${v.b.title}`);
      for (const x of line(v)) L.push(`      ${x}`);
    }
    if (vs.length > show) L.push(`  ... ${vs.length - show} more (--all lists every one)`);
  };
  block("Duplicate of (the rule matches every event the candidate matches: do not ship)", r.subsumedBy, (v) => [`proof of strictness, ${witnessLine(v.aCoversB, who)}`]);
  block("Equivalent to (same events, decided)", r.equivalent, () => []);
  block("Strict generalisation of (the candidate matches every event the rule matches, and more)", r.subsumes, (v) => [`new beyond the rule, ${witnessLine(v.bCoversA, who)}`]);
  block("Overlaps (some event fires both)", r.overlaps, (v) => [witnessLine(v.overlap, who)]);
  L.push(`Disjoint (no event fires both, decided): ${r.disjoint.length === 0 ? "none" : r.disjoint.length}`);
  for (const d of r.disjoint.slice(0, show)) L.push(`  ${d.id}  ${d.title}`);
  if (r.disjoint.length > show) L.push(`  ... ${r.disjoint.length - show} more`);
  block("Undecided", r.undecided, (v) => [v.aCoversB, v.bCoversA, v.overlap].filter((q) => q.result === "undecided").map((q) => witnessLine(q, who)).slice(0, 1));
  L.push("");
  L.push(coverageLine(r.coverage, modelled));
  if (r.coverage?.witness) L.push(`  witness  ${showWitness(r.coverage.witness.fields)}`);
  L.push(`Narrowing from SigmaHQ's own exclusions: ${r.narrowings.length === 0 ? "none applies" : r.narrowings.length}`);
  for (const n of r.narrowings.slice(0, show)) {
    L.push(`  add "not ${n.exclusion}" from ${n.rule.id} (${n.rule.title}), ${n.size} condition${n.size === 1 ? "" : "s"}, related by ${n.related}`);
    L.push(`      benign witness  ${showWitness(n.benignWitness.fields)}   (the rule's authors exclude it; the candidate fires on it)`);
    L.push(`      removes that overlap: ${n.removesOverlap ? "yes (decided)" : "no"}; narrowed rule still fires: ${n.keeps.result === "sat" ? "yes" : n.keeps.result}${n.seedsKept ? `; incident events kept ${n.seedsKept.kept} of ${n.seedsKept.of}` : ""}`);
  }
  if (r.narrowings.length > show) L.push(`  ... ${r.narrowings.length - show} more`);
  L.push(`Engine disagreements with a witness: ${r.faults}`);
  return L;
}

export function coverageLine(c: Coverage | null, rules: number): string {
  if (!c) return "Union coverage: not computed";
  switch (c.status) {
    case "new": return `New coverage: yes. An event the candidate fires and none of the ${rules} rules fires (engine ran every one), found in ${c.rounds} round${c.rounds === 1 ? "" : "s"}:`;
    case "covered": return `New coverage: none. Every event the candidate fires is fired by at least one of ${c.by!.length} rule${c.by!.length === 1 ? "" : "s"} (decided): ${c.by!.map((x) => x.id).join(", ")}`;
    case "empty": return "New coverage: none (the candidate can never fire).";
    default: return `New coverage: undecided (${c.code}): ${c.reason}`;
  }
}
