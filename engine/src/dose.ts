// The visitor's dose, with its semantics written down (round 3).
//
// A dose is a command line a visitor (or an analyst) edits to try to get past an antibody. Three
// rules, each enforced here rather than left to the page:
//   1. A variant must still be the attack. After normalising case, quotes, carets, backticks,
//      whitespace and dash characters, it must keep the incident's binary identity and every
//      defining token of the incident: its switches (by canonical name), verbs, the programs a
//      cmd.exe wrapper runs, the documented enum values it passes, the registry targets and
//      components it names, and the code words of a PowerShell script. Values of one run are free
//      to change: URLs, hosts, paths outside the system folders, file names, numbers, BITS job and
//      task names, string literals of a script, harness strings (src/policy.ts). An unrelated input
//      is "no longer the same attack, not learned": nothing is bred, signed or remembered.
//   2. Only an antibody that passed the gate counts as catching anything. A rejected antibody that
//      happens to match the variant does not bind it.
//   3. Learn the evasion class, not the instance. When a related variant slips, the edit is
//      named (quote insertion, caret insertion, case, whitespace, dash characters, backticks) and
//      the matching mutation family is trained on every seed (never held out, twice the usual
//      number of training variants), so the matured antibody covers the class.
// Browser-safe: no Node imports.
import { appendLedger } from "./cert/ledger.ts";
import { antibodyCounts, evasionClass, identityOf, relatedness, type EvasionClass, type Relatedness } from "./relate.ts";
import type { ImmuneContext } from "./respond.ts";
import { evaluateVariant, respondSecondary, variantEvent, type MemoryAntibody, type SecondarySummary, type VariantVerdict } from "./secondary.ts";
import type { ImmuneEvent, MutationFamily, ProcEvent } from "./types.ts";
import { programName } from "./util/cmdline.ts";
import { basename, splitArgs } from "./util/text.ts";

export { antibodyCounts, canonicalTokens, evasionClass, normaliseForRelatedness, relatedness } from "./relate.ts";
export type { CanonicalTokens, EvasionClass, Relatedness } from "./relate.ts";

/**
 * The event a dose would produce: the real source event with the visitor's command line. When the
 * line names a different program file, that is a rename: Image becomes the named path and
 * OriginalFileName (the PE version resource) stays, as Sysmon would log a renamed copy.
 */
export function doseEvent(source: ProcEvent, commandLine: string): ProcEvent {
  const argv0 = splitArgs(commandLine)[0]?.value ?? "";
  const typed = programName(argv0).replace(/\.(exe|com)$/, "");
  const own = new Set([identityOf(source), basename(source.Image).toLowerCase().replace(/\.(exe|com)$/, "")]);
  if (typed && !own.has(typed) && /^[a-z0-9 _.\\:/~$%()-]+$/i.test(argv0)) {
    const image = /[\\/]/.test(argv0) ? argv0 : `${source.Image.slice(0, Math.max(0, source.Image.lastIndexOf("\\") + 1))}${argv0.toLowerCase().endsWith(".exe") ? argv0 : argv0 + ".exe"}`;
    return variantEvent(source, commandLine, { image });
  }
  return variantEvent(source, commandLine);
}

export interface DoseOutcome {
  /** bound: a released antibody already binds it. unrelated: no longer the attack, nothing learned. learned: a matured antibody passed the gate. not-learned: the maturation failed the gate (nothing released, nothing remembered). known: the existing rules already catch it. */
  outcome: "bound" | "unrelated" | "learned" | "not-learned" | "known";
  verdict: VariantVerdict;
  relation: Relatedness;
  evasion: EvasionClass | null;
  /** The secondary response, when one ran. */
  summary: SecondarySummary | null;
  /** The antibody to remember next: set only when outcome is learned. */
  memory: MemoryAntibody | null;
  message: string;
}

const FAMILY_WORDS: Partial<Record<MutationFamily, string>> = {
  quote: "quote insertion",
  caret: "caret insertion",
  backtick: "backtick insertion",
  psparam: "switch spellings and dash characters",
  whitespace: "extra blanks",
  case: "letter case",
};

/**
 * A dose: evaluate the visitor's variant against the memory antibody, refuse to learn from
 * anything that is no longer the attack, and otherwise mature the antibody with the evasion class
 * trained on every seed. Yields the secondary response's ImmuneEvents when one runs.
 */
export async function* respondDose(memory: MemoryAntibody, source: ProcEvent, commandLine: string, ctx: ImmuneContext, opts: { onEvaluated?: (v: VariantVerdict) => void } = {}): AsyncGenerator<ImmuneEvent, DoseOutcome> {
  const event = doseEvent(source, commandLine);
  const verdict = evaluateVariant(memory, source, commandLine, { ruleset: ctx.ruleset, baseline: ctx.baseline, ...(event.Image !== source.Image ? { image: event.Image } : {}) });
  const relation = relatedness(source, event);
  verdict.relation = relation;
  verdict.counts = verdict.bound && antibodyCounts(memory);
  opts.onEvaluated?.(verdict);
  const record = (kind: string, data: unknown) => {
    if (ctx.ledger) appendLedger(ctx.ledger, { kind, data, time: (ctx.clock ?? (() => new Date()))().toISOString() });
  };
  if (verdict.counts) {
    return { outcome: "bound", verdict, relation, evasion: null, summary: null, memory: null, message: `Bound. Antibody ${memory.ruleId ?? verdict.ruleId} already catches this variant.` };
  }
  if (!relation.related) {
    record("dose", { sourceId: source.id, variantId: event.id, related: false, missing: relation.missing });
    return { outcome: "unrelated", verdict, relation, evasion: null, summary: null, memory: null, message: relation.reason };
  }
  const evasion = evasionClass(source.CommandLine, commandLine);
  const s = yield* respondSecondary(memory, [event], ctx, { learnFamilies: evasion.families });
  const learnedWords = (s.secondary.learnedFamilies ?? []).map((f) => FAMILY_WORDS[f] ?? f);
  const trained = s.secondary.learnedTrainingVariants ?? 0;
  const classLine = learnedWords.length > 0 ? ` Learned the evasion class (${learnedWords.join(", ")}) from ${trained} training variants of every seed, not only from this one.` : evasion.classes.includes("other edits") ? " The edit changes values of one run (a name, a file, a URL), so the antibody learns to ignore them." : "";
  if (s.verdict === "shadow" && s.memory) {
    return { outcome: "learned", verdict, relation, evasion, summary: s, memory: s.memory, message: `Matured. Antibody ${s.ruleId} passed the gate and binds this variant.${classLine}` };
  }
  if (s.verdict === "known") {
    return { outcome: "known", verdict, relation, evasion, summary: s, memory: null, message: `Known. ${s.reasons[0] ?? "The existing rules already catch this variant."}` };
  }
  return { outcome: "not-learned", verdict, relation, evasion, summary: s, memory: null, message: `Not learned. The matured antibody did not pass the gate, so it is not released, not signed and not remembered. ${s.reasons[0] ?? ""}`.trim() };
}
