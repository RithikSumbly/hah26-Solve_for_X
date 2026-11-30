// Round-3 bench sections: coverage per process tree (SigmaHQ and ours), the honest headline split
// (like-for-like files and coverage-gap files never blended; holdout false positives against
// SigmaHQ's medium-and-above rules as well as all rules), cross-procedure generalisation by the
// fixed technique halves, the atom policy at work, and the review's own attacks on the dose scene
// re-run with measured counts.
import { extractAntigen } from "../antigen.ts";
import { respondDose } from "../dose.ts";
import { relatedness } from "../relate.ts";
import { memoryFromSummary, qualityPass, evaluateVariant, type MemoryAntibody } from "../secondary.ts";
import { respond, type ImmuneContext, type ResponseSummary } from "../respond.ts";
import { ATOM_POLICY } from "../policy.ts";
import { mutate, QUOTE_INSERTABLE } from "../mutate/index.ts";
import type { CompiledRule } from "../sigma/compile.ts";
import type { Ruleset } from "../sigma/ruleset.ts";
import { EventView } from "../sigma/view.ts";
import { treeCoverage, type TreeCoverage } from "../trees.ts";
import type { ProcEvent } from "../types.ts";
import { exeName, splitArgs } from "../util/text.ts";
import type { GeneralisationTable } from "./bench2.ts";

async function drain<T>(gen: AsyncGenerator<unknown, T>): Promise<T> {
  for (;;) {
    const r = await gen.next();
    if (r.done) return r.value;
  }
}

// ------------------------------------------------------------------ process trees

export interface TreeRow {
  file: string;
  verdict: string;
  sigmahq: TreeCoverage;
  ours: TreeCoverage | null;
  /** Trees with a caught event by SigmaHQ or by our rule. */
  unionTreesCovered: number;
  /** Every event SigmaHQ misses has a caught descendant: covered one process later. */
  sigmahqMissesCoveredLater: boolean;
}

export interface TreeSummary {
  sigmahqMissedEvents: number;
  sigmahqMissedWithCaughtDescendant: number;
  sigmahqMissedWithCaughtChildOrGrandchild: number;
  gapFiles: number;
  /** Gap files where every SigmaHQ miss has a caught descendant (the review's "fully covered at the incident level"). */
  gapFilesMissesCoveredLater: string[];
  /** Gap files where every process tree has a SigmaHQ-caught event. */
  gapFilesEveryTreeCovered: string[];
  trees: { total: number; sigmahq: number; ours: number; oursReleased: number; union: number };
  gapTrees: { total: number; sigmahq: number; ours: number; oursReleased: number; union: number };
}

export function treeSection(files: string[], all: Map<string, ProcEvent[]>, ruleset: Ruleset, rules: Map<string, CompiledRule | null>, verdicts: Map<string, string>): { rows: TreeRow[]; summary: TreeSummary } {
  const rows: TreeRow[] = [];
  const sum: TreeSummary = {
    sigmahqMissedEvents: 0,
    sigmahqMissedWithCaughtDescendant: 0,
    sigmahqMissedWithCaughtChildOrGrandchild: 0,
    gapFiles: 0,
    gapFilesMissesCoveredLater: [],
    gapFilesEveryTreeCovered: [],
    trees: { total: 0, sigmahq: 0, ours: 0, oursReleased: 0, union: 0 },
    gapTrees: { total: 0, sigmahq: 0, ours: 0, oursReleased: 0, union: 0 },
  };
  for (const file of files) {
    const evs = all.get(file)!;
    const sigHit = new Map(evs.map((e) => [e.id, ruleset.matchAll(e).length > 0]));
    const rule = rules.get(file) ?? null;
    const ourHit = new Map(evs.map((e) => [e.id, rule ? rule.testView(new EventView(e)) : false]));
    const sig = treeCoverage(evs, (e) => sigHit.get(e.id)!);
    const ours = rule ? treeCoverage(evs, (e) => ourHit.get(e.id)!) : null;
    const union = treeCoverage(evs, (e) => sigHit.get(e.id)! || ourHit.get(e.id)!);
    const missed = sig.events - sig.caught;
    const row: TreeRow = { file, verdict: verdicts.get(file) ?? "n/a", sigmahq: sig, ours, unionTreesCovered: union.treesCovered, sigmahqMissesCoveredLater: missed > 0 && sig.missedWithCaughtDescendant === missed };
    rows.push(row);
    sum.sigmahqMissedEvents += missed;
    sum.sigmahqMissedWithCaughtDescendant += sig.missedWithCaughtDescendant;
    sum.sigmahqMissedWithCaughtChildOrGrandchild += sig.missedWithCaughtChildOrGrandchild;
    const released = row.verdict === "shadow" && ours ? ours.treesCovered : 0;
    for (const t of missed > 0 ? [sum.trees, sum.gapTrees] : [sum.trees]) {
      t.total += sig.trees;
      t.sigmahq += sig.treesCovered;
      t.ours += ours?.treesCovered ?? 0;
      t.oursReleased += released;
      t.union += union.treesCovered;
    }
    if (missed > 0) {
      sum.gapFiles++;
      if (row.sigmahqMissesCoveredLater) sum.gapFilesMissesCoveredLater.push(file);
      if (sig.fullyCovered) sum.gapFilesEveryTreeCovered.push(file);
    }
  }
  return { rows, summary: sum };
}

// ------------------------------------------------------------------ generalisation by half

export interface HalfGeneralisation {
  half: "A" | "B";
  techniques: string[];
  /** Every primary rule, as in round 2 (rejected rules included). */
  allRules: { caught: number; total: number };
  /** Only rules that passed every gate check except new coverage over SigmaHQ (would be released or remembered). */
  qualityRules: { caught: number; total: number; rules: number };
}

export function generalisationByHalf(tables: GeneralisationTable[], halves: { A: string[]; B: string[] }, all: Map<string, ProcEvent[]>, rules: Map<string, CompiledRule | null>, quality: Map<string, boolean>): HalfGeneralisation[] {
  return (["A", "B"] as const).map((h) => {
    const techs = h === "A" ? halves.A : halves.B;
    const ts = tables.filter((t) => techs.includes(t.technique));
    const allRules = { caught: ts.reduce((a, t) => a + t.crossFile.caught, 0), total: ts.reduce((a, t) => a + t.crossFile.total, 0) };
    // Same denominator as every-bred-rule: all ordered pairs; a file without a quality rule catches nothing.
    let caught = 0;
    let total = 0;
    let n = 0;
    for (const t of ts) {
      for (const src of t.files) {
        const r = rules.get(src);
        const ok = !!r && quality.get(src) === true;
        if (ok) n++;
        for (const dst of t.files) {
          if (dst === src) continue;
          const evs = all.get(dst)!;
          total += evs.length;
          if (ok) caught += evs.filter((e) => r!.testView(new EventView(e))).length;
        }
      }
    }
    return { half: h, techniques: techs, allRules, qualityRules: { caught, total, rules: n } };
  });
}

// ------------------------------------------------------------------ atom policy at work

export interface PolicySection {
  entries: typeof ATOM_POLICY;
  /** Atoms of the bench's seeds affected per policy entry, summed over files: excluded (harness, one-run, launcher parent) or kept but marked (generic, context). */
  excluded: Record<string, number>;
  /** Examples of excluded values per entry (first three seen). */
  examples: Record<string, string[]>;
  /** Shadow rules that contain a harness string, or whose only command-line condition is a parent: must be 0. */
  harnessRules: number;
}

export function policySection(perFile: { file: string; summary: ResponseSummary }[], selfViews: readonly EventView[]): PolicySection {
  const excluded: Record<string, number> = {};
  const examples: Record<string, string[]> = {};
  let harnessRules = 0;
  for (const { summary: s } of perFile) {
    if (s.seeds.length === 0) continue;
    const ag = extractAntigen({ seeds: s.seeds, self: selfViews });
    const note = (id: string, value: string) => {
      excluded[id] = (excluded[id] ?? 0) + 1;
      const ex = (examples[id] ??= []);
      if (ex.length < 3 && !ex.includes(value.slice(0, 60))) ex.push(value.slice(0, 60));
    };
    for (const l of ag.lint) note(l.rule ?? "other", l.value);
    // Penalised (generic) and context atoms stay in the pool, marked: count them too.
    for (const a of ag.atoms) if (a.policy) note(a.policy, a.value);
    if (s.verdict === "shadow" && s.yaml && /at[o0]mic|redcanary|invoke-atomic|t1\d{3}/i.test(s.yaml.slice(s.yaml.indexOf("detection:")))) harnessRules++;
  }
  return { entries: ATOM_POLICY, excluded, examples, harnessRules };
}

// ------------------------------------------------------------------ the review's attacks

export interface AttemptResult {
  name: string;
  commandLine: string;
  related: boolean;
  relationReason: string;
  /** Caught by the antibody of the primary response (v1), counting only an antibody that passed the gate. */
  v1: boolean;
  /** Caught by the antibody after one dose (v2), when a dose ran. */
  v2: boolean | null;
  sigmahq: number;
}

export interface SiblingCount {
  label: string;
  variants: number;
  v1: number;
  v2: number | null;
  sigmahq: number;
}

export interface ReviewAttacks {
  incident: { id: string; derivedFrom: string | null; family: string | null; commandLine: string };
  v1: { verdict: string; ruleId: string | null; yaml: string | null; counts: boolean };
  dose: { commandLine: string; outcome: string; message: string; evasion: string[]; learnedFamilies: string[]; learnedTrainingVariants: number; verdict: string | null; yaml: string | null } | null;
  attempts: AttemptResult[];
  siblings: SiblingCount[];
  note: string;
}

/** Every placement of one pair of double quotes inside one argument (never right after a backslash). */
export function quoteSiblings(e: ProcEvent, maxTokenLength = 24): string[] {
  const argv = splitArgs(e.CommandLine);
  const out = new Set<string>();
  for (let i = 1; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.raw.includes('"') || a.raw.length < 2 || a.raw.length > maxTokenLength) continue;
    const raw = a.raw;
    for (let p = 0; p < raw.length; p++) {
      if (p > 0 && raw[p - 1] === "\\") continue;
      for (let q = p + 1; q <= raw.length; q++) {
        if (raw[q - 1] === "\\") continue;
        const next = raw.slice(0, p) + '"' + raw.slice(p, q) + '"' + raw.slice(q);
        out.add(e.CommandLine.slice(0, a.start) + next + e.CommandLine.slice(a.end));
      }
    }
  }
  return [...out];
}

export async function reviewAttacks(base: ImmuneContext, perFile: { file: string; summary: ResponseSummary }[], seed: number): Promise<ReviewAttacks | null> {
  // The dose scene's incident: the bench's bitsadmin variant that slipped past SigmaHQ (the site
  // opens on it), or the real event it came from when no such variant exists.
  const row = perFile.find((r) => r.file === "T1197__otrf-bitsadmin-download.jsonl");
  if (!row || row.summary.seeds.length === 0) return null;
  const real = row.summary.seeds[0]!;
  const evader = row.summary.mutantOutcomes.find((o) => o.sigmahq.length === 0);
  const mutant = evader ? row.summary.mutantsB?.mutants.find((m) => m.id === evader.id) : undefined;
  const incident = mutant ? mutant.event : real;
  const ctx: ImmuneContext = { ...base, seed, benchmarkKnown: false };
  const v1s = await drain(respond([incident], ctx));
  const mem = memoryFromSummary(v1s);
  const counts = mem !== null && (v1s.verdict === "shadow" || (v1s.verdict === "known" && qualityPass(v1s)));
  const line = incident.CommandLine;
  const swap = (from: RegExp, to: string) => line.replace(from, to);
  const attemptsSpec: { name: string; commandLine: string }[] = [
    { name: "review attempt 1: quote insertion in the verb (/tr\"ansfer\")", commandLine: swap(/\/transfer/i, '/tr"ansfer"') },
    { name: "review attempt 2: quote insertion in the job name (/Down\"load\")", commandLine: swap(/\/Download/, '/Down"load"') },
    { name: "sibling: quote insertion in /priority (/pri\"ority\")", commandLine: swap(/\/priority/i, '/pri"ority"') },
    { name: "review attempt 3: the job renamed (/Download to /UpdateJob)", commandLine: swap(/\/Download/, "/UpdateJob") },
    { name: "review bug 1: an unrelated command line", commandLine: "notepad.exe C:\\Users\\me\\todo.txt" },
  ];
  const evalWith = (m: MemoryAntibody | null, cmd: string) => {
    if (!m) return { counts: false, related: false, reason: "no antibody", sigmahq: 0 };
    const v = evaluateVariant(m, incident, cmd, { ruleset: base.ruleset });
    return { counts: v.counts === true, related: v.relation?.related ?? false, reason: v.relation?.reason ?? "", sigmahq: (v.knownBy ?? []).length };
  };
  // The first related attempt that slips the released antibody is dosed (as a visitor would).
  let dose: ReviewAttacks["dose"] = null;
  let v2: MemoryAntibody | null = null;
  if (mem && counts) {
    const slip = attemptsSpec.find((a) => {
      const r = evalWith(mem, a.commandLine);
      return r.related && !r.counts;
    });
    if (slip) {
      const o = await drain(respondDose(mem, incident, slip.commandLine, ctx));
      v2 = o.memory;
      dose = {
        commandLine: slip.commandLine,
        outcome: o.outcome,
        message: o.message,
        evasion: o.evasion?.classes ?? [],
        learnedFamilies: o.summary?.secondary.learnedFamilies ?? [],
        learnedTrainingVariants: o.summary?.secondary.learnedTrainingVariants ?? 0,
        verdict: o.summary?.verdict ?? null,
        yaml: o.summary?.yaml ?? null,
      };
    }
  }
  const attempts: AttemptResult[] = attemptsSpec.map((a) => {
    const r1 = evalWith(counts ? mem : null, a.commandLine);
    const rel = relatedness(incident, { ...incident, CommandLine: a.commandLine });
    return {
      name: a.name,
      commandLine: a.commandLine,
      related: rel.related,
      relationReason: rel.reason,
      v1: r1.counts,
      v2: dose ? (v2 ? evalWith(v2, a.commandLine).counts : false) : null,
      sigmahq: base.ruleset.matchAll({ ...incident, CommandLine: a.commandLine }).length,
    };
  });
  // Siblings of the class: every single quote pair in every short argument, and the quote family's own variants.
  const siblings: SiblingCount[] = [];
  const count = (label: string, lines: string[]) => {
    let c1 = 0;
    let c2 = 0;
    let sg = 0;
    for (const l of lines) {
      if (counts && evalWith(mem, l).counts) c1++;
      if (v2 && evalWith(v2, l).counts) c2++;
      if (base.ruleset.matchAll({ ...incident, CommandLine: l }).length > 0) sg++;
    }
    siblings.push({ label, variants: lines.length, v1: c1, v2: dose ? c2 : null, sigmahq: sg });
  };
  count("every placement of one quote pair in every argument up to 24 characters", quoteSiblings(incident));
  if (QUOTE_INSERTABLE.has(exeName(incident.Image))) {
    const fam = new Set<string>();
    for (let s = 1; s <= 400 && fam.size < 200; s++) {
      const m = mutate(incident, "quote", s * 7919);
      if (m.applicable) fam.add(m.event.CommandLine);
    }
    count("quote family variants (one to three arguments, seeds 7919 to 3167600)", [...fam]);
  }
  return {
    incident: { id: incident.id, derivedFrom: mutant ? real.id : null, family: mutant ? mutant.family : null, commandLine: line },
    v1: { verdict: v1s.verdict, ruleId: v1s.ruleId, yaml: v1s.yaml, counts },
    dose,
    attempts,
    siblings,
    note: "Run on the full corpus with the bench seed. v1 is the primary response to the dose scene's incident; an antibody counts only if the gate released it (shadow) or it passed every quality check. The first related attempt that v1 misses is dosed through respondDose, which learns the evasion class; v2 is the antibody after that one dose. SigmaHQ counts are rules that fire on the same variant.",
  };
}
