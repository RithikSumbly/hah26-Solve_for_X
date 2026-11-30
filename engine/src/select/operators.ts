// Maturation operators: small, named edits to a candidate genome, each aimed at a known way an
// attacker varies a command without changing what it does. Every operator keeps the edited
// genome binding the seed events (it only shortens, widens or adds an alternative), and
// selection then re-tests the child against self and against the training mutants.
import { escapeRegExp } from "../sigma/pattern.ts";
import { compileGene, isBehaviourField, isStructuralPattern, literalSkeleton, preferRobustIdentity, seedPrograms, valueClass } from "../antigen.ts";
import { atomPolicy } from "../policy.ts";
import type { Atom, Clause, Gene, Genome, ProcEvent } from "../types.ts";
import type { Rng } from "../util/prng.ts";
import { DASH_CHARS, DASH_CLASS, exeName, isCmd, isPowerShell } from "../util/text.ts";
import { matchPsSwitch, psSpellings } from "../mutate/pscli.ts";
import { QUOTE_INSERTABLE } from "../mutate/index.ts";
import { hasMismatch, isMismatchGene } from "../sigma/render.ts";

const LEADING_DASH = new RegExp("^" + DASH_CLASS);

export interface OperatorContext {
  rng: Rng;
  seeds: readonly ProcEvent[];
  atoms: readonly Atom[];
}

export type Operator = { name: string; apply: (g: Genome, c: OperatorContext) => Genome | null };

const clone = (g: Genome): Genome => ({ clauses: g.clauses.map((c) => ({ genes: c.genes.map((x) => ({ field: x.field, modifiers: [...x.modifiers], values: [...x.values] })) })) });

const plainContains = (x: Gene) =>
  x.values.length === 1 && x.modifiers.includes("contains") && !x.modifiers.some((m) => m === "re" || m === "base64offset" || m === "base64" || m === "wide" || m === "all" || m === "cased");

/** Text of the six-character regex escape for a code point, e.g. backslash-u-2013 (keeps rule files ASCII). */
const uEsc = (cp: number) => "\\u" + cp.toString(16).padStart(4, "0");
const DASH_RX_CLASS = "[-/" + [...DASH_CHARS.slice(2)].map((c) => uEsc(c.charCodeAt(0))).join("") + "]";

function singleGeneClauses(g: Genome, pred: (x: Gene) => boolean): number[] {
  const out: number[] = [];
  g.clauses.forEach((c, i) => {
    if (c.genes.length === 1 && pred(c.genes[0]!)) out.push(i);
  });
  return out;
}

const isWord = (c: string | undefined) => c !== undefined && /[\p{L}\p{N}_]/u.test(c);
function hasWordInitialDash(v: string): boolean {
  for (let i = 0; i < v.length; i++) {
    if ((v[i] === "-" || v[i] === "/") && !isWord(v[i - 1]) && isWord(v[i + 1])) return true;
  }
  return false;
}

/** shorten: cut a contains value to a shorter substring (a flag keeps its dash and a prefix). */
const shorten: Operator = {
  name: "shorten",
  apply(g, c) {
    const idx = singleGeneClauses(g, (x) => plainContains(x) && x.values[0]!.length >= 5);
    if (idx.length === 0) return null;
    const out = clone(g);
    const gene = out.clauses[c.rng.pick(idx)]!.genes[0]!;
    const v = gene.values[0]!;
    let next: string;
    const isFlag = DASH_CHARS.includes(v[0]!) && /^[A-Za-z]/.test(v.slice(1));
    // Abbreviating a switch is a real evasion only where the program accepts prefixes (powershell.exe).
    if (isFlag && !c.seeds.every((e) => isPowerShell(e.Image, e.OriginalFileName))) return null;
    if (isFlag) {
      const keep = 2 + c.rng.int(Math.max(1, v.length - 3));
      next = v.slice(0, Math.min(v.length - 1, keep + 1));
    } else {
      // Cut only at word boundaries (dash, dot, underscore, camelCase): DownloadString -> String.
      const pieces = v.split(/(?<=[a-z])(?=[A-Z])|[-._]/).filter((x) => x.length > 0);
      if (pieces.length < 2) return null;
      const len = 1 + c.rng.int(pieces.length - 1);
      const start = c.rng.int(pieces.length - len + 1);
      next = pieces.slice(start, start + len).join("");
      if (next.length < 4 || !v.includes(next)) return null;
    }
    if (next === v || next.trim().length < 3) return null;
    gene.values = [next];
    return out;
  },
};

/** image_to_original: anchor on OriginalFileName (survives renames), alone or as an alternative to Image. */
const imageToOriginal: Operator = {
  name: "image_to_original",
  apply(g, c) {
    // Only an OriginalFileName that survived antigen linting (it is in the atom pool) may be used.
    const ofnAtom = c.atoms.find((a) => a.field === "OriginalFileName" && a.source === "original" && a.seedHits === a.seedTotal);
    const ofn = ofnAtom?.value;
    if (!ofn) return null;
    const idx = singleGeneClauses(g, (x) => x.field === "Image" && x.modifiers.join("|") === "endswith");
    if (idx.length === 0) return null;
    const out = clone(g);
    const i = c.rng.pick(idx);
    const orig: Gene = { field: "OriginalFileName", modifiers: [], values: [ofn] };
    out.clauses[i] = c.rng.chance(0.5) ? { genes: [orig] } : { genes: [out.clauses[i]!.genes[0]!, orig] };
    return out;
  },
};

/** add_windash: let a flag match any of the five dash characters Windows tools accept. */
const addWindash: Operator = {
  name: "add_windash",
  apply(g, c) {
    const idx = singleGeneClauses(g, (x) => plainContains(x) && !x.modifiers.includes("windash") && hasWordInitialDash(x.values[0]!));
    if (idx.length === 0) return null;
    const out = clone(g);
    const gene = out.clauses[c.rng.pick(idx)]!.genes[0]!;
    gene.modifiers = ["windash", ...gene.modifiers];
    return out;
  },
};

/**
 * to_regex: replace a contains value with a bounded regular expression for its known variants:
 * every accepted spelling of a powershell.exe switch with any dash, caret-tolerant text for
 * cmd.exe, backtick-tolerant text for PowerShell, or flexible blanks. No unbounded repetition.
 */
const toRegex: Operator = {
  name: "to_regex",
  apply(g, c) {
    const idx = singleGeneClauses(g, plainContains);
    if (idx.length === 0) return null;
    const out = clone(g);
    const gene = out.clauses[c.rng.pick(idx)]!.genes[0]!;
    const v = gene.values[0]!;
    const allPs = c.seeds.every((e) => isPowerShell(e.Image, e.OriginalFileName));
    const allCmd = c.seeds.every((e) => isCmd(e.Image, e.OriginalFileName));
    const spec = allPs ? matchPsSwitch("-" + v.replace(LEADING_DASH, "")) : null;
    let rx: string;
    if (spec && DASH_CHARS.includes(v[0]!)) {
      const spellings = psSpellings(spec).sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
      rx = `${DASH_RX_CLASS}(?:${spellings.join("|")})\\b`;
    } else if (allCmd && /^[A-Za-z0-9.]{3,}$/.test(v)) {
      rx = [...v].map((ch) => escapeRegExp(ch)).join("\\^?");
    } else if (allPs && /^[A-Za-z][A-Za-z0-9-]{2,}$/.test(v)) {
      rx = [...v].map((ch) => escapeRegExp(ch)).join("`?");
    } else if (/\s/.test(v.trim())) {
      rx = v.trim().split(/\s+/).map(escapeRegExp).join("\\s{1,8}");
    } else {
      return null;
    }
    gene.modifiers = ["re", "i"];
    gene.values = [rx];
    return out;
  },
};

/** see_through_encoding: pair a script token with its UTF-16LE Base64 form (or the reverse). */
const seeThroughEncoding: Operator = {
  name: "see_through_encoding",
  apply(g, c) {
    if (!c.seeds.every((e) => isPowerShell(e.Image, e.OriginalFileName))) return null;
    const idx = singleGeneClauses(g, (x) => x.field === "CommandLine" && x.values.length === 1 && /^[A-Za-z][A-Za-z0-9.\-]{3,}$/.test(x.values[0]!) && (plainContains(x) || x.modifiers.join("|") === "wide|base64offset|contains"));
    if (idx.length === 0) return null;
    const out = clone(g);
    const i = c.rng.pick(idx);
    const gene = out.clauses[i]!.genes[0]!;
    const v = gene.values[0]!;
    const other: Gene = plainContains(gene)
      ? { field: "CommandLine", modifiers: ["wide", "base64offset", "contains"], values: [v] }
      : { field: "CommandLine", modifiers: ["contains"], values: [v] };
    out.clauses[i] = { genes: [gene, other] };
    return out;
  },
};

/**
 * Characters a parser removes between two characters of an argument: a double quote (the C runtime
 * and CommandLineToArgvW drop unescaped quotes inside an argument, so /tr"ansfer" reaches the
 * program as /transfer) and a caret (cmd.exe drops an escaping caret outside quotes). Up to eight
 * in a row; bounded, and never the next literal character, so the pattern is unambiguous for any
 * regex engine and linear in ours.
 */
export const INSERTION_GAP = '["^]{0,8}';

/** A contains token as a pattern that tolerates quote and caret insertion at every position. */
export function insertionTolerantPattern(token: string, windash = false): string {
  const words = token.trim().split(/[ \t]+/);
  return words
    .map((w, wi) => {
      const chars = [...w];
      let rx = "";
      chars.forEach((ch, i) => {
        rx += wi === 0 && i === 0 && windash && DASH_CHARS.includes(ch) ? DASH_RX_CLASS : escapeRegExp(ch);
        // A quote right after a backslash would be a literal quote (2n+1 rule), so no gap there.
        if (i < chars.length - 1 && ch !== "\\") rx += INSERTION_GAP;
      });
      return rx;
    })
    .join(`${INSERTION_GAP}[ \\t]{1,8}${INSERTION_GAP}`);
}

/** Seeds whose arguments reach a parser that removes inserted quotes or carets (see the quote and caret families). */
export function insertionApplies(seeds: readonly ProcEvent[]): boolean {
  return seeds.length > 0 && seeds.every((e) => isCmd(e.Image, e.OriginalFileName) || QUOTE_INSERTABLE.has(exeName(e.Image)) || QUOTE_INSERTABLE.has((e.OriginalFileName ?? "").toLowerCase()));
}

/**
 * tolerate_insertion: turn a contains value into a bounded pattern that allows inserted quotes and
 * carets between any two of its characters. One maturation covers the whole insertion class for
 * that token (every position, both characters), not the one variant that was observed.
 */
const tolerateInsertion: Operator = {
  name: "tolerate_insertion",
  apply(g, c) {
    if (!insertionApplies(c.seeds)) return null;
    const idx = singleGeneClauses(g, (x) => x.field === "CommandLine" && plainContains(x) && x.values[0]!.trim().length >= 3 && /[a-z]/i.test(x.values[0]!) && !/["^]/.test(x.values[0]!));
    if (idx.length === 0) return null;
    const out = clone(g);
    const gene = out.clauses[c.rng.pick(idx)]!.genes[0]!;
    const windash = gene.modifiers.includes("windash");
    gene.values = [insertionTolerantPattern(gene.values[0]!, windash)];
    gene.modifiers = ["re", "i"];
    return out;
  },
};

const dropAtom: Operator = {
  name: "drop_atom",
  apply(g, c) {
    if (g.clauses.length < 2) return null;
    const out = clone(g);
    out.clauses.splice(c.rng.int(out.clauses.length), 1);
    return isWellFormed(out) ? out : null;
  },
};

/**
 * True if some clause is made only of behaviour genes (command-line conditions), so the rule
 * reduces neither to program identity nor to launch context (round 3: parent fields no longer
 * count as behaviour).
 */
export function hasBehaviour(g: Genome): boolean {
  return g.clauses.some((cl) => cl.genes.length > 0 && cl.genes.every((x) => isBehaviourField(x.field) || isMismatchGene(x)));
}

/** The token a gene tests: its value, or the literal text of a regex the operators matured from one ("" for our structural patterns). */
export function geneToken(x: Gene, v: string): string {
  if (x.modifiers.includes("re") && isStructuralPattern(v)) return "";
  return x.modifiers.includes("re") ? literalSkeleton(v) : v;
}

/**
 * An anchor gene: a command-line condition on general behaviour (a program, switch, verb, cmdlet,
 * registry target or encoded structure) that the atom policy neither excludes nor marks generic
 * or context, and that is not an instance string of this run.
 */
export function isAnchorGene(x: Gene, seeds: readonly ProcEvent[], memo?: Map<string, boolean>): boolean {
  // A renamed binary is general behaviour by construction (the mismatch, not the program).
  if (isMismatchGene(x)) return true;
  if (x.field !== "CommandLine") return false;
  const key = `${x.modifiers.join("|")}|${JSON.stringify(x.values)}`;
  const hit = memo?.get(key);
  if (hit !== undefined) return hit;
  const programs = seedPrograms(seeds);
  const ok = x.values.every((v) => {
    // Our own structural patterns (encoded content, verb phrases) are built from behaviour only.
    if (x.modifiers.includes("re") && isStructuralPattern(v)) return true;
    const t = geneToken(x, v).trim();
    if (t.length < 3) return false;
    // A program's name says which program ran (identity), like Image: it may join a rule, never anchor it.
    if (programs.has(t.toLowerCase())) return false;
    if (atomPolicy("CommandLine", t, null).action !== "allow") return false;
    return valueClass("CommandLine", t, seeds).generality === "general";
  });
  memo?.set(key, ok);
  return ok;
}

/** True if some clause is made only of anchor genes: the rule names what the process does, in general terms. */
export function hasAnchor(g: Genome, seeds: readonly ProcEvent[], memo?: Map<string, boolean>): boolean {
  return g.clauses.some((cl) => cl.genes.length > 0 && cl.genes.every((x) => isAnchorGene(x, seeds, memo)));
}

/** Minimum number of independent conditions (AND-ed clauses) in a rule (research/03, static checks). */
export const MIN_CLAUSES = 2;

/**
 * Enough independent conditions to trust from a small benign sample. A renamed-binary gene is two
 * conditions in the rule it renders (a selection and a filter) and needs no partner.
 */
export function hasEnoughClauses(g: Genome): boolean {
  return g.clauses.length >= MIN_CLAUSES || hasMismatch(g);
}

export function isWellFormed(g: Genome): boolean {
  const n = normalizeGenome(g);
  return hasEnoughClauses(n) && hasBehaviour(n);
}

const CASE_INSENSITIVE_CONTAINS = (x: Gene) => x.values.length === 1 && x.modifiers.join("|") === "contains";

/**
 * Remove conditions that add nothing: exact duplicates, and a plain contains value implied by a
 * longer contains value on the same field (an event containing "AtomicTest" contains "Atomic").
 * The two-condition floor is checked on the normalised genome, so a duplicate cannot pass it.
 */
export function normalizeGenome(g: Genome): Genome {
  const key = (cl: Clause) => cl.genes.map((x) => `${x.field}|${x.modifiers.join("|")}|${x.values.map((v) => v.toLowerCase()).sort().join("\u0001")}`).sort().join(" OR ");
  const seen = new Set<string>();
  const unique: Clause[] = [];
  for (const cl of g.clauses) {
    const k = key(cl);
    if (seen.has(k)) continue;
    seen.add(k);
    unique.push(cl);
  }
  const out = unique.filter((cl, i) => {
    if (cl.genes.length !== 1 || !CASE_INSENSITIVE_CONTAINS(cl.genes[0]!)) return true;
    const a = cl.genes[0]!;
    const av = a.values[0]!.toLowerCase();
    return !unique.some((other, j) => {
      if (j === i || other.genes.length !== 1 || !CASE_INSENSITIVE_CONTAINS(other.genes[0]!)) return false;
      const b = other.genes[0]!;
      const bv = b.values[0]!.toLowerCase();
      return b.field === a.field && bv !== av && bv.includes(av);
    });
  });
  return { clauses: out };
}

const addAtom: Operator = {
  name: "add_atom",
  apply(g, c) {
    const present = new Set(g.clauses.flatMap((cl) => cl.genes.map((x) => `${x.field}|${x.modifiers.join("|")}|${x.values.join("\u0001").toLowerCase()}`)));
    const pool = preferRobustIdentity(c.atoms).filter((a) => a.seedHits === a.seedTotal && !present.has(`${a.field}|${a.modifiers.join("|")}|${a.value.toLowerCase()}`));
    if (pool.length === 0 || g.clauses.length >= 5) return null;
    const a = c.rng.pick(pool);
    const out = clone(g);
    const clause: Clause = { genes: [{ field: a.field, modifiers: [...a.modifiers], values: [a.value] }] };
    out.clauses.push(clause);
    return out;
  },
};

/**
 * widen_identity: program identity is the program's PE name or the program named in a command
 * line. An identity clause on OriginalFileName (or Image) of a non-shell program becomes
 * OriginalFileName OR "CommandLine contains <program>", so the rule also binds a cmd.exe or
 * PowerShell wrapper that runs the program, while a renamed copy still matches by
 * OriginalFileName. Only widens (OR), so it never loses a seed or a variant; the caller re-runs
 * negative selection on the result. Applied once to the winner (round 3), not during selection.
 */
export function widenIdentity(g: Genome, atoms: readonly Atom[]): Genome | null {
  const programAtoms = new Map(atoms.filter((a) => a.source === "program" && a.seedHits === a.seedTotal).map((a) => [a.value.toLowerCase(), a]));
  let changed = false;
  const out = clone(g);
  for (const cl of out.clauses) {
    if (cl.genes.length !== 1) continue;
    const x = cl.genes[0]!;
    if (x.values.length !== 1 || isMismatchGene(x)) continue;
    const name = x.field === "OriginalFileName" ? x.values[0]! : x.field === "Image" && x.modifiers.join("|") === "endswith" ? x.values[0]!.replace(/^\\/, "") : null;
    if (!name) continue;
    const prog = name.toLowerCase().replace(/\.(exe|com)$/, "");
    if (["cmd", "powershell", "pwsh", "powershell_ise"].includes(prog)) continue;
    const pa = programAtoms.get(prog);
    if (!pa) continue;
    cl.genes.push({ field: "CommandLine", modifiers: ["contains"], values: [pa.value] });
    changed = true;
  }
  return changed ? out : null;
}

export const OPERATORS: readonly Operator[] = [shorten, imageToOriginal, addWindash, toRegex, seeThroughEncoding, dropAtom, addAtom, tolerateInsertion];
export { tolerateInsertion };

// ------------------------------------------------------------------ secondary response

const geneTests = new Map<string, (e: ProcEvent) => boolean>();
/** A gene's predicate through the real Sigma path (cached; the cache is bounded). */
export function geneTest(g: Gene): (e: ProcEvent) => boolean {
  const key = `${g.field}|${g.modifiers.join("|")}|${JSON.stringify(g.values)}`;
  let t = geneTests.get(key);
  if (!t) {
    if (geneTests.size > 5000) geneTests.clear();
    try {
      const r = compileGene(g);
      t = (e) => r.test(e);
    } catch {
      t = () => false;
    }
    geneTests.set(key, t);
  }
  return t;
}

/** Seeds a clause (an OR of genes) does not bind. */
export function missedBy(cl: Clause, seeds: readonly ProcEvent[]): ProcEvent[] {
  const tests = cl.genes.map(geneTest);
  return seeds.filter((e) => !tests.some((t) => t(e)));
}

/**
 * add_alternative (secondary response): a clause that misses a seed gains an alternative (OR) from
 * an antigen atom that binds the missed seed, preferring the clause's own field, general values and
 * atoms silent on self. This is how a memory antibody grows to cover a new variant without losing
 * the old: the old values stay, the new one is added beside them. Negative selection then re-tests
 * the whole rule against self.
 */
export function addAlternativeTo(g: Genome, c: OperatorContext, clauseIndex?: number): Genome | null {
  const failing = g.clauses
    .map((cl, i) => ({ i, missed: missedBy(cl, c.seeds) }))
    .filter((x) => x.missed.length > 0 && (clauseIndex === undefined || x.i === clauseIndex));
  if (failing.length === 0) return null;
  const f = c.rng.pick(failing);
  const cl = g.clauses[f.i]!;
  if (cl.genes.length >= 4) return null;
  const fields = new Set(cl.genes.map((x) => x.field));
  const present = new Set(cl.genes.map((x) => `${x.field}|${x.modifiers.join("|")}|${x.values.join("\u0001").toLowerCase()}`));
  const pool = c.atoms.filter(
    (a) =>
      (isBehaviourField(a.field) || fields.has(a.field)) &&
      !present.has(`${a.field}|${a.modifiers.join("|")}|${a.value.toLowerCase()}`) &&
      f.missed.some((e) => geneTest({ field: a.field, modifiers: a.modifiers, values: [a.value] })(e)),
  );
  if (pool.length === 0) return null;
  const tiers = [
    pool.filter((a) => fields.has(a.field) && a.generality === "general" && a.selfHits === 0),
    pool.filter((a) => fields.has(a.field) && a.selfHits === 0),
    pool.filter((a) => a.generality === "general" && a.selfHits === 0),
    pool.filter((a) => a.selfHits === 0),
    pool,
  ];
  const choice = c.rng.pick(tiers.find((t) => t.length > 0)!);
  const out = clone(g);
  out.clauses[f.i]!.genes.push({ field: choice.field, modifiers: [...choice.modifiers], values: [choice.value] });
  return out;
}

export const addAlternative: Operator = {
  name: "add_alternative",
  apply: (g, c) => addAlternativeTo(g, c),
};

/** Apply add_alternative to every clause that misses a seed, so the result binds every seed when the atoms allow it. */
export function repairAll(g: Genome, c: OperatorContext): Genome | null {
  let cur = g;
  let changed = false;
  for (let i = 0; i < g.clauses.length; i++) {
    if (missedBy(cur.clauses[i]!, c.seeds).length === 0) continue;
    const next = addAlternativeTo(cur, c, i);
    if (!next) return null;
    cur = next;
    changed = true;
  }
  return changed ? cur : null;
}
