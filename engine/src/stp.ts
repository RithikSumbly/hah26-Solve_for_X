// Summiting the Pyramid (STP) analytic robustness level of a Sigma rule.
//
// STP is MITRE Center for Threat-Informed Defense's model of how hard an observable is for an
// adversary to evade: five levels, from 1 (ephemeral) to 5 (invariant). This file maps the
// fields our rules use to those levels, with a citation per row, and scores a rule with STP's own
// method. Nothing here is guessed: where STP's pages disagree with each other, or say nothing,
// the row says so and the score carries the whole interval instead of a pick.
//
// Sources (all read 2026-11-30):
//   OVERVIEW  https://center-for-threat-informed-defense.github.io/summiting-the-pyramid/levels/
//   EPH       .../levels/ephemeral/              Level 1: Ephemeral
//   ADV       .../levels/adversary_tool/         Level 2: Implementation / Attacker-Controlled
//   PRE       .../levels/preexisting_tool/       Level 3: System-Constrained Interaction
//   TECH      .../levels/technique/              Level 5 (the page lists no process-creation observable)
//   QUICK     .../levels/quicklevels/            Observables Quick Search
//   USER      .../levels/user-mode/ , KERNEL .../levels/kernel-mode/   the event-source columns
//   COMBINE   .../detection-ttv/combiningobservables/   how levels combine
//   SCORE     .../examples/robustness/scoringanalytic/  the scoring steps and a worked Sigma example
// (base URL: https://center-for-threat-informed-defense.github.io/summiting-the-pyramid)
//
// SCORING METHOD (SCORE steps 1 to 4, COMBINE rules):
//   1. Score each observable on its own: here, one Sigma detection item, by the field it tests.
//   2. Combine along the rule's condition. AND of observables: the MINIMUM level ("analytic
//      components that are ANDed together will fall to the score of the lowest observable").
//      OR: the MAXIMUM level (COMBINE: R(A OR B) = MAX; the special case that two Level 4
//      observables together covering every implementation lift an OR to 5 cannot arise, since no
//      field we use maps to 4). NOT: the observable's own level (R(NOT A) = R(A)). A negated
//      conjunction is an OR by De Morgan (COMBINE, "Filters": A and not (C and D) is
//      A and (not C or not D)), so the condition is pushed to negation normal form first.
//   3. Sigma: observables inside one selection map are ANDed, a selection given as a list of maps
//      is an OR, "1 of x*" is an OR, "all of x*" an AND (SCORE, "Sigma Rules"). Values listed under
//      one field are alternatives of one observable (or all of them under |all); they share the
//      field's level, so they do not change the score.
//   4. The final score is the level paired with the event-source column (SCORE step 4, "1K").
//      Our telemetry is Sysmon Event ID 1, and the STP pages disagree on its column: QUICK files
//      Sysmon ID 1 under User-Mode (U) and Event ID 4688 under Kernel-Mode (K), while KERNEL lists
//      Sysmon ID 1 as a Kernel-Mode (K) process-creation sensor. The column is therefore reported
//      as ambiguous and the score is the level alone.
//
// Because some rows are intervals (two STP pages give different levels for one field) or unmapped
// (STP names no level), the score is an interval [level, levelMax]. `level` is the lower end: the
// level the rule is guaranteed to reach on STP's own pages. `levelMax` is the upper end.
// Modifiers (contains, startswith, endswith, re, windash, cased, base64offset and the rest) are not
// scored: STP says only that "specific values drive" some scores (SCORE step 2) and gives no rule that
// can be applied to a value, so the score follows the field and the row's caveat says what that hides.

export type StpLevel = 1 | 2 | 3 | 4 | 5;

export const STP_LEVEL_NAMES: Record<StpLevel, string> = {
  1: "Ephemeral",
  2: "Implementation / Attacker-Controlled",
  3: "System-Constrained Interaction",
  4: "Low-Variance Behaviors / Core Sometimes",
  5: "Invariant Behaviors / Core to Technique",
};

export const STP_BASE = "https://center-for-threat-informed-defense.github.io/summiting-the-pyramid";

export type StpRowStatus = "mapped" | "ambiguous" | "unmapped";

export interface StpFieldRow {
  field: string;
  status: StpRowStatus;
  /** Lowest level STP's pages put this field at. For an unmapped field: 1, the floor of the scale, not a claim. */
  lo: StpLevel;
  /** Highest level STP's pages put this field at. For an unmapped field: 5, the top of the scale, not a claim. */
  hi: StpLevel;
  /** Citation per row: the STP page and what it says. */
  cite: string[];
  /** Why the row is ambiguous or unmapped, or a caveat on a mapped row. */
  note: string;
}

const UNMAPPED_NOTE = "No STP page assigns this field a level (checked EPH, ADV, PRE, QUICK, KERNEL, USER). Scored as the whole interval 1 to 5, never a pick.";

function row(field: string, status: StpRowStatus, lo: StpLevel, hi: StpLevel, cite: string[], note: string): StpFieldRow {
  return { field, status, lo, hi, cite, note };
}

const FILENAME_CAVEAT = "EPH: Level 1 when the attacker chooses the binary's name or location; EPH also warns that a filename imposed by a required system interaction may be system-constrained, and gives no rule for telling them apart from the rule text. Scored 1 as listed.";

/** Field rows for every Sysmon EID 1 field in CONTRACT section 3. */
export const STP_FIELD_TABLE: readonly StpFieldRow[] = [
  row("Image", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Filenames: Image)`, `${STP_BASE}/levels/quicklevels/ (Level 1: image (Sysmon))`], FILENAME_CAVEAT),
  row("ParentImage", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Filenames: ParentImage)`, `${STP_BASE}/levels/quicklevels/ (Level 1: parent image (Sysmon))`], FILENAME_CAVEAT),
  row("OriginalFileName", "ambiguous", 2, 3, [`${STP_BASE}/levels/adversary_tool/ (Process creation: OriginalFileName, Level 2)`, `${STP_BASE}/levels/quicklevels/ (Level 3: original file name (Sysmon))`], "The pages disagree: ADV puts it at Level 2 (a modified binary or another one evades it), QUICK at Level 3. PRE does not mention it."),
  row("CommandLine", "ambiguous", 2, 3, [`${STP_BASE}/levels/adversary_tool/ (Command-line arguments: CommandLine, Level 2)`, `${STP_BASE}/levels/quicklevels/ (Level 3 and Level 2: command line (Sysmon))`, `${STP_BASE}/examples/robustness/examplemappings/ (WebDAV command-line analytic scored 3)`], "QUICK lists it at both 3 and 2. By ADV the arguments select functionality of an adversary-brought tool (2); a command line that invokes pre-existing OS functionality is 3 (the WebDAV example). The rule text does not say which tool the arguments belong to."),
  row("ParentCommandLine", "ambiguous", 2, 3, [`${STP_BASE}/levels/adversary_tool/ (Command-line arguments: ParentCommandLine, Level 2)`, `${STP_BASE}/levels/quicklevels/ (Level 3 and Level 2: parent command line (Sysmon))`], "Same disagreement as CommandLine."),
  row("IntegrityLevel", "ambiguous", 2, 3, [`${STP_BASE}/levels/preexisting_tool/ (Access/privilege context: integrity level, Level 3)`, `${STP_BASE}/levels/quicklevels/ (Level 3 and Level 2: integrity level (Sysmon))`], "PRE puts it at 3 as a system-assigned context; QUICK also lists it at 2; ADV does not mention it."),
  row("Hashes", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Hash values: Hashes)`, `${STP_BASE}/levels/quicklevels/ (Level 1: Hashes (Sysmon))`], "Any change to the binary gives a new hash."),
  row("ProcessGuid", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Process-instance metadata)`, `${STP_BASE}/levels/quicklevels/ (Level 1: process GUID (Sysmon))`], "Per-execution value."),
  row("ProcessId", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Process-instance metadata)`, `${STP_BASE}/levels/quicklevels/ (Level 1: process ID (Sysmon))`], "Per-execution value."),
  row("ParentProcessGuid", "mapped", 1, 1, [`${STP_BASE}/levels/ephemeral/ (Process-instance metadata)`, `${STP_BASE}/levels/quicklevels/ (Level 1: parent process GUID (Sysmon))`], "Per-execution value."),
  row("ParentProcessId", "mapped", 1, 1, [`${STP_BASE}/levels/quicklevels/ (Level 1: parent process ID (Sysmon))`], "Listed by QUICK only; EPH names ProcessId, ProcessGuid and ParentProcessGuid."),
  row("CurrentDirectory", "mapped", 1, 1, [`${STP_BASE}/levels/quicklevels/ (Level 1: current directory (Sysmon))`], "Listed by QUICK only."),
  row("User", "mapped", 1, 1, [`${STP_BASE}/levels/quicklevels/ (Level 1: user (Sysmon))`], "Listed by QUICK only; EPH does not classify a user field."),
  row("LogonId", "mapped", 1, 1, [`${STP_BASE}/levels/quicklevels/ (Level 1: logon ID (Sysmon))`], "Listed by QUICK only."),
  row("Company", "unmapped", 1, 5, [], UNMAPPED_NOTE),
  row("Description", "unmapped", 1, 5, [], UNMAPPED_NOTE),
  row("Product", "unmapped", 1, 5, [], UNMAPPED_NOTE),
  row("FileVersion", "unmapped", 1, 5, [], UNMAPPED_NOTE),
  row("ParentUser", "unmapped", 1, 5, [], `${UNMAPPED_NOTE} (QUICK lists user, not ParentUser.)`),
  row("UtcTime", "unmapped", 1, 5, [], UNMAPPED_NOTE),
  row("Computer", "unmapped", 1, 5, [], UNMAPPED_NOTE),
];

const FIELD_ROWS = new Map(STP_FIELD_TABLE.map((r) => [r.field, r]));

/** What the atom kinds (value types and modifiers) contribute: nothing, because STP gives no rule for them. */
export const STP_ATOM_KINDS: readonly { kind: string; status: "not distinguished"; note: string; cite: string }[] = [
  { kind: "equals / contains / startswith / endswith / wildcards", status: "not distinguished", note: "Scored by the field. STP names no level for a match mode.", cite: `${STP_BASE}/examples/robustness/scoringanalytic/ (step 2: field choice drives some scores, specific values others; no value rule given)` },
  { kind: "re, windash, cased, base64, base64offset, wide, utf16le", status: "not distinguished", note: "Scored by the field, as above.", cite: `${STP_BASE}/examples/robustness/scoringanalytic/` },
  { kind: "null, exists", status: "not distinguished", note: "A test that the field is absent or present is scored by the field.", cite: `${STP_BASE}/examples/robustness/scoringanalytic/` },
  { kind: "fieldref (one field compared with another)", status: "not distinguished", note: "Needs both fields to hold, so the lower level of the two applies (AND, COMBINE).", cite: `${STP_BASE}/detection-ttv/combiningobservables/` },
];

export interface StpObservable {
  field: string;
  /** Item as written, for example `Image|endswith`. */
  item: string;
  /** First value, truncated, for display. */
  value: string | null;
  level: StpLevel;
  levelMax: StpLevel;
  status: StpRowStatus;
}

export interface StpScore {
  method: "stp-levels-v1";
  /** Lower end of the interval: the level the rule reaches on STP's own pages whatever the ambiguous rows resolve to. */
  level: StpLevel;
  levelName: string;
  /** Upper end of the interval. Equal to `level` when no participating row is ambiguous or unmapped. */
  levelMax: StpLevel;
  /** The observable that sets `level` (the lowest-scoring term of the AND chain that decides the score). */
  limiter: StpObservable;
  /** Event-source column. STP's pages disagree for Sysmon ID 1, so it is "ambiguous". */
  column: "ambiguous";
  columnNote: string;
  /** Fields in the condition whose rows are ambiguous or unmapped, with the reason. */
  ambiguous: { field: string; status: StpRowStatus; note: string }[];
  sources: string[];
}

export const STP_COLUMN_NOTE = `QUICK files Sysmon ID 1 under User-Mode (U); KERNEL lists Sysmon ID 1 as a Kernel-Mode (K) sensor. Not resolved here; the score is the level alone.`;

const clampValue = (s: string) => (s.length > 60 ? s.slice(0, 57) + "..." : s);

function rowFor(field: string): StpFieldRow {
  return FIELD_ROWS.get(field) ?? row(field, "unmapped", 1, 5, [], `${UNMAPPED_NOTE} (A field outside the Sysmon EID 1 schema in CONTRACT section 3.)`);
}

import type { Cond, DetectionItem, Selection, SigmaRule, SigmaValue } from "./sigma/parse.ts";

interface Node {
  lo: StpLevel;
  hi: StpLevel;
  limiter: StpObservable;
}

function valueText(v: SigmaValue | undefined): string | null {
  if (!v) return null;
  switch (v.kind) {
    case "str":
      return clampValue(v.pattern.map((p) => (p.k === "lit" ? p.s : p.k === "any" ? "*" : p.k === "one" ? "?" : `[${p.chars}]`)).join(""));
    case "re":
      return clampValue(v.source);
    case "num":
      return String(v.n);
    case "null":
      return "null";
    case "exists":
      return v.want ? "exists" : "absent";
    case "fieldref":
      return `fieldref ${v.field}`;
  }
}

function itemNode(it: DetectionItem): Node {
  const r = rowFor(it.resolved);
  let lo = r.lo;
  let hi = r.hi;
  let limiterField = it.resolved;
  let status = r.status;
  const first = it.values[0]?.[0];
  if (first?.kind === "fieldref") {
    // fieldref needs both fields to hold: AND, so the lower level applies.
    const o = rowFor(first.field);
    if (o.lo < lo) {
      lo = o.lo;
      limiterField = o.field;
      status = o.status;
    }
    hi = Math.min(hi, o.hi) as StpLevel;
  }
  const obs: StpObservable = {
    field: limiterField,
    item: [it.field, ...it.modifiers].join("|"),
    value: valueText(first),
    level: lo,
    levelMax: hi,
    status,
  };
  return { lo, hi, limiter: obs };
}

type Combine = "and" | "or";

function combine(op: Combine, xs: Node[]): Node {
  if (xs.length === 0) throw new Error("stp: empty combination");
  if (op === "and") {
    let pick = xs[0]!;
    let hi = xs[0]!.hi;
    for (const x of xs) {
      if (x.lo < pick.lo) pick = x;
      if (x.hi < hi) hi = x.hi;
    }
    return { lo: pick.lo, hi, limiter: pick.limiter };
  }
  let pick = xs[0]!;
  let hi = xs[0]!.hi;
  for (const x of xs) {
    if (x.lo > pick.lo) pick = x;
    if (x.hi > hi) hi = x.hi;
  }
  return { lo: pick.lo, hi, limiter: pick.limiter };
}

function flip(op: Combine, neg: boolean): Combine {
  return neg ? (op === "and" ? "or" : "and") : op;
}

function selectionNode(sel: Selection, neg: boolean): Node {
  if (sel.kind === "map") {
    if (sel.items.length === 0) throw new Error("stp: empty selection");
    return combine(flip("and", neg), sel.items.map(itemNode));
  }
  return combine(flip("or", neg), sel.maps.map((m) => selectionNode(m, neg)));
}

function condNode(rule: SigmaRule, c: Cond, neg: boolean, used: Set<string>): Node {
  switch (c.op) {
    case "ref": {
      const s = rule.selections[c.name];
      if (!s) throw new Error(`stp: condition names unknown selection ${c.name}`);
      used.add(c.name);
      return selectionNode(s, neg);
    }
    case "of": {
      const nodes = c.names.map((n) => {
        const s = rule.selections[n];
        if (!s) throw new Error(`stp: condition names unknown selection ${n}`);
        used.add(n);
        return selectionNode(s, neg);
      });
      return combine(flip(c.quant === "all" ? "and" : "or", neg), nodes);
    }
    case "not":
      return condNode(rule, c.arg, !neg, used);
    case "and":
    case "or":
      return combine(flip(c.op, neg), c.args.map((a) => condNode(rule, a, neg, used)));
  }
}

/** Fields of the selections the condition uses, for the ambiguity list. */
function fieldsOf(sel: Selection, out: Set<string>): void {
  if (sel.kind === "map") {
    for (const it of sel.items) {
      out.add(it.resolved);
      const v = it.values[0]?.[0];
      if (v?.kind === "fieldref") out.add(v.field);
    }
  } else for (const m of sel.maps) fieldsOf(m, out);
}

/** Score a parsed Sigma rule. Pure and deterministic. */
export function scoreStp(rule: SigmaRule): StpScore {
  const used = new Set<string>();
  const n = condNode(rule, rule.condition, false, used);
  const fields = new Set<string>();
  for (const name of used) fieldsOf(rule.selections[name]!, fields);
  const ambiguous = [...fields]
    .map((f) => rowFor(f))
    .filter((r) => r.status !== "mapped")
    .map((r) => ({ field: r.field, status: r.status, note: r.note }));
  return {
    method: "stp-levels-v1",
    level: n.lo,
    levelName: STP_LEVEL_NAMES[n.lo],
    levelMax: n.hi,
    limiter: n.limiter,
    column: "ambiguous",
    columnNote: STP_COLUMN_NOTE,
    ambiguous,
    sources: [`${STP_BASE}/levels/`, `${STP_BASE}/levels/quicklevels/`, `${STP_BASE}/detection-ttv/combiningobservables/`, `${STP_BASE}/examples/robustness/scoringanalytic/`],
  };
}

/** The score in one line: "Level 1 (Ephemeral), limited by Image|endswith \\powershell.exe". */
export function stpSummary(s: StpScore): string {
  const range = s.levelMax === s.level ? `Level ${s.level} (${s.levelName})` : `Level ${s.level} to ${s.levelMax}, scored at ${s.level} (${s.levelName})`;
  const lim = s.limiter;
  return `${range}, limited by ${lim.item}${lim.value !== null ? ` ${JSON.stringify(lim.value)}` : ""}`;
}
