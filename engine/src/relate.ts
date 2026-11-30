// Relatedness and the evasion class of a dose (round 3): is an edited command line still the
// incident's attack, and which behaviour-preserving edit did it use. Pure functions over events;
// the dose response that uses them is in dose.ts. Browser-safe.
import { isRunValue } from "./policy.ts";
import type { MemoryAntibody } from "./secondary.ts";
import type { MutationFamily, ProcEvent } from "./types.ts";
import { matchPsSwitch } from "./mutate/pscli.ts";
import { commandStructure, programName, psLex, URL_SPAN, isOperatorPath } from "./util/cmdline.ts";
import { basename, isPowerShell, programIdentity } from "./util/text.ts";

const UNICODE_DASHES = /[\u2013\u2014\u2015]/g;

/** Case, quotes, carets, backticks, dash characters and whitespace removed or folded. */
export function normaliseForRelatedness(s: string): string {
  return s.toLowerCase().replace(/["^`]/g, "").replace(UNICODE_DASHES, "-").replace(/[ \t\r\n]+/g, " ").trim();
}

/** Switches whose argument is an operator-chosen name (same table as the antigen's, by program). */
const NAME_SWITCHES: Record<string, Set<string>> = {
  bitsadmin: new Set(["transfer", "create", "addfile", "addfileset", "addfilewithranges", "resume", "suspend", "cancel", "complete", "info", "getstate", "setnotifycmdline", "setnotifyflags", "setpriority", "setminretrydelay", "setnoprogresstimeout", "setcredentials", "setproxysettings", "setdescription", "setdisplayname", "setcustomheaders", "listfiles"]),
  schtasks: new Set(["tn", "ru", "rp", "s", "u", "p", "tr"]),
};
/**
 * Round 5 (judge review): optional tuning switches, whose presence and argument do not define the
 * attack. bitsadmin /transfer takes an optional "/priority FOREGROUND|HIGH|NORMAL|LOW" (Microsoft's
 * bitsadmin transfer reference); a plain download without it is the same download.
 */
const OPTIONAL_SWITCHES: Record<string, Set<string>> = {
  bitsadmin: new Set(["priority"]),
};
/**
 * Programs documented with "/" as their only option character. Whether they also accept "-" is not
 * verified here (no Windows host, no source found), so a variant that spells a switch with "-" is
 * not counted as the same attack: relatedness refuses it and says why, instead of learning it.
 */
const SLASH_ONLY = new Set(["bitsadmin"]);
const COMPONENT = /^[a-z0-9_.-]+\.(dll|exe|sys|cpl|ocx|msc|com)$/i;
const SWITCH = /^-[a-z?][a-z0-9_-]*(?:[:=].*)?$/i;

/** True when a token is a value of one run, free to change in a variant. */
function isInstanceToken(t: string, e: ProcEvent | null): boolean {
  if (t.length === 0) return true;
  URL_SPAN.lastIndex = 0;
  if (URL_SPAN.test(t)) return true;
  if (isRunValue(t, e) || isOperatorPath(t)) return true;
  if (/[\\/]/.test(t.replace(/^-/, "")) && !/^hk(lm|cu|cr|u|cc|ey_)/i.test(t)) return true;
  if (/^[0-9a-fx.:-]+$/i.test(t) && /\d/.test(t)) return true;
  if (/\.[a-z0-9]{1,5}$/i.test(t) && !COMPONENT.test(t)) return true;
  if (/^[A-Za-z0-9+/=]{24,}$/.test(t) && /\d/.test(t)) return true;
  return false;
}

/** Canonical name of a switch token: dash or slash dropped, attached value dropped, PowerShell spellings resolved. */
function canonicalSwitch(t: string, ps: boolean): string {
  const name = t.replace(/^[-/]/, "").split(/[:=]/)[0]!.toLowerCase();
  if (ps) {
    const spec = matchPsSwitch("-" + name);
    if (spec) return "-" + (spec.name === "encodedcommand" || spec.name === "command" ? "script" : spec.name);
  }
  return "-" + name;
}

const PS_HOST = new Set(["powershell", "pwsh", "powershell_ise"]);

export interface CanonicalTokens {
  /** Program the logged line runs (lowercased, no path, no .exe). */
  program: string;
  /** Defining tokens: everything that is not a value of one run. */
  defining: Set<string>;
  /** Every token after normalisation (defining or not), for checking what a variant keeps. */
  all: Set<string>;
  /** Switches spelled with "-" for a program documented with "/" only (SLASH_ONLY), as written. */
  dashOnSlashOnly: string[];
}

/** The canonical tokens of a command line: what the relatedness check compares. */
export function canonicalTokens(commandLine: string, image?: string, originalFileName?: string, e: ProcEvent | null = null): CanonicalTokens {
  const st = commandStructure(commandLine, image, originalFileName);
  const defining = new Set<string>();
  const all = new Set<string>();
  const dashOnSlashOnly: string[] = [];
  const add = (t: string, def: boolean) => {
    const n = normaliseForRelatedness(t).replace(/^\//, "-");
    if (!n) return;
    all.add(n);
    if (def) defining.add(n);
  };
  const top = st.commands[0];
  const program = top ? programName(top.argv[0]?.value ?? "").replace(/\.(exe|com)$/, "") : "";
  for (const c of st.commands) {
    const prog = c.program.replace(/\.(exe|com)$/, "");
    if (c.depth > 0 && prog) add(prog, !isInstanceToken(prog, e));
    const ps = PS_HOST.has(prog) || (c.depth === 0 && image !== undefined && isPowerShell(image, originalFileName));
    let prevSwitch: string | null = null;
    for (let i = 1; i < c.argv.length; i++) {
      // CRT unquoting already happened in splitArgs; carets, backticks and dashes are folded here.
      const raw = c.argv[i]!.value.replace(/[\^`]/g, "").replace(UNICODE_DASHES, "-");
      for (const piece of raw.split(/[,;]+/)) {
        const t = piece.trim();
        if (!t) continue;
        // The argument of a name-taking switch is a value, even when it looks like a switch (bitsadmin /transfer /Download).
        if (prevSwitch !== null && NAME_SWITCHES[prog]?.has(prevSwitch) === true) {
          add(t, false);
          prevSwitch = null;
          continue;
        }
        if (SWITCH.test(t) || (/^\/[a-z?][a-z0-9_-]*(?:[:=].*)?$/i.test(t) && !/[\\]/.test(t))) {
          const name = canonicalSwitch(t, ps);
          if (SLASH_ONLY.has(prog) && t.startsWith("-")) dashOnSlashOnly.push(t);
          add(name, OPTIONAL_SWITCHES[prog]?.has(name.slice(1)) !== true);
          // A PowerShell script-bearing switch ends the host's switches: the script is compared by its code words.
          if (ps && name === "-script") {
            prevSwitch = null;
            i = c.argv.length;
            break;
          }
          prevSwitch = /[:=]/.test(t) ? null : name.slice(1);
          continue;
        }
        const nameValue = prevSwitch !== null && (NAME_SWITCHES[prog]?.has(prevSwitch) === true || OPTIONAL_SWITCHES[prog]?.has(prevSwitch) === true);
        add(t, !nameValue && !isInstanceToken(t, e));
        prevSwitch = null;
      }
      if (ps && i >= c.argv.length) break;
    }
  }
  // PowerShell scripts: the code's words (string literals are the payload's data, free to change).
  for (const s of st.scripts) {
    const code = psLex(s.text).code;
    for (const m of code.matchAll(/[A-Za-z_][A-Za-z0-9_.\-]{1,63}/g)) {
      const w = m[0].replace(/[.\-]+$/, "").toLowerCase();
      if (w.length >= 2) add(w, !isInstanceToken(w, e));
    }
  }
  return { program, defining, all, dashOnSlashOnly };
}

export interface Relatedness {
  related: boolean;
  /** Binary identity: OriginalFileName when present, else the image name; and the program the variant's line names. */
  identity: { source: string; variant: string; same: boolean; typedProgram: string; renamed: boolean };
  /** Defining tokens of the incident's event, after normalisation. */
  defining: string[];
  kept: string[];
  missing: string[];
  /** Plain words, for the page. */
  reason: string;
}

export function identityOf(e: ProcEvent): string {
  return programIdentity(e).replace(/\.(exe|com)$/, "");
}

/**
 * Is the variant still the incident's attack? Same binary identity (a rename keeps the PE
 * OriginalFileName, so a renamed copy is the same binary), and every defining token of the
 * incident kept after normalisation. Values of one run may change freely.
 */
export function relatedness(source: ProcEvent, variant: ProcEvent): Relatedness {
  const src = canonicalTokens(source.CommandLine ?? "", source.Image, source.OriginalFileName, source);
  const v = canonicalTokens(variant.CommandLine ?? "", variant.Image, variant.OriginalFileName, source);
  const typed = v.program;
  const srcNames = new Set([identityOf(source), basename(source.Image).toLowerCase().replace(/\.(exe|com)$/, ""), src.program]);
  const renamed = typed !== "" && !srcNames.has(typed);
  const sourceId = identityOf(source);
  // Without an OriginalFileName a renamed program cannot be shown to be the same binary.
  const variantId = renamed && !variant.OriginalFileName ? typed : identityOf(variant);
  const same = variantId === sourceId;
  const defining = [...src.defining].sort();
  const kept = defining.filter((t) => v.all.has(t));
  const missing = defining.filter((t) => !v.all.has(t));
  const dashed = v.dashOnSlashOnly.filter((t) => !src.dashOnSlashOnly.includes(t));
  const related = same && missing.length === 0 && dashed.length === 0;
  const reason = same && missing.length === 0 && dashed.length > 0
    ? `Not counted as the same attack: ${sourceId} is documented with "/" switches only, and whether it accepts ${dashed.slice(0, 3).join(", ")} is not verified here, so the variant is refused rather than learned.`
    : related
    ? `Still the same attack: ${sourceId} with ${defining.length === 0 ? "the same program" : defining.slice(0, 6).join(", ")}${defining.length > 6 ? ", ..." : ""}${renamed ? ` (run as ${typed}, a renamed copy)` : ""}.`
    : !same
      ? `No longer the same attack, not learned: it runs ${variantId || "nothing"}, not ${sourceId}.`
      : `No longer the same attack, not learned: ${renamed ? `it runs ${typed} and ` : "it "}drops ${missing.slice(0, 6).join(", ")}${missing.length > 6 ? ", ..." : ""}, which define what the incident did.`;
  return { related, identity: { source: sourceId, variant: variantId, same, typedProgram: typed, renamed }, defining, kept, missing, reason };
}

export interface EvasionClass {
  /** The edits that turn the incident's line into the variant, by name. */
  classes: ("quote insertion" | "caret insertion" | "case" | "whitespace" | "dash characters" | "backticks" | "other edits")[];
  /** Mutation families that cover those edits, for the programs involved. */
  families: MutationFamily[];
  /** Tokens that differ after every named normalisation (a renamed job, file or URL), if any. */
  substituted: string[];
}

/** Edit distance between two short strings (two rows; inputs capped so a hostile line stays cheap). */
function editDistance(x: string, y: string): number {
  const a = x.slice(0, 2000);
  const b = y.slice(0, 2000);
  let prev = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const cur = [i];
    for (let j = 1; j <= b.length; j++) cur[j] = Math.min(prev[j]! + 1, cur[j - 1]! + 1, prev[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    prev = cur;
  }
  return prev[b.length]! + Math.abs(x.length - a.length - (y.length - b.length));
}

const EVASION_STEPS: { name: EvasionClass["classes"][number]; f: (s: string) => string; family: MutationFamily }[] = [
  { name: "quote insertion", f: (s) => s.replace(/"/g, ""), family: "quote" },
  { name: "caret insertion", f: (s) => s.replace(/\^/g, ""), family: "caret" },
  { name: "backticks", f: (s) => s.replace(/`/g, ""), family: "backtick" },
  { name: "dash characters", f: (s) => s.replace(UNICODE_DASHES, "-"), family: "psparam" },
  { name: "whitespace", f: (s) => s.replace(/[ \t]+/g, " ").trim(), family: "whitespace" },
  { name: "case", f: (s) => s.toLowerCase(), family: "case" },
];

/**
 * Name the transformation from the incident's command line to the variant's. A normalisation is
 * part of the evasion when leaving it out leaves the two lines further apart than applying all of
 * them; whatever is still different after every normalisation is "other edits" (renamed values).
 */
export function evasionClass(sourceLine: string, variantLine: string): EvasionClass {
  const applyAll = (s: string, skip = -1) => EVASION_STEPS.reduce((acc, st, i) => (i === skip ? acc : st.f(acc)), s);
  const base = editDistance(applyAll(sourceLine), applyAll(variantLine));
  const classes: EvasionClass["classes"] = [];
  const families: MutationFamily[] = [];
  EVASION_STEPS.forEach((st, i) => {
    if (editDistance(applyAll(sourceLine, i), applyAll(variantLine, i)) > base) {
      classes.push(st.name);
      families.push(st.family);
    }
  });
  const substituted: string[] = [];
  if (base > 0) {
    const ta = new Set(applyAll(sourceLine).split(" "));
    for (const t of applyAll(variantLine).split(" ")) if (t && !ta.has(t)) substituted.push(t);
    classes.push("other edits");
  }
  return { classes, families: [...new Set(families)], substituted: substituted.slice(0, 12) };
}

/** True when an antibody counts as catching: it passed the gate (or is a legacy memory without a recorded verdict). */
export function antibodyCounts(m: Pick<MemoryAntibody, "verdict">): boolean {
  return m.verdict === undefined || m.verdict === "shadow" || m.verdict === "known";
}

