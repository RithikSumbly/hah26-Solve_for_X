// Antigen extraction: the candidate atoms (field, modifier, value) that make the seed events
// foreign, each with how often it fires on self (benign training events). Atoms that would tie a
// rule to the emulation harness, to one host or to one run are excluded by the atom policy
// (src/policy.ts) and listed with the reason, never used silently. Behaviour atoms are read from
// the command structure (src/util/cmdline.ts): the program a line runs and every program cmd.exe
// runs for it, their switches and verbs, and the code (never the string literals) of PowerShell
// scripts, decoded when they were sent as -EncodedCommand.
import { parseSigma } from "./sigma/parse.ts";
import { compileRule, type CompiledRule } from "./sigma/compile.ts";
import { renderRule } from "./sigma/render.ts";
import { EventView, capField } from "./sigma/view.ts";
import type { Atom, AtomSource, Gene, InjectionFinding, ProcEvent } from "./types.ts";
import { sha256Hex } from "./util/hash.ts";
import { DASH_CLASS, basename, isPowerShell } from "./util/text.ts";
import { parsePsCli, psSpellings, PS_SWITCHES } from "./mutate/pscli.ts";
import { ENUM_VALUES, POLICY_RULES, atomPolicy, isGeneric, isRegistryPath, isRunValue, type PolicyRule } from "./policy.ts";
import { URL_SPAN, commandStructure, isOperatorPath, isPathToken, type CommandStructure } from "./util/cmdline.ts";

const SWITCH_RX = new RegExp("^" + DASH_CLASS + "[A-Za-z?][A-Za-z0-9_\\-]*([:=].*)?$", "s");

export interface LintNote {
  value: string;
  reason: string;
  /** extension: id of the atom-policy entry that excluded the value (src/policy.ts). */
  rule?: string;
}

export interface Antigen {
  atoms: Atom[];
  lint: LintNote[];
}

/**
 * The field that says what the process does. Parent fields are context (how it was launched):
 * a rule may use them, but never as its behaviour condition (round 3; before it, ParentImage and
 * ParentCommandLine counted as behaviour and rules could be anchored on the harness launcher).
 */
export const BEHAVIOUR_FIELDS = new Set(["CommandLine"]);

/** Program identity alone (Image, OriginalFileName) and launch context alone are never a detection; behaviour atoms are. */
export function isBehaviourField(field: string): boolean {
  return BEHAVIOUR_FIELDS.has(field);
}

/** Longest value an atom may carry: a longer condition is an instance of one run, and long values cost time downstream. */
export const MAX_ATOM_CHARS = 256;
const COMPONENT_EXT = /^[a-z0-9_.-]+\.(dll|exe|sys|cpl|ocx|msc|com)$/i;
const DIGIT_WORD_OK = /^(win|x|utf|ipv|sha|md|base|int|uint|system|syswow|rundll|regsvr|procdump|kernel|shell|advapi|wow|net|ws2_|bcrypt|crypt|wininet|winhttp|ieframe|dbgcore|comsvcs)\d+(\.(dll|exe))?$/i;

/** Switches whose argument is a command to run, not a value: cmd.exe /c /k /r and PowerShell -Command. */
const COMMAND_SWITCH = /^[-/](c|k|r|command|comman|comma|comm|com|co)$/i;
/**
 * Switches whose argument is a name the operator chooses (documented syntax): the BITS job name
 * after bitsadmin's job commands, schtasks' task name, account and password, a remote host. The
 * name is an instance of one run however general it looks (bitsadmin /transfer /Download: the
 * job is called "/Download").
 */
const NAME_SWITCHES: Record<string, Set<string>> = {
  "bitsadmin.exe": new Set([
    "transfer", "create", "addfile", "addfileset", "addfilewithranges", "resume", "suspend", "cancel", "complete", "info",
    "getstate", "setnotifycmdline", "setnotifyflags", "setpriority", "setminretrydelay", "setnoprogresstimeout",
    "setcredentials", "setproxysettings", "setdescription", "setdisplayname", "setcustomheaders", "listfiles", "getbytestotal",
  ]),
  "schtasks.exe": new Set(["tn", "ru", "rp", "s", "u", "p"]),
};
/** Switches whose argument is a name the system or a product defines (reg.exe /v: the registry value name). */
const STABLE_VALUE_SWITCHES: Record<string, Set<string>> = {
  "reg.exe": new Set(["v", "t"]),
};

// ------------------------------------------------------------------ where a value occurs

type TokenClass = "program" | "switch" | "free" | "registry" | "system-path" | "name" | "switch-value" | "run" | "literal";

interface TokenIndexEntry {
  text: string;
  lower: string;
  cls: TokenClass;
}

const tokenIndexCache = new WeakMap<ProcEvent, TokenIndexEntry[]>();
const structureCache = new WeakMap<ProcEvent, CommandStructure>();

export function structureOf(e: ProcEvent): CommandStructure {
  let s = structureCache.get(e);
  if (!s) {
    s = commandStructure(capField(e.CommandLine ?? ""), e.Image, e.OriginalFileName);
    structureCache.set(e, s);
  }
  return s;
}

function isSwitchText(v: string): boolean {
  return SWITCH_RX.test(v);
}

function switchName(v: string): string {
  return v.replace(new RegExp("^" + DASH_CLASS), "").split(/[:=]/)[0]!.toLowerCase();
}

/** Every token of the seed's command structure with the role it plays. */
function tokenIndex(e: ProcEvent): TokenIndexEntry[] {
  const cached = tokenIndexCache.get(e);
  if (cached) return cached;
  const out: TokenIndexEntry[] = [];
  const st = structureOf(e);
  const push = (text: string, cls: TokenClass) => {
    if (text) out.push({ text, lower: text.toLowerCase(), cls });
  };
  /**
   * One argument, split into pieces: URLs first (run values wherever they sit), then the rest on
   * commas, semicolons, brackets and blanks (rundll32's "dll,Export", a script inside quotes), a
   * switch's attached value apart from its name (/i:value). Each piece is a run value (harness, user
   * or temp path, host, an absolute path outside the system folders), a registry path, a system
   * path, or takes the class of the argument's position.
   */
  const add = (text: string, cls: TokenClass) => {
    if (!text) return;
    if (cls === "literal" || cls === "program") {
      push(text, cls);
      return;
    }
    let rest = text;
    for (const m of text.matchAll(URL_SPAN)) {
      push(m[0], "run");
      rest = rest.replace(m[0], " ");
    }
    for (let piece of rest.split(/[\s,;(){}"'|]+/)) {
      if (!piece) continue;
      let pieceCls = cls;
      if (cls === "switch" && /[:=]/.test(piece) && SWITCH_RX.test(piece)) {
        const at = piece.search(/[:=]/);
        push(piece.slice(0, at), "switch");
        piece = piece.slice(at + 1);
        pieceCls = "switch-value";
        if (!piece) continue;
      }
      if (isRunValue(piece, e) || isOperatorPath(piece)) push(piece, "run");
      else if (isRegistryPath(piece)) push(piece, "registry");
      else if (isPathToken(piece) && !(pieceCls === "switch" && SWITCH_RX.test(piece))) push(piece, "system-path");
      else push(piece, pieceCls);
    }
  };
  for (const c of st.commands) {
    const isPs = c.program === "powershell.exe" || c.program === "powershell" || c.program === "pwsh.exe" || c.program === "pwsh" || (c.depth === 0 && isPowerShell(e.Image, e.OriginalFileName));
    if (c.argv[0]) {
      // The program's name is behaviour wherever it was installed; its folder is a location.
      push(basename(c.argv[0].value.replace(/"/g, "")), "program");
      push(c.argv[0].value, isRunValue(c.argv[0].value, e) || isOperatorPath(c.argv[0].value) ? "run" : "system-path");
    }
    if (isPs) {
      // PowerShell's own switches, then the script (classified below from the lexed script).
      const cli = parsePsCli(c.argv.map((a) => a.raw).join(" "));
      const scriptStart = cli.terminal ? cli.terminal.startIdx : cli.argv.length;
      for (let i = 1; i < Math.min(scriptStart, c.argv.length); i++) {
        const v = c.argv[i]!.value;
        if (cli.encodedIdx !== null && i === cli.encodedIdx + 1) add(v, "run");
        else add(v, isSwitchText(v) ? "switch" : ENUM_VALUES.has(v.toLowerCase()) ? "free" : "switch-value");
      }
      continue;
    }
    const prog = c.program.endsWith(".exe") ? c.program : c.program + ".exe";
    const names = NAME_SWITCHES[prog];
    const stable = STABLE_VALUE_SWITCHES[prog];
    for (let i = 1; i < c.argv.length; i++) {
      const v = c.argv[i]!.value;
      const prev = c.argv[i - 1]!.value;
      const prevIsSwitch = i > 1 && isSwitchText(prev) && !/[\\:=]/.test(prev) && !COMMAND_SWITCH.test(prev);
      let cls: TokenClass;
      if (prevIsSwitch && names?.has(switchName(prev))) cls = "name";
      else if (isSwitchText(v) && !isPathToken(v.split(/[:=]/)[0]!)) cls = "switch";
      else if (prevIsSwitch && stable?.has(switchName(prev))) cls = "free";
      else if (prevIsSwitch && !ENUM_VALUES.has(v.toLowerCase())) cls = "switch-value";
      else cls = "free";
      add(v, cls);
    }
  }
  for (const s of st.scripts) {
    for (const w of s.code.split(/[\s;|(){}[\],=+]+/)) add(w, "free");
    for (const lit of s.literals) add(lit, "literal");
  }
  // URLs anywhere in the line are run values, whatever token they sit in.
  for (const m of capField(e.CommandLine ?? "").matchAll(URL_SPAN)) push(m[0], "run");
  tokenIndexCache.set(e, out);
  return out;
}

const isAlnum = (c: string | undefined) => c !== undefined && /[a-z0-9]/i.test(c);

/** v occurs in t as a whole word: not glued to letters or digits on a side where v itself starts or ends with one. */
function containsWord(t: string, v: string): boolean {
  for (let i = t.indexOf(v); i >= 0; i = t.indexOf(v, i + 1)) {
    const before = i === 0 || !isAlnum(v[0]) || !isAlnum(t[i - 1]);
    const after = i + v.length >= t.length || !isAlnum(v[v.length - 1]) || !isAlnum(t[i + v.length]);
    if (before && after) return true;
  }
  return false;
}

/** Programs the seeds run (file names with and without .exe, lowercased): identity, never an anchor. */
export function seedPrograms(seeds: readonly ProcEvent[]): Set<string> {
  const out = new Set<string>();
  for (const e of seeds) {
    for (const n of [basename(e.Image), e.OriginalFileName ?? ""]) {
      const l = n.toLowerCase();
      if (l) {
        out.add(l);
        out.add(l.replace(/\.(exe|com|dll)$/, ""));
      }
    }
    for (const c of structureOf(e).commands) {
      if (!c.program) continue;
      out.add(c.program);
      out.add(c.program.replace(/\.(exe|com)$/, ""));
    }
  }
  return out;
}

export interface ValueClass {
  generality: "identity" | "general" | "instance";
  /** Set when the value occurs only in run values (URLs, user and temp paths, harness paths, script literals): exclude. */
  exclude: PolicyRule | null;
}

/**
 * Is a value general behaviour (a switch, verb, cmdlet or API name, a program, a registry target)
 * or an instance string of this one run? Decided from where the value occurs in the seeds'
 * command structure: a value that occurs only inside URLs, user, temp or harness paths, or the
 * string literals of a PowerShell script is excluded (one run's locations and data); a value
 * that occurs only as an operator-chosen name (a BITS job, a task, an account) or as the value of
 * a switch is an instance (penalised by selection, never an anchor); everything else is general.
 */
export function valueClass(field: string, value: string, seeds: readonly ProcEvent[]): ValueClass {
  if (field === "Image" || field === "OriginalFileName") return { generality: "identity", exclude: null };
  if (field !== "CommandLine" && field !== "ParentCommandLine") return { generality: "general", exclude: null };
  const parts = value.trim().split(/\s+/);
  const core = (parts.length > 1 ? parts.slice(1).join(" ") : parts[0]!).replace(/^[-/\u2013\u2014\u2015]/, "");
  if (core.length === 0) return { generality: "general", exclude: null };
  if (core.length > MAX_ATOM_CHARS) return { generality: "instance", exclude: null };
  if (/:\/\//.test(core)) return { generality: "instance", exclude: POLICY_RULES.onlyInRunValues };
  if (ENUM_VALUES.has(core.toLowerCase())) return { generality: "general", exclude: null };
  const v = value.trim().toLowerCase();
  const classes = new Set<TokenClass>();
  for (const e of seeds) {
    for (const t of tokenIndex(e)) if (containsWord(t.lower, v)) classes.add(t.cls);
  }
  // A file type names the kind of payload (a scriptlet, an HTA, an INF), wherever the file was kept.
  if (/^\.[a-z0-9]{1,5}$/i.test(core) || /^\.[a-z0-9]{1,5}$/i.test(value.trim())) return { generality: "general", exclude: null };
  if (classes.size > 0 && [...classes].every((c) => c === "run" || c === "literal")) {
    return { generality: "instance", exclude: classes.has("literal") && !classes.has("run") ? POLICY_RULES.scriptLiteral : POLICY_RULES.onlyInRunValues };
  }
  const meaningful = [...classes].filter((c) => c !== "run" && c !== "literal");
  // A bare system component or program named as a switch's value (procdump -ma lsass.exe) is the target, not a name of this run.
  if (meaningful.length > 0 && meaningful.every((c) => c === "name" || c === "switch-value") && !(meaningful.every((c) => c === "switch-value") && COMPONENT_EXT.test(core))) {
    return { generality: "instance", exclude: null };
  }
  if (classes.has("program") || classes.has("switch") || classes.has("registry") || classes.has("free")) {
    // Path-shaped or file-shaped values that never stand on their own are instances.
    if (/[\\/]/.test(core) && !classes.has("registry")) return { generality: "instance", exclude: null };
    if (/\.[a-z0-9]{1,4}$/i.test(core) && !/^\.[a-z0-9]{1,5}$/i.test(core) && !COMPONENT_EXT.test(core)) return { generality: "instance", exclude: null };
    if (/[a-z]/i.test(core) && /\d/.test(core) && !DIGIT_WORD_OK.test(core) && !COMPONENT_EXT.test(core) && !classes.has("program")) return { generality: "instance", exclude: null };
    return { generality: "general", exclude: null };
  }
  if (classes.has("system-path")) return { generality: "general", exclude: null };
  // Not found in any token (a decoded-script atom tested in Base64 form, an injection match): judge by shape.
  if (/[\\/]/.test(core)) return { generality: "instance", exclude: null };
  if (/\.[a-z0-9]{1,4}$/i.test(core) && !/^\.[a-z0-9]{1,5}$/i.test(core) && !COMPONENT_EXT.test(core)) return { generality: "instance", exclude: null };
  if (/[a-z]/i.test(core) && /\d/.test(core) && !DIGIT_WORD_OK.test(core)) return { generality: "instance", exclude: null };
  return { generality: "general", exclude: null };
}

/** Generality of a value (kept for callers of round 1 and 2): see valueClass. */
export function valueGenerality(field: string, value: string, seeds: readonly ProcEvent[]): "identity" | "general" | "instance" {
  return valueClass(field, value, seeds).generality;
}

/**
 * Literal text of a regular expression produced by the maturation operators (caret, backtick,
 * quote and blank tolerance, dash classes, PowerShell switch spellings), so a regex gene can be
 * judged by the token it was matured from.
 */
export function literalSkeleton(rx: string): string {
  let s = rx.replace(/^\(\?i\)/, "");
  s = s.replace(/\[-\/[^\]]*\]/g, "-");
  s = s.replace(/\(\?:([^|)]*)[^)]*\)/g, "$1");
  s = s.replace(/\[[^\]]*\]\{0,\d+\}/g, "").replace(/\\\^\?/g, "").replace(/`\?/g, "");
  s = s.replace(/\\s\{1,\d+\}/g, " ").replace(/\\b/g, "");
  s = s.replace(/\\(.)/g, "$1");
  return s;
}

export function atomGene(a: Pick<Atom, "field" | "modifiers" | "value">): Gene {
  return { field: a.field, modifiers: a.modifiers, values: [a.value] };
}

/** Compile a single gene through the real Sigma path, so atom semantics equal rule semantics. */
export function compileGene(g: Gene): CompiledRule {
  const yaml = renderRule(
    { id: "00000000-0000-4000-8000-000000000000", title: "atom", description: "atom", author: "Mithridate", tags: [], level: "low", falsepositives: [] },
    { clauses: [{ genes: [g] }] },
  );
  return compileRule(parseSigma(yaml));
}

const STOP = new Set(["the", "and", "for", "with", "exe", "true", "false", "null", "http", "https", "www", "com"]);

interface Raw {
  field: string;
  modifiers: string[];
  value: string;
  source: AtomSource;
}

function words(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/[A-Za-z_][A-Za-z0-9_.\-]{2,63}/g)) {
    const w = m[0].replace(/[.\-]+$/, "");
    if (w.length >= 3 && !STOP.has(w.toLowerCase())) out.add(w);
  }
  return [...out];
}

function extensions(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/\.(ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|wsh|hta|sct|dll|scr|cpl|inf|xsl|msi|dmp|lnk|reg|txt|zip)\b/gi)) out.add(m[0]);
  return [...out];
}

/** An OriginalFileName that is a plain file name; anything else (padding, spaces) cannot be paired with an Image suffix. */
const OFN_FILE_NAME = /^[A-Za-z0-9_.\-]+\.(exe|com|dll|scr|cpl|msc)$/i;

const PS_PROGRAMS = new Set(["powershell.exe", "powershell", "pwsh.exe", "pwsh", "powershell_ise.exe"]);
const CMD_NAMES = new Set(["cmd", "powershell", "pwsh"]);
const ENCODED_SPELLINGS = psSpellings(PS_SWITCHES.find((s) => s.name === "encodedcommand")!).sort((a, b) => b.length - a.length || (a < b ? -1 : 1));
/**
 * Encoded-content structure: a PowerShell -EncodedCommand switch (any accepted spelling, any of
 * the five switch characters) followed by at least 32 Base64 characters. It names the encoding,
 * not one payload. Bounded repetition only.
 */
export const ENCODED_STRUCTURE_RX = `[-/\\u2013\\u2014\\u2015](?:${ENCODED_SPELLINGS.join("|")})[ \\t]{1,8}["']?[A-Za-z0-9+/]{32}`;

/** Start of a verb-phrase pattern: the program name begins the line or follows a separator, quote or path. */
const VERB_PHRASE_PREFIX = `(?:^|[\\\\/ \\t"])`;

/**
 * Verb phrase: a program and the verb it is given first (wevtutil cl, wmic shadowcopy), as one
 * bounded pattern that binds the cmd.exe wrapper and the child alike. Short verbs (cl) are the
 * defining action of some tools and too short to stand alone. Generic verbs (add, delete, query)
 * never form a phrase.
 */
export function verbPhrasePattern(program: string, verb: string): string {
  const esc = (t: string) => t.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
  return `${VERB_PHRASE_PREFIX}${esc(program)}(?:\\.exe)?"?[ \\t]{1,8}${esc(verb)}\\b`;
}

/** Our own structural patterns (encoded content, verb phrases): built from behaviour, never from a run value. */
export function isStructuralPattern(rx: string): boolean {
  return rx === ENCODED_STRUCTURE_RX || rx.startsWith(VERB_PHRASE_PREFIX);
}

/**
 * Identity atoms that survive renames: when OriginalFileName binds every seed, it replaces Image
 * and the command-line name of the seeds' own program (a rename changes both, never the PE
 * version resource). Names of programs a cmd.exe wrapper runs stay: they are what the wrapper does.
 */
export function preferRobustIdentity<T extends Pick<Atom, "field" | "seedHits" | "seedTotal" | "value" | "source">>(atoms: readonly T[]): T[] {
  const ofn = atoms.find((a) => a.field === "OriginalFileName" && a.source === "original" && a.seedHits === a.seedTotal);
  if (!ofn) return [...atoms];
  const own = new Set(atoms.filter((a) => a.field === "Image").map((a) => basename(a.value).toLowerCase().replace(/\.(exe|com)$/, "")));
  own.add(ofn.value.toLowerCase().replace(/\.(exe|com)$/, ""));
  return atoms.filter((a) => a.field !== "Image" && !(a.source === "program" && own.has(a.value.toLowerCase())));
}

function rawAtomsFor(e: ProcEvent, lint: (value: string, rule: PolicyRule) => void): Raw[] {
  const out: Raw[] = [];
  const img = basename(e.Image);
  if (img) out.push({ field: "Image", modifiers: ["endswith"], value: "\\" + img, source: "image" });
  if (e.OriginalFileName) out.push({ field: "OriginalFileName", modifiers: [], value: e.OriginalFileName, source: "original" });
  // A renamed binary: the PE says it is one program and the file on disk is called something else.
  // The mismatch itself is the behaviour (a masquerade), and it survives any rename.
  if (e.OriginalFileName && OFN_FILE_NAME.test(e.OriginalFileName) && img && img.toLowerCase() !== e.OriginalFileName.toLowerCase()) {
    out.push({ field: "OriginalFileName", modifiers: ["mismatch"], value: e.OriginalFileName, source: "mismatch" });
  }
  const parent = basename(e.ParentImage ?? "");
  if (parent) out.push({ field: "ParentImage", modifiers: ["endswith"], value: "\\" + parent, source: "parent" });
  const st = structureOf(e);
  // Programs: the program the line runs and every program cmd.exe runs for it. As a command-line
  // condition it binds the cmd.exe wrapper and the child process alike.
  for (const c of st.commands) {
    const prog = c.program.replace(/\.(exe|com)$/i, "");
    if (prog.length >= 3 && /^[a-z][a-z0-9_.-]*$/i.test(prog)) out.push({ field: "CommandLine", modifiers: ["contains"], value: prog, source: "program" });
  }
  for (const c of st.commands) {
    const isPs = PS_PROGRAMS.has(c.program) || (c.depth === 0 && isPowerShell(e.Image, e.OriginalFileName));
    const argv = c.argv;
    let scriptStart = argv.length;
    let encodedIdx: number | null = null;
    if (isPs) {
      const cli = parsePsCli(argv.map((a) => a.raw).join(" "));
      scriptStart = cli.terminal ? cli.terminal.startIdx : cli.argv.length;
      encodedIdx = cli.encodedIdx;
    }
    // Switches and switch-value pairs (for PowerShell, only its own switches before the script,
    // and the documented enum values they take: Bypass, Unrestricted, Hidden).
    for (let i = 1; i < Math.min(argv.length, scriptStart); i++) {
      const v = argv[i]!.value;
      if (encodedIdx !== null && i === encodedIdx + 1) continue;
      if (isPs && ENUM_VALUES.has(v.toLowerCase())) out.push({ field: "CommandLine", modifiers: ["contains"], value: v, source: "token" });
      if (SWITCH_RX.test(v)) {
        const name = v.split(/[:=]/)[0]!;
        if (name.length >= 2) out.push({ field: "CommandLine", modifiers: ["contains"], value: name, source: "flag" });
        const next = argv[i + 1]?.value;
        if (next && /^[A-Za-z][A-Za-z0-9_]{1,20}$/.test(next) && !next.includes(" ")) {
          out.push({ field: "CommandLine", modifiers: ["contains"], value: `${name} ${next}`, source: "flagvalue" });
        }
      }
    }
    if (isPs) continue;
    // Verb phrase: the program and its first argument when that is a bare, non-generic verb.
    const verb = argv[1]?.value;
    const progName = c.program.replace(/\.(exe|com)$/i, "");
    if (verb && progName.length >= 3 && /^[a-z][a-z0-9_-]{1,15}$/i.test(verb) && /^[a-z][a-z0-9_.-]*$/i.test(progName) && !isGeneric("CommandLine", verb) && !CMD_NAMES.has(progName.toLowerCase())) {
      out.push({ field: "CommandLine", modifiers: ["re", "i"], value: verbPhrasePattern(progName, verb), source: "flag" });
    }
    // Words and file types in the arguments (the program token is covered above). A cmd.exe
    // wrapper's own body is read through the commands it runs, so quotes and carets are resolved.
    if (c.depth === 0 && st.commands.length > 1) continue;
    const body = argv.slice(1).map((a) => a.value).join(" ");
    for (const w of words(body)) {
      if (/^[-/]/.test(w)) continue;
      out.push({ field: "CommandLine", modifiers: ["contains"], value: w, source: "token" });
    }
    for (const x of extensions(body)) out.push({ field: "CommandLine", modifiers: ["contains"], value: x, source: "token" });
  }
  // PowerShell scripts: words of the code, never of string literals (the payload's data).
  for (const s of st.scripts) {
    const codeWords = words(s.code);
    const literalWords = new Set(s.literals.flatMap((l) => words(l)));
    for (const w of literalWords) if (!codeWords.includes(w)) lint(w, POLICY_RULES.scriptLiteral);
    if (s.encoded) {
      const ws = codeWords.filter((w) => w.length >= 4).sort((a, b) => b.length - a.length || (a < b ? -1 : 1)).slice(0, 12);
      for (const w of ws) {
        out.push({ field: "CommandLine", modifiers: ["wide", "base64offset", "contains"], value: w, source: "decoded" });
        out.push({ field: "CommandLine", modifiers: ["contains"], value: w, source: "decoded" });
      }
    } else {
      for (const w of codeWords) {
        if (/^[-/]/.test(w)) continue;
        out.push({ field: "CommandLine", modifiers: ["contains"], value: w, source: "token" });
      }
      for (const x of extensions(s.code)) out.push({ field: "CommandLine", modifiers: ["contains"], value: x, source: "token" });
    }
  }
  // Encoded-content structure, when the line carries an -EncodedCommand payload.
  if (st.scripts.some((s) => s.encoded)) out.push({ field: "CommandLine", modifiers: ["re", "i"], value: ENCODED_STRUCTURE_RX, source: "flag" });
  return out;
}

/**
 * OriginalFileName comes from the PE version resource and can differ between Windows builds
 * (schtasks.exe reports sctasks.exe on Server 2016). It is a build artifact, not behaviour, when
 * self runs the same program under a different OriginalFileName and no self event carries the
 * seed's value at all. When the value belongs to another program in self (cmd.exe copied to
 * lsass.exe), the mismatch is the masquerade itself and the atom is kept.
 */
function buildArtifactReason(e: ProcEvent, self: readonly EventView[]): string | null {
  const ofn = (e.OriginalFileName ?? "").toLowerCase();
  if (!ofn) return null;
  const prog = basename(e.Image).toLowerCase();
  const sameProgram = new Set<string>();
  for (const v of self) {
    const vofn = (v.event.OriginalFileName ?? "").toLowerCase();
    if (vofn === ofn) return null;
    if (basename(v.event.Image).toLowerCase() === prog) sameProgram.add(vofn);
  }
  if (sameProgram.size > 0) {
    return `OriginalFileName ${e.OriginalFileName} never occurs in benign data, where the same program (${prog}) reports ${[...sameProgram].filter(Boolean).slice(0, 2).join(", ")}: a build difference, not behaviour`;
  }
  return null;
}

export interface AntigenInput {
  seeds: readonly ProcEvent[];
  self: readonly EventView[];
  injection?: readonly InjectionFinding[];
}

export function atomId(field: string, modifiers: string[], value: string): string {
  return "a" + sha256Hex(`${field}|${modifiers.join("|")}|${value}`).slice(0, 10);
}

/** True when an atom may anchor a rule: a general command-line behaviour atom that no policy entry penalises. */
export function isAnchorAtom(a: Pick<Atom, "field" | "generality" | "policy"> & { source?: Atom["source"] }): boolean {
  if (a.source === "mismatch") return !a.policy;
  return a.field === "CommandLine" && a.generality === "general" && !a.policy;
}

export function extractAntigen(input: AntigenInput): Antigen {
  const lint: LintNote[] = [];
  const addLint = (value: string, reason: string, rule?: string) => {
    if (!lint.some((l) => l.value === value)) lint.push(rule ? { value, reason, rule } : { value, reason });
  };
  const raw = new Map<string, Raw>();
  const policyOf = new Map<string, string>();
  for (const e of input.seeds) {
    const rs = rawAtomsFor(e, (value, rule) => addLint(value, rule.reason, rule.id));
    for (const r of rs) {
      if (r.value.length > MAX_ATOM_CHARS) {
        addLint(r.value.slice(0, 40) + "...", `longer than ${MAX_ATOM_CHARS} characters, so it is one run's instance, not a reusable condition`);
        continue;
      }
      if (r.source === "original" || r.source === "mismatch") {
        const why = buildArtifactReason(e, input.self);
        if (why) {
          addLint(r.value, why, "one-run.build-artifact");
          continue;
        }
      }
      const key = `${r.field}|${r.modifiers.join("|")}|${r.value.toLowerCase()}`;
      if (raw.has(key)) continue;
      // The structural regex is ours, not a value of the run: no value policy applies to it.
      if (!r.modifiers.includes("re")) {
        const pv = atomPolicy(r.field, r.value, e);
        if (pv.action === "exclude") {
          addLint(r.value, pv.rule!.reason, pv.rule!.id);
          continue;
        }
        if (pv.action === "context" || pv.action === "penalise") policyOf.set(key, pv.rule!.id);
      }
      raw.set(key, r);
    }
  }
  for (const f of input.injection ?? []) {
    if (f.field !== "CommandLine" && f.field !== "ParentCommandLine" && f.field !== "Image") continue;
    if (f.kind === "oversize" || f.match === "" || f.match.length > MAX_ATOM_CHARS) continue;
    const value = f.match;
    const key = `${f.field}|contains|${value.toLowerCase()}`;
    if (!raw.has(key)) raw.set(key, { field: f.field, modifiers: ["contains"], value, source: "injection" });
  }
  const atoms: Atom[] = [];
  const seedViews = input.seeds.map((e) => new EventView(e));
  for (const [key, r] of raw) {
    // Where the value occurs decides between behaviour and this run's locations or data.
    // A mismatch is behaviour (the masquerade), not program identity.
    const vc = r.source === "injection" || r.source === "mismatch" || r.modifiers.includes("re") ? { generality: "general" as const, exclude: null } : valueClass(r.field, r.value, input.seeds);
    if (vc.exclude) {
      addLint(r.value, vc.exclude.reason, vc.exclude.id);
      continue;
    }
    let rule: CompiledRule;
    try {
      rule = compileGene({ field: r.field, modifiers: r.modifiers, values: [r.value] });
    } catch {
      continue;
    }
    let seedHits = 0;
    for (const v of seedViews) if (rule.testView(v)) seedHits++;
    if (seedHits === 0) continue;
    let selfHits = 0;
    for (const v of input.self) if (rule.testView(v)) selfHits++;
    const selfFreq = input.self.length > 0 ? selfHits / input.self.length : 0;
    const policy = policyOf.get(key);
    const atom: Atom = {
      id: atomId(r.field, r.modifiers, r.value),
      field: r.field,
      modifiers: r.modifiers,
      value: r.value,
      source: r.source,
      seedHits,
      seedTotal: input.seeds.length,
      selfHits,
      selfTotal: input.self.length,
      selfFreq,
      // Generic syntax is low specificity whatever the small benign sample says (round 3).
      specificity: policy?.startsWith("generic.") ? "low" : selfHits === 0 ? "high" : selfFreq < 0.01 ? "medium" : "low",
      generality: vc.generality,
    };
    if (policy) atom.policy = policy;
    atoms.push(atom);
  }
  atoms.sort((a, b) => a.selfFreq - b.selfFreq || b.seedHits - a.seedHits || b.value.length - a.value.length || (a.id < b.id ? -1 : 1));
  return { atoms, lint };
}
