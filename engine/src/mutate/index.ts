// Behaviour-preserving mutation families (CONTRACT section 5, rule 5). Each mutant records its
// family, seed, the exact edit and the one-line reason the edit does not change what Windows
// runs. A family that cannot be applied without changing behaviour returns applicable: false
// with the reason, and the caller skips it. Nothing here guesses: every family is limited to the
// programs and positions where its parsing rule is documented.
import type { Mutant, MutationEdit, MutationFamily, ProcEvent } from "../types.ts";
import { MUTATION_FAMILIES } from "../types.ts";
import { psDecode, psEncode } from "../util/encoding.ts";
import { sha256Hex } from "../util/hash.ts";
import { Rng } from "../util/prng.ts";
import { type ArgSpan, basename, exeName, isCmd, isPowerShell, quoteArg, splitArgs } from "../util/text.ts";
import { PS_DASHES, type PsSwitchSpec, isDashChar, matchPsSwitch, parsePsCli, psScriptText, psSpellings } from "./pscli.ts";
import { LAUNCHER_PARENTS } from "../policy.ts";

export { MUTATION_FAMILIES };

/** Programs whose own switches are parsed case-insensitively (documented Windows tools). */
const CASE_INSENSITIVE_SWITCHES = new Set([
  "powershell.exe", "pwsh.exe", "cmd.exe", "certutil.exe", "schtasks.exe", "reg.exe", "bitsadmin.exe", "wmic.exe",
  "vssadmin.exe", "wevtutil.exe", "bcdedit.exe", "wbadmin.exe", "regsvr32.exe", "sc.exe", "net.exe", "net1.exe",
  "netsh.exe", "msiexec.exe", "cmstp.exe", "taskkill.exe", "tasklist.exe", "whoami.exe", "icacls.exe", "attrib.exe",
]);

/** Programs that read their arguments with the standard CRT argv rules (runs of blanks separate arguments). */
const CRT_ARGV = new Set([
  "powershell.exe", "pwsh.exe", "certutil.exe", "schtasks.exe", "reg.exe", "bitsadmin.exe", "vssadmin.exe",
  "wevtutil.exe", "bcdedit.exe", "wbadmin.exe", "sc.exe", "net.exe", "net1.exe", "netsh.exe", "regsvr32.exe",
  "cmstp.exe", "msiexec.exe", "whoami.exe", "taskkill.exe", "tasklist.exe", "icacls.exe", "attrib.exe",
  "procdump.exe", "procdump64.exe", "curl.exe", "ping.exe", "nltest.exe", "systeminfo.exe", "ipconfig.exe",
]);

/** Directories on the default system PATH, where a bare program name resolves. */
const PATH_DIRS = [
  "c:\\windows\\system32",
  "c:\\windows",
  "c:\\windows\\system32\\wbem",
  "c:\\windows\\system32\\windowspowershell\\v1.0",
];

const POWERSHELL_ENUM_VALUES = new Set(["bypass", "unrestricted", "remotesigned", "allsigned", "restricted", "default", "undefined", "hidden", "normal", "minimized", "maximized"]);

/**
 * Programs that read their arguments with the C runtime or CommandLineToArgvW and were measured to
 * accept quote insertion: bitsadmin, certutil, reg, schtasks, regsvr32, vssadmin, wevtutil, sc,
 * net, netsh, taskkill, icacls, whoami and ping (W. Beukema, "Windows Command-Line Obfuscation",
 * 2021, Windows 10 2004, one command per program). Measured not to accept it: wmic, msiexec,
 * cmstp, curl. Not generated for powershell.exe (the -Command text is parsed again as PowerShell,
 * where quotes are syntax), cmd.exe (it parses its own line, and its built-ins such as echo keep
 * quotes), or any program not measured (rundll32, mshta, wbadmin, bcdedit, attrib, procdump).
 */
export const QUOTE_INSERTABLE = new Set([
  "bitsadmin.exe", "certutil.exe", "reg.exe", "schtasks.exe", "regsvr32.exe", "vssadmin.exe", "wevtutil.exe", "sc.exe",
  "net.exe", "netsh.exe", "taskkill.exe", "icacls.exe", "whoami.exe", "ping.exe",
]);

/** Launchers the parent family relaunches a child from, with the command line each logs. */
const PARENT_LAUNCHERS: { image: string; commandLine: string; what: string }[] = [
  { image: "C:\\Windows\\explorer.exe", commandLine: "C:\\Windows\\Explorer.EXE", what: "Explorer (a user double-click or the Run dialog)" },
  { image: "C:\\Windows\\System32\\cmd.exe", commandLine: "\"C:\\Windows\\system32\\cmd.exe\" ", what: "an interactive cmd.exe" },
  { image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", commandLine: "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\" ", what: "an interactive powershell.exe" },
  { image: "C:\\Windows\\System32\\wbem\\WmiPrvSE.exe", commandLine: "C:\\Windows\\system32\\wbem\\wmiprvse.exe -secured -Embedding", what: "WMI (Win32_Process Create)" },
  { image: "C:\\Windows\\System32\\svchost.exe", commandLine: "C:\\Windows\\system32\\svchost.exe -k netsvcs -p -s Schedule", what: "the Task Scheduler service" },
  { image: "C:\\Windows\\System32\\inetsrv\\w3wp.exe", commandLine: "c:\\windows\\system32\\inetsrv\\w3wp.exe -ap \"DefaultAppPool\" -v \"v4.0\"", what: "an IIS worker (a web shell)" },
  { image: "C:\\ProgramData\\updater.exe", commandLine: "\"C:\\ProgramData\\updater.exe\" ", what: "a renamed loader" },
  { image: "C:\\Users\\Public\\svc.exe", commandLine: "C:\\Users\\Public\\svc.exe -k", what: "a second renamed loader" },
  { image: "C:\\Program Files\\PowerShell\\7\\pwsh.exe", commandLine: "\"C:\\Program Files\\PowerShell\\7\\pwsh.exe\" -NoLogo", what: "PowerShell 7" },
  { image: "C:\\Windows\\System32\\wscript.exe", commandLine: "\"C:\\Windows\\System32\\WScript.exe\" \"C:\\Users\\Public\\run.vbs\"", what: "a VBScript (wscript.exe)" },
  { image: "C:\\Windows\\System32\\cscript.exe", commandLine: "cscript.exe //nologo C:\\ProgramData\\run.js", what: "a JScript (cscript.exe)" },
  { image: "C:\\Windows\\System32\\mshta.exe", commandLine: "\"C:\\Windows\\System32\\mshta.exe\" C:\\Users\\Public\\a.hta", what: "an HTML application (mshta.exe)" },
  { image: "C:\\Windows\\System32\\services.exe", commandLine: "C:\\Windows\\system32\\services.exe", what: "the service control manager" },
  { image: "C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe", commandLine: "\"C:\\Program Files\\Microsoft SQL Server\\MSSQL15.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe\" -sMSSQLSERVER", what: "SQL Server (xp_cmdshell)" },
  { image: "C:\\Windows\\System32\\cmd.exe", commandLine: "C:\\Windows\\system32\\cmd.exe /c C:\\ProgramData\\setup.bat", what: "a batch file (cmd.exe /c)" },
  { image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", commandLine: "powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\\ProgramData\\setup.ps1", what: "a PowerShell script (-File)" },
];

export interface MutateResult {
  commandLine?: string;
  image?: string;
  /** extension (round 3): parent fields, for the parent family. */
  parentImage?: string;
  parentCommandLine?: string;
  description: string;
}

interface Ctx {
  e: ProcEvent;
  rng: Rng;
  exe: string;
  argv: ArgSpan[];
}

type FamilyImpl = (c: Ctx) => MutateResult | string;

export const FAMILY_REASONS: Record<MutationFamily, string> = {
  case: "Windows resolves paths case-insensitively and these programs parse their switches case-insensitively.",
  caret: "cmd.exe removes a caret that escapes an ordinary character outside double quotes while it parses the /c command, so the command it runs is unchanged.",
  psparam: "powershell.exe accepts any prefix of a switch down to its shortest unambiguous form, and '-', '/', en dash, em dash or horizontal bar as the switch character.",
  whitespace: "CommandLineToArgvW and cmd.exe treat a run of blanks between arguments as one separator, so the program receives the same arguments.",
  pathalias: "The alias resolves to the same file on disk, so the same binary runs with the same arguments; Sysmon logs the resolved Image.",
  rename: "A copied binary keeps its code and its PE version resource, so OriginalFileName is unchanged and the process does the same thing under a new name.",
  argorder: "These switches are named, not positional, so the program reads the same settings in any order.",
  encode: "powershell.exe -EncodedCommand runs the Base64 of the script's UTF-16LE text, which is the same script as -Command.",
  backtick: "PowerShell drops a backtick that precedes an ordinary character in a bareword, so the parser sees the same command name.",
  quote: "These programs read their arguments with the C runtime or CommandLineToArgvW, which remove unescaped double quotes inside an argument, so /tr\"ansfer\" reaches the program as /transfer (Microsoft C runtime argument rules; quote insertion measured on these programs by Beukema, 2021).",
  parent: "CreateProcess runs the same image with the same command line whoever calls it: a shell, Explorer, WMI, a service host, a web server worker or a renamed loader. The attacker picks the launcher, so the process does the same thing.",
};

function replaceSpan(s: string, start: number, end: number, text: string): string {
  return s.slice(0, start) + text + s.slice(end);
}

function flipCase(s: string, rng: Rng, p = 0.5): string {
  let out = "";
  for (const ch of s) {
    if (/[a-z]/i.test(ch) && rng.chance(p)) out += ch === ch.toLowerCase() ? ch.toUpperCase() : ch.toLowerCase();
    else out += ch;
  }
  return out;
}

function isSwitchToken(v: string): boolean {
  return v.length >= 2 && (isDashChar(v[0]) || v[0] === "/") && /[a-z?]/i.test(v[1]!);
}

/**
 * argv[0] when it really is the program (its file name matches the Image, with or without
 * .exe). Some logged command lines put the whole command inside the first quoted token; those
 * are left alone because no rule here can say how the program parses them.
 */
function programToken(e: ProcEvent, argv: ArgSpan[]): ArgSpan | null {
  const a0 = argv[0];
  if (!a0) return null;
  const tokenName = basename(a0.value).toLowerCase();
  const img = exeName(e.Image);
  if (tokenName === img || tokenName + ".exe" === img) return a0;
  return null;
}

/** Flip case in the switch name only: in "/i:http://host/x.sct" the value after ':' or '=' keeps its case. */
function flipSwitchName(raw: string, rng: Rng): string {
  const m = /^([^:=]+)([:=].*)?$/s.exec(raw);
  if (!m) return raw;
  return flipCase(m[1]!, rng) + (m[2] ?? "");
}

const PS_KEYWORDS = new Set([
  "if", "else", "elseif", "foreach", "for", "while", "do", "until", "switch", "function", "filter", "param", "begin",
  "process", "end", "return", "break", "continue", "throw", "try", "catch", "finally", "trap", "exit", "in", "data",
  "dynamicparam", "class", "enum", "using", "workflow", "parallel", "sequence", "inlinescript", "configuration",
]);

// ------------------------------------------------------------------ families

const famCase: FamilyImpl = ({ e, rng, exe, argv }) => {
  let cmd = e.CommandLine;
  const edits: string[] = [];
  const ps = isPowerShell(e.Image, e.OriginalFileName);
  // Switches of programs known to parse them case-insensitively, plus PowerShell enum values.
  // Edited right to left so earlier spans stay valid.
  if (CASE_INSENSITIVE_SWITCHES.has(exe)) {
    let limit = argv.length;
    if (ps) limit = parsePsCli(e.CommandLine).terminal?.startIdx ?? argv.length;
    if (exe === "cmd.exe") {
      const ci = argv.findIndex((a, i) => i > 0 && /^\/[ckr]$/i.test(a.value));
      limit = ci >= 0 ? ci + 1 : 1;
    }
    for (let i = Math.min(limit, argv.length) - 1; i >= 1; i--) {
      const a = argv[i]!;
      const prev = argv[i - 1]?.value ?? "";
      const enumValue = ps && POWERSHELL_ENUM_VALUES.has(a.value.toLowerCase()) && isSwitchToken(prev);
      if (enumValue || (isSwitchToken(a.value) && !a.raw.includes('"'))) {
        const flipped = enumValue ? flipCase(a.raw, rng) : flipSwitchName(a.raw, rng);
        if (flipped !== a.raw) {
          cmd = replaceSpan(cmd, a.start, a.end, flipped);
          edits.push(enumValue ? `value ${a.value}` : `switch ${a.value}`);
        }
      }
    }
  }
  const prog = programToken(e, argv);
  if (prog) {
    const flipped = flipCase(prog.raw, rng);
    if (flipped !== prog.raw) {
      cmd = replaceSpan(cmd, prog.start, prog.end, flipped);
      edits.push("program name");
    }
  }
  const image = flipCase(e.Image, rng, 0.3);
  if (cmd === e.CommandLine && image === e.Image) return "no letters changed case";
  return {
    commandLine: cmd,
    image,
    description: `Changed letter case of the image path${edits.length > 0 ? " and of " + edits.reverse().join(", ") : ""}.`,
  };
};

const famCaret: FamilyImpl = ({ e, rng, argv }) => {
  if (!isCmd(e.Image, e.OriginalFileName)) return "cmd.exe does not parse this command line, so carets would reach the program unchanged";
  let ci = -1;
  for (let i = 1; i < argv.length; i++) {
    const v = argv[i]!.value.toLowerCase();
    if (v === "/s") return "cmd.exe /s changes quote handling; carets are not inserted";
    if (v === "/c" || v === "/k" || v === "/r") {
      ci = i;
      break;
    }
  }
  if (ci < 0 || ci + 1 >= argv.length) return "no /c or /k command for cmd.exe to parse";
  const start = argv[ci + 1]!.start;
  const text = e.CommandLine.slice(start);
  if (text.startsWith('"')) return "the /c command starts with a quote, so cmd.exe may strip quotes and shift what is quoted";
  // Eligible positions: before a letter or digit, outside double quotes and outside %VAR% references.
  const eligible: number[] = [];
  let inQuote = false;
  let inPct = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"') {
      inQuote = !inQuote;
      continue;
    }
    if (inQuote) continue;
    if (c === "%") {
      inPct = !inPct;
      continue;
    }
    if (inPct) continue;
    if (/[A-Za-z0-9]/.test(c) && i > 0 && text[i - 1] !== "^") eligible.push(i);
  }
  if (eligible.length === 0) return "no unquoted ordinary characters after /c";
  const k = Math.min(eligible.length, 1 + rng.int(4));
  const chosen = rng.sample(eligible, k).sort((a, b) => b - a);
  let out = text;
  for (const pos of chosen) out = out.slice(0, pos) + "^" + out.slice(pos);
  return {
    commandLine: e.CommandLine.slice(0, start) + out,
    description: `Inserted ${k} caret escape${k > 1 ? "s" : ""} into the command cmd.exe parses after ${argv[ci]!.value}.`,
  };
};

const famPsparam: FamilyImpl = ({ e, rng }) => {
  if (!isPowerShell(e.Image, e.OriginalFileName)) return "not a PowerShell host";
  const cli = parsePsCli(e.CommandLine);
  const specAt = new Map<number, PsSwitchSpec>();
  for (const g of cli.groups) if (g.spec) specAt.set(g.idx[0]!, g.spec);
  const t = cli.terminal;
  if (t && t.kind !== "implicit") {
    const spec = matchPsSwitch(cli.argv[t.switchIdx]!.value);
    if (spec) specAt.set(t.switchIdx, spec);
  }
  const idxs = [...specAt.keys()].filter((i) => !cli.argv[i]!.raw.includes('"'));
  if (idxs.length === 0) return "no powershell.exe switches to respell";
  const chosen = rng.sample(idxs, 1 + rng.int(idxs.length)).sort((a, b) => b - a);
  let cmd = e.CommandLine;
  const changes: string[] = [];
  for (const i of chosen) {
    const a = cli.argv[i]!;
    const spellings = psSpellings(specAt.get(i)!);
    const hasUpper = /[A-Z]/.test(a.value);
    let next = a.value;
    for (let tries = 0; tries < 8 && next === a.value; tries++) {
      const sp = rng.pick(spellings);
      const dash = rng.chance(0.5) ? a.value[0]! : rng.pick(PS_DASHES);
      next = dash + (hasUpper ? sp.charAt(0).toUpperCase() + sp.slice(1) : sp);
    }
    if (next === a.value) continue;
    cmd = replaceSpan(cmd, a.start, a.end, next);
    changes.push(`${a.value} -> ${next}`);
  }
  if (changes.length === 0) return "no switch could be respelled";
  return { commandLine: cmd, description: `Respelled powershell.exe switches: ${changes.reverse().join(", ")}.` };
};

function whitespaceGaps(e: ProcEvent, argv: ArgSpan[], exe: string): number[] {
  // Gap i lies between argv[i-1] and argv[i]; we return the start offset of argv[i].
  const gaps: number[] = [];
  if (argv.length < 2 || !programToken(e, argv)) return gaps;
  gaps.push(argv[1]!.start);
  if (CRT_ARGV.has(exe)) {
    // For powershell.exe the -Command arguments are re-joined with single spaces, so these gaps are safe too.
    for (let i = 2; i < argv.length; i++) gaps.push(argv[i]!.start);
  } else if (exe === "cmd.exe") {
    for (let i = 2; i < argv.length; i++) {
      const prev = argv[i - 1]!.value.toLowerCase();
      gaps.push(argv[i]!.start);
      if (prev === "/c" || prev === "/k" || prev === "/r") break;
    }
  }
  return gaps;
}

const famWhitespace: FamilyImpl = ({ e, rng, argv, exe }) => {
  const gaps = whitespaceGaps(e, argv, exe);
  if (gaps.length === 0) return "no argument boundary where extra blanks are safe";
  const k = Math.min(gaps.length, 1 + rng.int(3));
  const chosen = rng.sample(gaps, k).sort((a, b) => b - a);
  let cmd = e.CommandLine;
  for (const pos of chosen) {
    const pad = rng.chance(0.2) ? "\t" : " ".repeat(1 + rng.int(3));
    cmd = cmd.slice(0, pos) + pad + cmd.slice(pos);
  }
  return { commandLine: cmd, description: `Inserted extra blanks at ${k} argument boundar${k > 1 ? "ies" : "y"}.` };
};

const famPathalias: FamilyImpl = ({ e, rng, argv }) => {
  const a0 = programToken(e, argv);
  if (!a0) return "the first token of the command line is not the program path";
  const img = e.Image;
  const imgLower = img.toLowerCase();
  const dir = imgLower.slice(0, Math.max(imgLower.lastIndexOf("\\"), 0));
  const name = basename(img);
  const onPath = PATH_DIRS.includes(dir);
  const candidates: { text: string; what: string }[] = [];
  candidates.push({ text: img, what: "the full resolved path" });
  candidates.push({ text: img.replace(/\\/g, "/"), what: "the full path with forward slashes" });
  const segs = img.split("\\");
  if (segs.length >= 3) {
    const parent = segs[segs.length - 2]!;
    candidates.push({ text: [...segs.slice(0, -1), "..", parent, name].join("\\"), what: `a path through ..\\${parent}` });
  }
  if (onPath) {
    candidates.push({ text: name, what: "the bare file name, resolved through the system PATH" });
    if (/\.exe$/i.test(name)) candidates.push({ text: name.replace(/\.exe$/i, ""), what: "the bare name without .exe, which CreateProcess completes" });
  }
  const current = a0.value;
  const options = candidates.filter((c) => c.text.toLowerCase() !== current.toLowerCase());
  if (options.length === 0) return "no alias differs from the current program token";
  const pick = rng.pick(options);
  const raw = /\s/.test(pick.text) ? `"${pick.text}"` : a0.raw.startsWith('"') ? `"${pick.text}"` : pick.text;
  return {
    commandLine: replaceSpan(e.CommandLine, a0.start, a0.end, raw),
    description: `Wrote the program as ${pick.what} (${pick.text}).`,
  };
};

const RENAME_DIRS = ["C:\\Users\\Public", "C:\\ProgramData", "C:\\Windows\\Temp", "C:\\PerfLogs"];
const RENAME_NAMES = ["update.exe", "helper.exe", "winsvc.exe", "taskhost32.exe", "setup64.exe", "mscfg.exe", "tool.exe", "a.exe"];

const famRename: FamilyImpl = ({ e, rng, argv }) => {
  if (!e.OriginalFileName) return "no OriginalFileName to keep, so a rename cannot be shown to preserve identity";
  const a0 = programToken(e, argv);
  if (!a0) return "the first token of the command line is not the program path";
  const user = /\\([^\\]+)$/.exec(e.User ?? "")?.[1];
  const dirs = user ? [...RENAME_DIRS, `C:\\Users\\${user}\\AppData\\Local\\Temp`] : RENAME_DIRS;
  let image = e.Image;
  for (let tries = 0; tries < 8 && exeName(image) === exeName(e.Image); tries++) {
    image = `${rng.pick(dirs)}\\${rng.pick(RENAME_NAMES)}`;
  }
  if (exeName(image) === exeName(e.Image)) return "could not pick a different name";
  const raw = a0.raw.startsWith('"') ? `"${image}"` : image;
  return {
    commandLine: replaceSpan(e.CommandLine, a0.start, a0.end, raw),
    image,
    description: `Copied the binary to ${image} and ran the copy (OriginalFileName stays ${e.OriginalFileName}).`,
  };
};

function reorderGroups(e: ProcEvent, argv: ArgSpan[], groups: number[][], tailStart: number, rng: Rng, headEnd: number): MutateResult | string {
  if (groups.length < 2) return "fewer than two movable switches";
  let order = groups;
  for (let tries = 0; tries < 8; tries++) {
    order = rng.shuffle(groups);
    if (order.some((g, i) => g !== groups[i])) break;
  }
  if (order.every((g, i) => g === groups[i])) return "shuffle kept the original order";
  const cmd = e.CommandLine;
  const head = cmd.slice(0, headEnd);
  const moved = order.map((g) => g.map((i) => argv[i]!.raw).join(" ")).join(" ");
  const tail = tailStart < argv.length ? " " + cmd.slice(argv[tailStart]!.start) : "";
  return { commandLine: `${head} ${moved}${tail}`, description: `Reordered ${groups.length} named switches.` };
}

const famArgorder: FamilyImpl = ({ e, rng, argv, exe }) => {
  if (isPowerShell(e.Image, e.OriginalFileName)) {
    const cli = parsePsCli(e.CommandLine);
    if (cli.hasUnknownSwitch) return "an unrecognised switch might be positional, so the order is kept";
    const groups = cli.groups.map((g) => g.idx);
    if (groups.length === 0) return "no switches";
    const first = groups[0]![0]!;
    const tailStart = cli.terminal ? (cli.terminal.kind === "implicit" ? cli.terminal.startIdx : cli.terminal.switchIdx) : argv.length;
    return reorderGroups(e, argv, groups, tailStart, rng, argv[first - 1]!.end);
  }
  if (exe === "schtasks.exe" || exe === "reg.exe") {
    // schtasks /create|/change ... and reg add|delete KEY ...: switches after the verb (and key) are named.
    const verbIdx = argv.findIndex((a, i) => i > 0 && /^\/?(create|change|delete|add|query|run|end)$/i.test(a.value));
    if (verbIdx < 0) return "no recognised verb";
    let start = verbIdx + 1;
    if (exe === "reg.exe") start++;
    const groups: number[][] = [];
    let i = start;
    while (i < argv.length) {
      const v = argv[i]!.value;
      if (!/^\/[a-z?]+$/i.test(v)) return "a positional argument sits among the switches";
      const flagOnly = /^\/(f|ve|z|it|np|hresult|v1)$/i.test(v) || i + 1 >= argv.length || /^\/[a-z?]+$/i.test(argv[i + 1]!.value);
      if (flagOnly) {
        groups.push([i]);
        i++;
      } else {
        groups.push([i, i + 1]);
        i += 2;
      }
    }
    if (start - 1 >= argv.length) return "no switches";
    return reorderGroups(e, argv, groups, argv.length, rng, argv[start - 1]!.end);
  }
  if (exe === "cmd.exe") {
    const ci = argv.findIndex((a, i) => i > 0 && /^\/[ckr]$/i.test(a.value));
    if (ci < 0) return "no /c or /k";
    const groups: number[][] = [];
    for (let i = 1; i < ci; i++) {
      if (!/^\/[a-z](:[a-z]+)?$/i.test(argv[i]!.value)) return "unexpected token before /c";
      groups.push([i]);
    }
    if (groups.length < 2) return "fewer than two cmd.exe switches before /c";
    return reorderGroups(e, argv, groups, ci, rng, argv[0]!.end);
  }
  return `argument order of ${exe} is not known to be free`;
};

const famEncode: FamilyImpl = ({ e, rng }) => {
  if (!isPowerShell(e.Image, e.OriginalFileName)) return "not a PowerShell host";
  const cli = parsePsCli(e.CommandLine);
  if (cli.encodedIdx !== null) {
    const payloadArg = cli.argv[cli.encodedIdx + 1]!;
    const script = psDecode(payloadArg.value);
    if (script === null || script.length === 0) return "the -EncodedCommand payload is not valid UTF-16LE Base64";
    if (cli.terminal) return "a script follows -EncodedCommand; decoding would change which one runs";
    const sw = rng.pick(["-Command", "-command", "-c"]);
    const sAt = cli.argv[cli.encodedIdx]!;
    // -Command must come last, so switches that followed the payload move in front of it.
    const before = e.CommandLine.slice(0, sAt.start);
    const after = e.CommandLine.slice(payloadArg.end).trim();
    const tail = `${sw} ${quoteArg(script)}`;
    const rebuilt = after.length > 0 ? `${before}${after} ${tail}` : `${before}${tail}`;
    return { commandLine: rebuilt, description: `Decoded -EncodedCommand into ${sw} with the same script (${script.length} characters).` };
  }
  const t = cli.terminal;
  if (!t || t.kind === "file") return "no -Command script to encode";
  const script = psScriptText(cli);
  if (script === null || script.trim() === "" || script.trim() === "-") return "empty or stdin script";
  const startIdx = t.kind === "implicit" ? t.startIdx : t.switchIdx;
  const sw = rng.pick(["-EncodedCommand", "-encodedcommand", "-enc", "-e", "-ec"]);
  const head = e.CommandLine.slice(0, cli.argv[startIdx]!.start);
  return {
    commandLine: `${head}${sw} ${psEncode(script)}`,
    description: `Encoded the ${t.kind === "implicit" ? "implicit " : ""}-Command script as ${sw} (UTF-16LE Base64).`,
  };
};

const BACKTICK_ESCAPES = new Set([..."0abefnrtuvABEFNRTUV"]);

const famBacktick: FamilyImpl = ({ e, rng }) => {
  if (!isPowerShell(e.Image, e.OriginalFileName)) return "not a PowerShell host";
  const cli = parsePsCli(e.CommandLine);
  if (!cli.terminal || cli.terminal.kind === "file") return "no plaintext -Command script";
  const start = cli.argv[cli.terminal.startIdx]?.start;
  if (start === undefined) return "empty script";
  const text = e.CommandLine.slice(start);
  // Command-position barewords: at script start or after ; | ( { & = or a newline, outside quotes.
  const positions: number[] = [];
  let inSingle = false;
  let expectCommand = true;
  let i = 0;
  while (i < text.length) {
    const c = text[i]!;
    if (inSingle) {
      if (c === "'") inSingle = false;
      i++;
      continue;
    }
    if (c === "'") {
      inSingle = true;
      expectCommand = false;
      i++;
      continue;
    }
    if (c === '"') {
      // Double quotes are either argv quoting around the script or PowerShell expandable strings;
      // inside the latter a backtick before an ordinary letter is also the letter itself.
      i++;
      continue;
    }
    if (";|({&=\n".includes(c)) {
      expectCommand = true;
      i++;
      continue;
    }
    if (c === " " || c === "\t") {
      i++;
      continue;
    }
    const m = /^[A-Za-z][A-Za-z0-9]*(?:-[A-Za-z][A-Za-z0-9]*)?/.exec(text.slice(i));
    if (m && expectCommand && !(i > 0 && /[.$:\[`\\\/-]/.test(text[i - 1]!))) {
      const word = m[0];
      const after = text[i + word.length];
      if (!PS_KEYWORDS.has(word.toLowerCase()) && (after === undefined || /[\s;|)}(]/.test(after))) {
        for (let k = 1; k < word.length; k++) {
          const ch = word[k]!;
          if (/[A-Za-z]/.test(ch) && !BACKTICK_ESCAPES.has(ch)) positions.push(start + i + k);
        }
      }
      expectCommand = false;
      i += word.length;
      continue;
    }
    expectCommand = false;
    i++;
  }
  if (positions.length === 0) return "no command-position bareword with characters that can take a backtick";
  const k = Math.min(positions.length, 1 + rng.int(3));
  const chosen = rng.sample(positions, k).sort((a, b) => b - a);
  let cmd = e.CommandLine;
  for (const p of chosen) cmd = cmd.slice(0, p) + "`" + cmd.slice(p);
  return { commandLine: cmd, description: `Inserted ${k} backtick${k > 1 ? "s" : ""} into command names of the -Command script.` };
};

/**
 * quote: paired double quotes around a run of characters inside an argument (bitsadmin /tr"ansfer").
 * Only for programs in QUOTE_INSERTABLE, only in arguments written without quotes, never right after
 * a backslash (2n+1 backslashes before a quote make it literal), one pair per argument (never more
 * than two quotes in a row), and only when splitArgs (the CRT rules) reads back exactly the same
 * argument vector, which is checked on every mutant.
 */
const famQuote: FamilyImpl = ({ e, rng, argv, exe }) => {
  const prog = QUOTE_INSERTABLE.has(exe) ? exe : (e.OriginalFileName ?? "").toLowerCase();
  if (!QUOTE_INSERTABLE.has(prog)) return `${exe} is not a program measured to remove inserted quotes (or it parses its own command line), so quotes would reach it`;
  if (!programToken(e, argv)) return "the first token of the command line is not the program path";
  const eligible = argv.map((a, i) => ({ a, i })).filter(({ a, i }) => i > 0 && !a.raw.includes('"') && a.raw.length >= 2 && /[a-z0-9]/i.test(a.raw));
  if (eligible.length === 0) return "no unquoted argument to insert quotes into";
  const k = Math.min(eligible.length, 1 + rng.int(3));
  const chosen = rng.sample(eligible, k).sort((x, y) => y.a.start - x.a.start);
  let cmd = e.CommandLine;
  const shown: string[] = [];
  for (const { a } of chosen) {
    const raw = a.raw;
    // Positions inside the argument where a quote may go: not after a backslash.
    const ok = (p: number) => p > 0 && p <= raw.length && raw[p - 1] !== "\\";
    let from = -1;
    let to = -1;
    for (let tries = 0; tries < 12; tries++) {
      const p = 1 + rng.int(raw.length - 1);
      const q = p + 1 + rng.int(raw.length - p);
      if (ok(p) && ok(q) && q > p) {
        from = p;
        to = q;
        break;
      }
    }
    if (from < 0) continue;
    const next = raw.slice(0, from) + '"' + raw.slice(from, to) + '"' + raw.slice(to);
    cmd = replaceSpan(cmd, a.start, a.end, next);
    shown.push(next);
  }
  if (shown.length === 0) return "no position where a quote pair keeps the argument";
  const before = splitArgs(e.CommandLine).map((x) => x.value);
  const after = splitArgs(cmd).map((x) => x.value);
  if (before.length !== after.length || before.some((v, i) => v !== after[i])) return "the C runtime would read a different argument vector";
  return { commandLine: cmd, description: `Inserted paired double quotes into ${shown.length} argument${shown.length > 1 ? "s" : ""} (${shown.reverse().join(", ")}); the C runtime removes them, so ${prog} receives the same arguments.` };
};

/**
 * parent: the same child, launched from another launcher. Applies only when the logged parent is a
 * launcher (policy LAUNCHER_PARENTS); when the parent is an application that does not normally
 * start processes (Office, a browser, a script host), the parent-child pair is part of the
 * behaviour and the family does not apply.
 */
const famParent: FamilyImpl = ({ e, rng }) => {
  const parent = exeName(e.ParentImage ?? "");
  if (!parent) return "no parent process recorded";
  if (!LAUNCHER_PARENTS.has(parent)) return `the parent (${parent}) is not a launcher, so the parent-child pair is part of the behaviour`;
  const options = PARENT_LAUNCHERS.filter((l) => exeName(l.image) !== parent || l.commandLine !== e.ParentCommandLine);
  const pick = rng.pick(options);
  return { parentImage: pick.image, parentCommandLine: pick.commandLine, description: `Launched the same command from ${pick.what} instead of ${parent}.` };
};

const IMPL: Record<MutationFamily, FamilyImpl> = {
  case: famCase,
  caret: famCaret,
  psparam: famPsparam,
  whitespace: famWhitespace,
  pathalias: famPathalias,
  rename: famRename,
  argorder: famArgorder,
  encode: famEncode,
  backtick: famBacktick,
  quote: famQuote,
  parent: famParent,
};

export function mutantId(parentId: string, family: MutationFamily, seed: number): string {
  return "m" + sha256Hex(`${parentId}|${family}|${seed}`).slice(0, 15);
}

/** CONTRACT section 4: mutate(e, family, seed). Deterministic in (event, family, seed). */
export function mutate(e: ProcEvent, family: MutationFamily, seed: number): Mutant {
  const id = mutantId(e.id, family, seed);
  const ctx: Ctx = { e, rng: new Rng(seed, `${family}:${e.id}`), exe: exeName(e.Image), argv: splitArgs(e.CommandLine) };
  const r = IMPL[family](ctx);
  if (typeof r === "string") {
    return { id, family, seed, parentId: e.id, applicable: false, event: e, edits: [], description: "Not applied.", reason: r };
  }
  const edits: MutationEdit[] = [];
  const next: ProcEvent = { ...e, id, _source: `mutant:${family}`, _mutation: { parentId: e.id, family, seed } };
  if (r.commandLine !== undefined && r.commandLine !== e.CommandLine) {
    edits.push({ field: "CommandLine", before: e.CommandLine, after: r.commandLine });
    next.CommandLine = r.commandLine;
  }
  if (r.image !== undefined && r.image !== e.Image) {
    edits.push({ field: "Image", before: e.Image, after: r.image });
    next.Image = r.image;
  }
  if (r.parentImage !== undefined && r.parentImage !== e.ParentImage) {
    edits.push({ field: "ParentImage", before: e.ParentImage ?? "", after: r.parentImage });
    next.ParentImage = r.parentImage;
  }
  if (r.parentCommandLine !== undefined && r.parentCommandLine !== e.ParentCommandLine) {
    edits.push({ field: "ParentCommandLine", before: e.ParentCommandLine ?? "", after: r.parentCommandLine });
    next.ParentCommandLine = r.parentCommandLine;
  }
  if (edits.length === 0) {
    return { id, family, seed, parentId: e.id, applicable: false, event: e, edits: [], description: "Not applied.", reason: "the edit left the event unchanged" };
  }
  return { id, family, seed, parentId: e.id, applicable: true, event: next, edits, description: r.description, reason: FAMILY_REASONS[family] };
}

/** Signature used to deduplicate mutants: what a Sigma rule over EID 1 could tell apart. */
export function eventSignature(e: ProcEvent): string {
  return [e.Image, e.CommandLine, e.OriginalFileName ?? "", e.ParentImage ?? "", e.ParentCommandLine ?? ""].join("\u0001");
}

export interface MutantSet {
  mutants: Mutant[];
  perFamily: Record<MutationFamily, { generated: number; duplicates: number; inapplicable: number; reasons: string[] }>;
}

/**
 * Generate mutants of the given events for each family. Seeds come from `seeds`; each seed is
 * applied to every event in turn until `perFamily` distinct mutants exist or seeds run out.
 * Mutants whose signature is in `exclude` (for example training mutants) are dropped and counted.
 */
export function generateMutants(
  events: readonly ProcEvent[],
  families: readonly MutationFamily[],
  seeds: readonly number[],
  perFamily: number,
  exclude: ReadonlySet<string> = new Set(),
): MutantSet {
  const mutants: Mutant[] = [];
  const stats = {} as MutantSet["perFamily"];
  for (const fam of families) {
    const st = { generated: 0, duplicates: 0, inapplicable: 0, reasons: [] as string[] };
    stats[fam] = st;
    const seen = new Set<string>(events.map(eventSignature));
    let count = 0;
    outer: for (const seed of seeds) {
      for (const ev of events) {
        if (count >= perFamily) break outer;
        const m = mutate(ev, fam, seed);
        if (!m.applicable) {
          st.inapplicable++;
          if (!st.reasons.includes(m.reason) && st.reasons.length < 5) st.reasons.push(m.reason);
          continue;
        }
        const sig = eventSignature(m.event);
        if (seen.has(sig) || exclude.has(sig)) {
          st.duplicates++;
          continue;
        }
        seen.add(sig);
        mutants.push(m);
        count++;
        st.generated++;
      }
    }
  }
  return { mutants, perFamily: stats };
}
