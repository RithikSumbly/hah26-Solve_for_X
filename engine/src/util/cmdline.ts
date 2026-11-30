// Command-line structure: which programs a logged command line runs, with which arguments, after
// unwrapping cmd.exe /c and reading PowerShell scripts. Used by antigen extraction (behaviour
// atoms, and where each value occurs), by the dose relatedness check and by the quote mutation
// family. Browser-safe, linear in the length of the line, no regular expressions on event text
// beyond simple anchored or bounded ones.
//
// What it models, and only that:
// - Arguments follow the CommandLineToArgvW / MSVC CRT rules (splitArgs in text.ts).
// - cmd.exe /c, /k or /r: the rest of the line is cmd.exe's own command text. When it starts
//   with a double quote and the line is not the "exactly two quotes around an executable name"
//   case, cmd.exe strips the first and the last quote (cmd /? documents both rules). The text is
//   then split on unquoted & && | || into commands; carets outside quotes are escape characters
//   and are removed. Nested cmd /c is unwrapped the same way (depth 3).
// - PowerShell: the script of -Command (explicit or implicit) or the decoded -EncodedCommand is
//   lexed into code and string literals ('...' with '' escapes, "..." with backtick escapes,
//   here-strings). String literal contents are the payload's data (a URL, a message printed by a
//   test), not what the command does.
import { parsePsCli, psScriptText } from "../mutate/pscli.ts";
import { psDecode } from "./encoding.ts";
import { type ArgSpan, basename, isCmd, isPowerShell, splitArgs } from "./text.ts";

export interface SubCommand {
  /** Program file name as written, lowercased, quotes stripped, path removed ("" if none). */
  program: string;
  /** Arguments of this command; argv[0] is the program token. */
  argv: ArgSpan[];
  /** How it was reached: the logged command line itself, or a command run by cmd.exe /c. */
  via: "direct" | "cmd";
  /** cmd.exe nesting depth (0 for the logged command line). */
  depth: number;
}

export interface PsScript {
  /** The script text (decoded when it came from -EncodedCommand). */
  text: string;
  encoded: boolean;
  /** Script text with every string literal's contents replaced by spaces (same length). */
  code: string;
  /** Contents of each string literal, in order. */
  literals: string[];
}

export interface CommandStructure {
  commands: SubCommand[];
  /** PowerShell scripts found in the line (the line's own, or one run through cmd.exe /c). */
  scripts: PsScript[];
}

const CMD_SWITCH = /^\/[ckr]$/i;

/** cmd.exe's command text after /c (or /k, /r), with cmd.exe's outer-quote stripping applied. */
export function cmdCommandText(commandLine: string, argv: ArgSpan[]): string | null {
  const ci = argv.findIndex((a, i) => i > 0 && CMD_SWITCH.test(a.value));
  if (ci < 0) return null;
  let rest = commandLine.slice(argv[ci]!.end).replace(/^[ \t]+/, "");
  if (rest.startsWith('"')) {
    // cmd /?: preserved only when there are exactly two quotes, no special characters between
    // them, whitespace between them, and the quoted string names an executable. Otherwise the
    // first and last quote are stripped. The second case is the one emulation and attackers use.
    const quotes = [...rest].filter((c) => c === '"').length;
    const inner = rest.slice(1, rest.indexOf('"', 1));
    const preserved = quotes === 2 && !/[&<>()@^|]/.test(inner) && /\s/.test(inner) && /\.(exe|com|bat|cmd)$/i.test(inner.trim());
    if (!preserved) {
      rest = rest.slice(1);
      const last = rest.lastIndexOf('"');
      if (last >= 0) rest = rest.slice(0, last) + rest.slice(last + 1);
    }
  }
  return rest;
}

/** Split cmd.exe command text on unquoted & && | ||, removing carets outside quotes. */
export function splitCmdCommands(text: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuote = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i]!;
    if (c === '"') {
      inQuote = !inQuote;
      cur += c;
      continue;
    }
    if (!inQuote && c === "^" && i + 1 < text.length) {
      cur += text[i + 1];
      i++;
      continue;
    }
    if (!inQuote && (c === "&" || c === "|")) {
      if (text[i + 1] === c) i++;
      if (cur.trim()) out.push(cur.trim());
      cur = "";
      continue;
    }
    cur += c;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** Lex a PowerShell script into code and string literals. */
export function psLex(script: string): { code: string; literals: string[] } {
  const literals: string[] = [];
  const code = script.split("");
  let i = 0;
  const n = script.length;
  const blank = (a: number, b: number) => {
    for (let k = a; k < b && k < n; k++) code[k] = " ";
  };
  while (i < n) {
    const c = script[i]!;
    // Here-strings: @' ... '@ and @" ... "@ (the terminator starts a line).
    if (c === "@" && (script[i + 1] === "'" || script[i + 1] === '"') && (script[i + 2] === "\n" || script[i + 2] === "\r")) {
      const q = script[i + 1]!;
      const end = script.indexOf("\n" + q + "@", i + 2);
      const stop = end < 0 ? n : end + 3;
      literals.push(script.slice(i + 2, end < 0 ? n : end));
      blank(i + 2, end < 0 ? n : end);
      i = stop;
      continue;
    }
    if (c === "'") {
      let j = i + 1;
      let lit = "";
      while (j < n) {
        if (script[j] === "'" && script[j + 1] === "'") {
          lit += "'";
          j += 2;
          continue;
        }
        if (script[j] === "'") break;
        lit += script[j];
        j++;
      }
      literals.push(lit);
      blank(i + 1, j);
      i = j + 1;
      continue;
    }
    if (c === '"') {
      let j = i + 1;
      let lit = "";
      while (j < n) {
        if (script[j] === "`" && j + 1 < n) {
          lit += script[j + 1];
          j += 2;
          continue;
        }
        if (script[j] === '"' && script[j + 1] === '"') {
          lit += '"';
          j += 2;
          continue;
        }
        if (script[j] === '"') break;
        lit += script[j];
        j++;
      }
      literals.push(lit);
      blank(i + 1, j);
      i = j + 1;
      continue;
    }
    i++;
  }
  return { code: code.join(""), literals };
}

function scriptOf(commandLine: string): PsScript | null {
  const cli = parsePsCli(commandLine);
  if (cli.encodedIdx !== null) {
    const decoded = psDecode(cli.argv[cli.encodedIdx + 1]?.value ?? "");
    if (decoded) {
      const lx = psLex(decoded);
      return { text: decoded, encoded: true, code: lx.code, literals: lx.literals };
    }
  }
  const text = psScriptText(cli);
  if (text === null || text.trim() === "") return null;
  const lx = psLex(text);
  return { text, encoded: false, code: lx.code, literals: lx.literals };
}

const PS_PROGRAMS = new Set(["powershell", "powershell.exe", "pwsh", "pwsh.exe", "powershell_ise.exe"]);
const CMD_PROGRAMS = new Set(["cmd", "cmd.exe"]);

/** Lowercased program file name of an argv[0] token: quotes and path removed. */
export function programName(token: string): string {
  return basename(token.replace(/"/g, "")).toLowerCase();
}

/**
 * The commands a logged process runs. The first entry is always the logged command line itself;
 * for cmd.exe /c the commands it runs follow (recursively).
 */
export function commandStructure(commandLine: string, image?: string, originalFileName?: string): CommandStructure {
  const commands: SubCommand[] = [];
  const scripts: PsScript[] = [];
  const top = splitArgs(commandLine);
  commands.push({ program: top[0] ? programName(top[0].value) : "", argv: top, via: "direct", depth: 0 });
  const isTopPs = image !== undefined ? isPowerShell(image, originalFileName) : PS_PROGRAMS.has(commands[0]!.program);
  const isTopCmd = image !== undefined ? isCmd(image, originalFileName) : CMD_PROGRAMS.has(commands[0]!.program);
  if (isTopPs) {
    const s = scriptOf(commandLine);
    if (s) scripts.push(s);
  }
  const unwrap = (line: string, argv: ArgSpan[], depth: number) => {
    if (depth > 3) return;
    const text = cmdCommandText(line, argv);
    if (text === null) return;
    for (const part of splitCmdCommands(text)) {
      // Leading @ (echo off), and IF/ELSE parentheses, do not change which program runs.
      const cleaned = part.replace(/^@+/, "").replace(/[()]/g, " ").trim();
      if (!cleaned) continue;
      const av = splitArgs(cleaned);
      if (av.length === 0) continue;
      const program = programName(av[0]!.value);
      commands.push({ program, argv: av, via: "cmd", depth });
      if (PS_PROGRAMS.has(program)) {
        const s = scriptOf(cleaned);
        if (s) scripts.push(s);
      }
      if (CMD_PROGRAMS.has(program)) unwrap(cleaned, av, depth + 1);
    }
  };
  if (isTopCmd) unwrap(commandLine, top, 1);
  return { commands, scripts };
}

/** URL spans of a text (scheme length bounded so a long run of letters cannot make it quadratic). */
export const URL_SPAN = /[a-z][a-z0-9+.-]{0,31}:\/\/[^\s"']+/gi;

/** A user profile, temp, download or staging path: where one run kept its files. */
export const USER_PATH = /(?:^|[\\/"'\s=:])(?:[a-z]:\\users\\|[a-z]:\\documents and settings\\)|\\appdata\\|\\temp\\|\\tmp\\|%%?te?mp%%?|\$env:te?mp|\$env:userprofile|%%?userprofile%%?|admini~1|\\downloads\\|\\desktop\\|[a-z]:\\programdata\\|[a-z]:\\perflogs\\|[a-z]:\\windows\\temp\\|[a-z]:\\temp\\|[a-z]:\\tmp\\/i;

/** A registry path: a location the operating system or a product defines, the same on every host. */
export const REGISTRY_PATH = /^(?:hklm|hkcu|hkcr|hku|hkcc|hkey_[a-z_]+)(?::|\\|$)/i;

/** A location Windows or an installed product defines (the Windows folder, Program Files): the same on every host. */
export const SYSTEM_PATH = /^"?(?:[a-z]:\\windows\\|%%?windir%%?|%%?systemroot%%?|\$env:windir|\\\\\?\\[a-z]:\\windows\\|\\\?\?\\[a-z]:\\windows\\|[a-z]:\\program files(?: \(x86\))?\\)/i;

/** An absolute path outside the system locations (C:\payloads\beacon.dll, D:\x, \\host\share): where an operator put files. */
export function isOperatorPath(v: string): boolean {
  const t = v.replace(/^"+/, "");
  return (/^[a-z]:\\/i.test(t) || /^\\\\[^\\?.]/.test(t)) && !SYSTEM_PATH.test(t);
}

/** True when a token is a file system path (a separator between two path characters). */
export function isPathToken(v: string): boolean {
  return /[a-z0-9_.~%$-][\\/][a-z0-9_.~%$ -]/i.test(v) && !/^[-/][a-z?]+$/i.test(v);
}
