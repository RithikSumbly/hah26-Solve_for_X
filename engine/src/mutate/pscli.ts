// powershell.exe command-line structure, following the Windows PowerShell 5.1 console host
// (Microsoft.PowerShell.ConsoleHost CommandLineParameterParser): a switch may start with '-',
// '/' or one of the Unicode dashes, may be any prefix of its name at least as long as its
// shortest unambiguous form, -Command and -File consume the rest of the line, and the first
// argument that is not a switch starts an implicit -Command.
import { type ArgSpan, splitArgs } from "../util/text.ts";

export interface PsSwitchSpec {
  name: string;
  /** Shortest prefix powershell.exe accepts for this switch. */
  min: string;
  aliases: string[];
  takesValue: boolean;
  terminal?: "command" | "file";
}

export const PS_SWITCHES: readonly PsSwitchSpec[] = [
  { name: "noexit", min: "noe", aliases: [], takesValue: false },
  { name: "noprofile", min: "nop", aliases: [], takesValue: false },
  { name: "nologo", min: "nol", aliases: [], takesValue: false },
  { name: "noninteractive", min: "noni", aliases: [], takesValue: false },
  { name: "command", min: "c", aliases: [], takesValue: false, terminal: "command" },
  { name: "windowstyle", min: "w", aliases: [], takesValue: true },
  { name: "file", min: "f", aliases: [], takesValue: false, terminal: "file" },
  { name: "executionpolicy", min: "ex", aliases: ["ep"], takesValue: true },
  { name: "encodedcommand", min: "e", aliases: ["ec"], takesValue: true },
  { name: "version", min: "v", aliases: [], takesValue: true },
  { name: "sta", min: "sta", aliases: [], takesValue: false },
  { name: "mta", min: "mta", aliases: [], takesValue: false },
];

/** The switch characters powershell.exe accepts: '-', '/', en dash, em dash, horizontal bar. */
export const PS_DASHES = ["-", "/", String.fromCharCode(0x2013), String.fromCharCode(0x2014), String.fromCharCode(0x2015)];

export function isDashChar(c: string | undefined): boolean {
  return c !== undefined && PS_DASHES.includes(c);
}

export function matchPsSwitch(token: string): PsSwitchSpec | null {
  if (token.length < 2 || !isDashChar(token[0])) return null;
  const key = token.slice(1).toLowerCase();
  for (const s of PS_SWITCHES) {
    if (s.aliases.includes(key)) return s;
    if (s.name.startsWith(key) && key.length >= s.min.length) return s;
  }
  return null;
}

/** All spellings powershell.exe accepts for a switch (without the dash). */
export function psSpellings(spec: PsSwitchSpec): string[] {
  const out: string[] = [];
  for (let k = spec.min.length; k <= spec.name.length; k++) out.push(spec.name.slice(0, k));
  return [...out, ...spec.aliases];
}

export interface PsGroup {
  /** argv indexes covered by this group (switch, then its value if any). */
  idx: number[];
  spec: PsSwitchSpec | null;
}

export interface PsCli {
  argv: ArgSpan[];
  /** Switch groups before the terminal part, in order. spec null = unrecognised switch. */
  groups: PsGroup[];
  /** Where the script or file part begins, if any. */
  terminal:
    | { kind: "command"; switchIdx: number; startIdx: number }
    | { kind: "implicit"; startIdx: number }
    | { kind: "file"; switchIdx: number; startIdx: number }
    | null;
  /** argv index of the -EncodedCommand switch, if present. */
  encodedIdx: number | null;
  hasUnknownSwitch: boolean;
}

export function parsePsCli(commandLine: string): PsCli {
  const argv = splitArgs(commandLine);
  const groups: PsGroup[] = [];
  let terminal: PsCli["terminal"] = null;
  let encodedIdx: number | null = null;
  let hasUnknownSwitch = false;
  let i = 1;
  while (i < argv.length) {
    const tok = argv[i]!.value;
    const spec = matchPsSwitch(tok);
    if (spec) {
      if (spec.terminal === "command") {
        terminal = { kind: "command", switchIdx: i, startIdx: i + 1 };
        break;
      }
      if (spec.terminal === "file") {
        terminal = { kind: "file", switchIdx: i, startIdx: i + 1 };
        break;
      }
      if (spec.takesValue && i + 1 < argv.length) {
        if (spec.name === "encodedcommand") encodedIdx = i;
        groups.push({ idx: [i, i + 1], spec });
        i += 2;
        continue;
      }
      groups.push({ idx: [i], spec });
      i++;
      continue;
    }
    if (isDashChar(tok[0]) && tok.length > 1) {
      hasUnknownSwitch = true;
      groups.push({ idx: [i], spec: null });
      i++;
      continue;
    }
    terminal = { kind: "implicit", startIdx: i };
    break;
  }
  return { argv, groups, terminal, encodedIdx, hasUnknownSwitch };
}

/** The script text of a -Command (explicit or implicit): remaining arguments joined by spaces. */
export function psScriptText(cli: PsCli): string | null {
  const t = cli.terminal;
  if (!t || t.kind === "file") return null;
  const parts = cli.argv.slice(t.startIdx).map((a) => a.value);
  if (parts.length === 0) return null;
  return parts.join(" ");
}
