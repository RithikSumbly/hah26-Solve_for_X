// Report text to observables: command lines found by structure (code spans) or by shape (a line
// that begins with a known Windows executable and carries an argument). Deterministic. Every
// observable keeps the exact substring and its character offset in the report text.
import { sha256Hex } from "../util/hash.ts";
import { commandExe } from "./exes.ts";
import type { Observable, ReportText } from "./types.ts";

/** A section that prints more ids than this is a catalogue of techniques, not a statement about its own commands. */
export const MAX_SECTION_TECHNIQUES = 8;
const TECH_RX = /\bT\d{4}(?:\.\d{3})?\b/g;
export const PLACEHOLDER_RX = /<[^<>\n]{1,60}>|\{[A-Za-z_ ]{1,30}\}|\[\.\]/;
const ARG_LIKE = /^\s(?:[-/][A-Za-z?]|\S*\\\S*|\S*=\S*)/;

function firstToken(command: string): string {
  const t = command.trimStart();
  if (t.startsWith('"')) {
    const end = t.indexOf('"', 1);
    return end > 0 ? t.slice(1, end) : t.slice(1).split(/\s/)[0]!;
  }
  return t.split(/\s/)[0]!;
}

function startsWithKnownExe(command: string, exes: ReadonlySet<string>): boolean {
  const tok = firstToken(command);
  if (!tok || /[<>{}|]/.test(tok)) return false;
  const b = tok.slice(Math.max(tok.lastIndexOf("\\"), tok.lastIndexOf("/")) + 1).toLowerCase();
  if (exes.has(b)) return true;
  return !/\.[a-z]{3}$/.test(b) && exes.has(b + ".exe");
}

/** The first argument after the executable. */
function firstArg(command: string): string {
  const t = command.trimStart();
  const tok = firstToken(command);
  const after = t.startsWith('"') ? t.slice(tok.length + 2) : t.slice(tok.length);
  return after.trim().split(/\s+/)[0] ?? "";
}

function argCount(command: string): number {
  const rest = command.trimStart();
  const tok = firstToken(command);
  const after = rest.startsWith('"') ? rest.slice(tok.length + 2) : rest.slice(tok.length);
  return after.trim() === "" ? 0 : after.trim().split(/\s+/).length;
}

/** Technique ids printed inside each section's text, keyed by section index. */
export function sectionTechniques(report: ReportText): string[][] {
  const out: string[][] = [];
  const secs = report.sections;
  for (let i = 0; i < secs.length; i++) {
    const end = i + 1 < secs.length ? secs[i + 1]!.start : report.text.length;
    const ids = new Set<string>();
    for (const m of report.text.slice(secs[i]!.start, end).matchAll(TECH_RX)) ids.add(m[0]);
    out.push(ids.size > MAX_SECTION_TECHNIQUES ? [] : [...ids].sort());
  }
  return out;
}

function sectionIndexAt(report: ReportText, offset: number): number {
  let idx = -1;
  for (let i = 0; i < report.sections.length; i++) {
    if (report.sections[i]!.start <= offset) idx = i;
    else break;
  }
  return idx;
}

export function makeObservable(command: string, offset: number, via: Observable["via"], report: ReportText, secTech: string[][]): Observable {
  const si = sectionIndexAt(report, offset);
  return {
    id: sha256Hex(`${offset}:${command}`).slice(0, 16),
    command,
    offset,
    exe: commandExe(command),
    section: si >= 0 ? report.sections[si]!.title : null,
    techniques: si >= 0 ? secTech[si]! : [],
    via,
    placeholders: PLACEHOLDER_RX.test(command),
  };
}

/**
 * Extract command lines.
 *  1. Code spans: each line of a span is a command when it starts with a known executable and has an argument.
 *  2. Prose lines: a line outside any code span that starts with a known executable and has an argument-shaped token
 *     (a flag, a path or key=value), so that a sentence beginning with an ordinary word is not taken.
 */
export function parseReport(report: ReportText, exes: ReadonlySet<string>): Observable[] {
  const { text, codeSpans } = report;
  const secTech = sectionTechniques(report);
  const found = new Map<number, Observable>();
  const inCode = (pos: number) => codeSpans.some((s) => pos >= s.start && pos < s.end);

  for (const span of codeSpans) {
    let lineStart = span.start;
    while (lineStart < span.end) {
      let lineEnd = text.indexOf("\n", lineStart);
      if (lineEnd < 0 || lineEnd > span.end) lineEnd = span.end;
      const raw = text.slice(lineStart, lineEnd);
      const lead = raw.length - raw.trimStart().length;
      const command = raw.trim();
      if (command && argCount(command) >= 1 && startsWithKnownExe(command, exes) && !/^rule\s/i.test(command)) {
        const offset = lineStart + lead;
        found.set(offset, makeObservable(command, offset, "code", report, secTech));
      }
      lineStart = lineEnd + 1;
    }
  }

  let pos = 0;
  for (const line of text.split("\n")) {
    const lineStart = pos;
    pos += line.length + 1;
    // Table cells are tab separated; each is a candidate of its own.
    let cellStart = 0;
    for (const cell of line.split("\t")) {
      const lead = cell.length - cell.trimStart().length;
      const offset = lineStart + cellStart + lead;
      cellStart += cell.length + 1;
      let command = cell.trim();
      if (!command || inCode(offset) || found.has(offset)) continue;
      // A prose line is a paragraph: the command ends where the first sentence does.
      const stop = /\.\s+(?=[A-Z])/.exec(command);
      if (stop) command = command.slice(0, stop.index);
      if (argCount(command) >= 1 && startsWithKnownExe(command, exes) && ARG_LIKE.test(` ${firstArg(command)}`)) {
        found.set(offset, makeObservable(command, offset, "line", report, secTech));
      }
    }
  }
  return [...found.values()].sort((a, b) => a.offset - b.offset);
}
