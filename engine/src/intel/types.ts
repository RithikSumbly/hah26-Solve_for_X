// Types of the intel to rules pipeline. Browser-safe: nothing here imports Node modules.
import type { ProcEvent } from "../types.ts";

/** A report converted to plain text, with the places the markup said were code and where sections start. */
export interface ReportText {
  text: string;
  /** Half-open character ranges of text that was inside <code> or <pre>. */
  codeSpans: { start: number; end: number }[];
  /** Headings in order: where each section starts and its title. */
  sections: { start: number; title: string }[];
}

export interface ReportSource {
  /** Advisory id, for example "aa23-144a". */
  id: string;
  url: string;
  /** sha256 of the extracted report text the offsets refer to. */
  textSha256: string;
  /** Real retrieval time of the raw page (from data/intel/manifest.json). */
  retrievedAt: string | null;
}

export interface Observable {
  /** Stable: first 16 hex of sha256(offset + ":" + command). */
  id: string;
  /** The command exactly as it appears in the report. */
  command: string;
  /** Character offset of command in the report text; text.slice(offset, offset + command.length) === command. */
  offset: number;
  /** Lowercase basename of the executable the command starts with, for example "wmic.exe". */
  exe: string;
  /** Section heading the command sits under. */
  section: string | null;
  /** ATT&CK ids found in the same section of the report. */
  techniques: string[];
  via: "code" | "line" | "model";
  /** True when the command contains report placeholders such as <filename> or {REDACTED}. */
  placeholders: boolean;
}

export interface Tdo {
  id: string;
  title: string;
  exe: string;
  skeleton: string;
  techniques: string[];
  /** Where each technique id came from: "same-section" (id printed in the command's section) or "mention" (another report line that prints the id and names the executable). */
  techniqueEvidence: Record<string, "same-section" | "mention">;
  observables: Observable[];
  source: { url: string; offset: number; quote: string };
  priority: "high" | "medium" | "low";
}

export type FieldBasis = "report" | "benign-corpus" | "default" | "synthetic";

export type { ProcEvent };
