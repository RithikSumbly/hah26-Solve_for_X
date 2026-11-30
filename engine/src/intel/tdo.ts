// Observables to Threat Detection Opportunities (TDOs). Same executable plus same argument
// skeleton is one TDO. The id is a stable hash of (report url, executable, skeleton).
import { sha256Hex } from "../util/hash.ts";
import type { Observable, ReportText, Tdo } from "./types.ts";

const TECH_ID = /\bT\d{4}(?:\.\d{3})?\b/g;

/** The argument skeleton: lowercase tokens with paths, placeholders and numbers replaced, so instance details do not split a TDO. */
export function skeleton(command: string): string {
  const cleaned = command.replace(/<[^<>\n]*>|\{[^{}\n]*\}/g, "\u00a7").replace(/\\"/g, " ").replace(/["'`]/g, " ").replace(/\u00a0/g, " ");
  const toks = cleaned.split(/\s+/).filter(Boolean);
  const out: string[] = [];
  for (let i = 0; i < toks.length; i++) {
    let t = toks[i]!.toLowerCase();
    if (i === 0) {
      out.push(t.slice(Math.max(t.lastIndexOf("\\"), t.lastIndexOf("/")) + 1).replace(/\.exe$/, ""));
      continue;
    }
    if (t.includes("\\") || /^[a-z]:/.test(t)) {
      out.push("<path>");
      continue;
    }
    if (t.includes("\u00a7") || t.includes("[.]") || t.includes("*")) {
      out.push("<x>");
      continue;
    }
    t = t.replace(/\d+(?:\.\d+)*/g, "#");
    out.push(t);
  }
  // Collapse adjacent identical placeholders so a path list and a path are one skeleton.
  return out.filter((t, i) => !(i > 0 && t === out[i - 1] && (t === "<x>" || t === "<path>"))).join(" ");
}

const words = (s: string) => s.split(/\s+/).filter(Boolean);

/** At most 25 words, cut at a word boundary. */
export function quote25(s: string): string {
  const w = words(s);
  return w.length <= 25 ? w.join(" ") : w.slice(0, 25).join(" ");
}

function titleOf(exe: string, skel: string): string {
  const args = skel.split(" ").slice(1).filter((t) => !t.startsWith("<") && !/^[-/]/.test(t) && !t.includes("#")).slice(0, 3);
  return [exe.replace(/\.exe$/, ""), ...args].join(" ");
}

function priorityOf(obs: number, techniques: number): Tdo["priority"] {
  if (obs >= 3 || (obs >= 2 && techniques >= 1)) return "high";
  if (obs >= 2 || techniques >= 1) return "medium";
  return "low";
}

/** Technique ids printed on lines (outside the command's own section) that name the executable. */
export function mentionTechniques(report: ReportText, exe: string): string[] {
  const stem = exe.replace(/\.exe$/, "");
  const rx = new RegExp(`(?:^|[^A-Za-z0-9])${stem.replace(/[.+*?^${}()|[\]\\]/g, "\\$&")}(?:\\.exe)?(?:$|[^A-Za-z0-9])`, "i");
  const ids = new Set<string>();
  for (const line of report.text.split("\n")) {
    if (line.length > 2000 || !rx.test(line)) continue;
    const here = [...line.matchAll(TECH_ID)].map((m) => m[0]);
    // A line that prints many ids is a catalogue, not a statement about this executable.
    if (here.length <= 3) for (const t of here) ids.add(t);
  }
  return [...ids].sort();
}

export function groupTdos(observables: readonly Observable[], source: { url: string }, report?: ReportText): Tdo[] {
  const groups = new Map<string, Observable[]>();
  for (const o of observables) {
    const key = `${o.exe}\u0000${skeleton(o.command)}`;
    (groups.get(key) ?? groups.set(key, []).get(key)!).push(o);
  }
  const out: Tdo[] = [];
  for (const [key, obs] of groups) {
    const [exe, skel] = key.split("\u0000") as [string, string];
    obs.sort((a, b) => a.offset - b.offset);
    const evidence: Tdo["techniqueEvidence"] = {};
    for (const o of obs) for (const t of o.techniques) evidence[t] = "same-section";
    if (report) for (const t of mentionTechniques(report, exe)) if (!(t in evidence)) evidence[t] = "mention";
    const techniques = Object.keys(evidence).sort();
    const first = obs[0]!;
    out.push({
      id: sha256Hex(`${source.url}|${exe}|${skel}`).slice(0, 16),
      title: titleOf(exe, skel),
      exe,
      skeleton: skel,
      techniques,
      techniqueEvidence: evidence,
      observables: obs,
      source: { url: source.url, offset: first.offset, quote: quote25(first.command) },
      priority: priorityOf(obs.length, techniques.length),
    });
  }
  const rank = { high: 0, medium: 1, low: 2 } as const;
  return out.sort((a, b) => rank[a.priority] - rank[b.priority] || a.source.offset - b.source.offset);
}
