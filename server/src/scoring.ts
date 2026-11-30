import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { ProcEvent } from "./engine-adapter.ts";

/** Where a worker gets its baseline and the existing ruleset: files on disk, or inline data (tests). */
export type ScoringSource =
  | { kind: "files"; corpusDir: string; rulesDir: string }
  | { kind: "inline"; benignTrain: ProcEvent[]; benignHoldout: ProcEvent[]; rules: { path: string; text: string }[] };

export interface ScoringInputs { benignTrain: ProcEvent[]; benignHoldout: ProcEvent[]; rules: { path: string; text: string }[]; selfProvenance: string }
export interface ScoringStats { benignEvents: number; holdoutEvents: number; existingRules: number; unsupportedRules: number }

function walk(dir: string, out: string[] = []): string[] {
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) walk(p, out);
    else if (/\.ya?ml$/.test(ent.name)) out.push(p);
  }
  return out.sort();
}

function readJsonl(file: string): ProcEvent[] {
  const out: ProcEvent[] = [];
  for (const line of fs.readFileSync(file, "utf8").split("\n")) if (line.trim()) out.push(JSON.parse(line) as ProcEvent);
  return out;
}

/** Cheap check in the main thread: are the baseline files there at all? */
export function sourceProblem(src: ScoringSource): string | null {
  if (src.kind === "inline") return null;
  for (const f of ["benign.train.jsonl", "benign.holdout.jsonl"]) {
    const p = path.join(src.corpusDir, f);
    if (!fs.existsSync(p)) return `No baseline. ${p} is missing.`;
  }
  return null;
}

/** Reads the inputs a worker needs. The analysis role never reads the holdout. */
export function loadScoringInputs(src: ScoringSource, opts: { holdout: boolean; note?: string | null }): ScoringInputs | { problem: string } {
  if (src.kind === "inline") {
    return { benignTrain: src.benignTrain, benignHoldout: opts.holdout ? src.benignHoldout : [], rules: src.rules, selfProvenance: `Inline baseline handed to the service in process (${src.benignTrain.length} events); used by tests, not telemetry.` };
  }
  const problem = sourceProblem(src);
  if (problem) return { problem };
  const trainFile = path.join(src.corpusDir, "benign.train.jsonl");
  const trainText = fs.readFileSync(trainFile, "utf8");
  const benignTrain = readJsonl(trainFile);
  if (benignTrain.length === 0) return { problem: "No baseline. benign.train.jsonl is empty." };
  const benignHoldout = opts.holdout ? readJsonl(path.join(src.corpusDir, "benign.holdout.jsonl")) : [];
  const rules = fs.existsSync(src.rulesDir) ? walk(src.rulesDir).map((p) => ({ path: path.relative(src.rulesDir, p), text: fs.readFileSync(p, "utf8") })) : [];
  // What the certificate says about self (security pass 2, N10): only what this service knows for a fact.
  // The operator's note is appended, never a replacement (security pass 3, P3-8): the file, count and
  // sha256 always stay, so free text cannot claim "our telemetry" over the lab file.
  const note = opts.note?.trim().replace(/\s+/g, " ").slice(0, 500);
  const selfProvenance =
    `benign.train.jsonl from the corpus directory this deployment was configured with (${benignTrain.length} events, sha256 ${createHash("sha256").update(trainText).digest("hex")}). ` +
    "Mithridate ships the public lab corpus there; unless the operator replaced it with the organisation's own recent telemetry, self is the lab's, not this organisation's." +
    (note ? ` Operator's note (not verified by the service): ${note}` : "");
  return { benignTrain, benignHoldout, rules, selfProvenance };
}
