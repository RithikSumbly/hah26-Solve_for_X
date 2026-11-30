// Load a set of Sigma rule texts into compiled rules, recording every rule we cannot evaluate
// and why. The loader never drops a rule silently: each one is either compiled or listed.
import { sha256Hex } from "../util/hash.ts";
import { compileRule, type CompiledRule } from "./compile.ts";
import { SigmaError, SigmaUnsupported } from "./errors.ts";
import { parseSigma } from "./parse.ts";
import { EventView } from "./view.ts";
import type { ProcEvent } from "../types.ts";

export interface RulesetIssue {
  path: string;
  id: string | null;
  kind: "unsupported" | "invalid" | "logsource" | "duplicate-id";
  feature: string | null;
  reason: string;
}

export interface Ruleset {
  rules: CompiledRule[];
  issues: RulesetIssue[];
  total: number;
  /** sha256 over the sorted (path, sha256(text)) pairs of every input rule file. */
  sha256: string;
  /** Rules referencing fields outside the EID 1 schema (still compiled; the fields evaluate as absent). */
  unknownFieldRules: { id: string; fields: string[] }[];
  matchAll(e: ProcEvent | EventView): string[];
}

export function loadRuleset(
  files: { path: string; text: string }[],
  opts: { requireProcessCreation?: boolean } = {},
): Ruleset {
  const requirePc = opts.requireProcessCreation ?? true;
  const rules: CompiledRule[] = [];
  const issues: RulesetIssue[] = [];
  const unknownFieldRules: { id: string; fields: string[] }[] = [];
  const seen = new Set<string>();
  const sorted = files.slice().sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  for (const f of sorted) {
    const idMatch = /^id:\s*([0-9a-fA-F-]{36})\s*$/m.exec(f.text);
    const guessId = idMatch ? idMatch[1]! : null;
    try {
      const rule = parseSigma(f.text);
      if (requirePc && (rule.logsource.category !== "process_creation" || (rule.logsource.product ?? "windows") !== "windows")) {
        issues.push({ path: f.path, id: rule.id, kind: "logsource", feature: null, reason: `logsource is ${JSON.stringify(rule.logsource)}, not windows process_creation` });
        continue;
      }
      if (seen.has(rule.id)) {
        issues.push({ path: f.path, id: rule.id, kind: "duplicate-id", feature: null, reason: "duplicate rule id" });
        continue;
      }
      seen.add(rule.id);
      rules.push(compileRule(rule));
      if (rule.unknownFields.length > 0) unknownFieldRules.push({ id: rule.id, fields: rule.unknownFields });
    } catch (e) {
      if (e instanceof SigmaError) {
        issues.push({
          path: f.path,
          id: guessId,
          kind: e instanceof SigmaUnsupported ? "unsupported" : "invalid",
          feature: e instanceof SigmaUnsupported ? e.feature : null,
          reason: e.message,
        });
      } else {
        throw e;
      }
    }
  }
  const sha256 = sha256Hex(sorted.map((f) => `${f.path}\u0000${sha256Hex(f.text)}`).join("\n"));
  return {
    rules,
    issues,
    total: files.length,
    sha256,
    unknownFieldRules,
    matchAll(e) {
      const v = e instanceof EventView ? e : new EventView(e);
      const out: string[] = [];
      for (const r of rules) if (r.testView(v)) out.push(r.id);
      return out;
    },
  };
}
