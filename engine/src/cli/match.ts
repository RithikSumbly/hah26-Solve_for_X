// `match --rules <dir|file> --events <jsonl|dir> --out <json>`: run a ruleset over events and
// write {matches: {rule_id: [event ids]}, unsupported: [...]} for parity checks against pySigma.
import { writeFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { loadRuleset } from "../sigma/ruleset.ts";
import { EventView } from "../sigma/view.ts";
import type { ProcEvent } from "../types.ts";
import { flagStr, listFiles, readJsonl, readRuleFiles } from "./io.ts";

export function runMatch(flags: Record<string, string | true>): number {
  const rulesPath = flagStr(flags, "rules");
  const eventsArg = flagStr(flags, "events");
  const outPath = flagStr(flags, "out");
  if (!rulesPath || !eventsArg) {
    console.error("usage: match --rules <dir|file> --events <jsonl|dir>[,<jsonl|dir>...] [--out <json>] [--any-logsource]");
    return 2;
  }
  const t0 = performance.now();
  const files = readRuleFiles(rulesPath);
  const rs = loadRuleset(files, { requireProcessCreation: flags["any-logsource"] !== true });
  const tCompile = performance.now() - t0;
  const events: ProcEvent[] = [];
  const seen = new Set<string>();
  for (const part of eventsArg.split(",")) {
    for (const f of listFiles(part, ".jsonl")) {
      for (const e of readJsonl(f)) {
        if (seen.has(e.id)) continue;
        seen.add(e.id);
        events.push(e);
      }
    }
  }
  const matches: Record<string, string[]> = {};
  for (const r of rs.rules) matches[r.id] = [];
  const t1 = performance.now();
  for (const e of events) {
    const v = new EventView(e);
    for (const r of rs.rules) if (r.testView(v)) matches[r.id]!.push(e.id);
  }
  const tEval = performance.now() - t1;
  const unsupported = rs.issues.map((i) => ({ rule_id: i.id ?? i.path, file: i.path, kind: i.kind, feature: i.feature, reason: i.reason }));
  const featureCounts: Record<string, number> = {};
  for (const i of rs.issues) {
    const k = i.feature ?? i.kind;
    featureCounts[k] = (featureCounts[k] ?? 0) + 1;
  }
  const out = {
    matches,
    unsupported,
    // Same refusals under the key harness/compare.py reads, so refused rules are not reported as missing.
    unconverted: unsupported.map((u) => ({ rule_id: u.rule_id, file: u.file, title: null, error: u.reason })),
    meta: {
      evaluator: "mithridate-engine",
      rules_files: rs.total,
      rules_compiled: rs.rules.length,
      rules_refused: rs.issues.length,
      supported_fraction: rs.total > 0 ? rs.rules.length / rs.total : null,
      refused_by_feature: featureCounts,
      rules_with_fields_outside_schema: rs.unknownFieldRules,
      events: events.length,
      ruleset_sha256: rs.sha256,
      compile_ms: Math.round(tCompile),
      eval_ms: Math.round(tEval),
      rule_evaluations: rs.rules.length * events.length,
      ns_per_rule_evaluation: events.length > 0 ? Math.round((tEval * 1e6) / (rs.rules.length * events.length)) : null,
    },
  };
  const text = JSON.stringify(out, null, 1);
  if (outPath) {
    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, text);
  } else {
    process.stdout.write(text + "\n");
  }
  console.error(
    `match: ${rs.rules.length}/${rs.total} rules compiled (${rs.issues.length} refused), ${events.length} events, ` +
      `compile ${Math.round(tCompile)} ms, eval ${Math.round(tEval)} ms`,
  );
  return 0;
}
