// ATT&CK technique tags for a bred rule, and where they came from. Tags are metadata: they are
// not part of the detection, never change what the rule matches, and are not hashed into the rule
// id (the id is derived from the incident digest and the genome). They do change the rule text,
// so rule.sha256 differs between a tagged and an untagged copy of the same rule.
//
// Sources, in order:
//  1. "intel-tdo": the events simulate a threat-report opportunity (TDO); the techniques are the
//     ones the report printed for it (passed by the intel pipeline, or the TDO's first technique
//     carried on the events).
//  2. "incident-label": the incident events carry a technique label from their dataset (the first
//     one found; the engine does not infer it).
//  3. "sigmahq": the tags of the SigmaHQ rules that fire on the seed events, ranked by how many
//     (seed, rule) pairs name the technique, at most MAX_SIGMAHQ_TAGS of them.
import type { Ruleset } from "./sigma/ruleset.ts";
import { EventView } from "./sigma/view.ts";
import type { ProcEvent } from "./types.ts";

export type AttackSource = "intel-tdo" | "incident-label" | "sigmahq";

export interface AttackTags {
  /** Technique ids as written by ATT&CK, upper case, e.g. "T1059.001". */
  techniques: string[];
  source: AttackSource;
  /** For "sigmahq": the ids of the rules whose tags were used. */
  viaRules?: string[];
}

export const MAX_SIGMAHQ_TAGS = 3;
const TECHNIQUE_ID = /^T\d{4}(\.\d{3})?$/;
const TAG = /^attack\.(t\d{4}(?:\.\d{3})?)$/i;

const norm = (t: string): string | null => {
  const u = t.trim().toUpperCase();
  return TECHNIQUE_ID.test(u) ? u : null;
};

/** The Sigma tag text for a technique id: attack.t1059.001. */
export const tagOf = (technique: string): string => `attack.${technique.toLowerCase()}`;

export function attackTags(seeds: readonly ProcEvent[], ruleset: Ruleset, intel?: { techniques: readonly string[] } | null): AttackTags | null {
  const fromTdo = seeds.some((e) => e._tdo !== undefined) || intel != null;
  if (fromTdo) {
    const ids = intel ? intel.techniques : seeds.map((e) => e._technique ?? "");
    const techniques = [...new Set(ids.map((t) => norm(t ?? "")).filter((t): t is string => t !== null))];
    return techniques.length > 0 ? { techniques, source: "intel-tdo" } : null;
  }
  const label = seeds.map((e) => norm(e._technique ?? "")).find((t) => t !== null);
  if (label) return { techniques: [label], source: "incident-label" };
  const votes = new Map<string, number>();
  const via = new Map<string, Set<string>>();
  const views = seeds.map((e) => new EventView(e));
  for (const r of ruleset.rules) {
    const tags = (r.rule.tags ?? []).map((t) => TAG.exec(t)?.[1]?.toUpperCase()).filter((t): t is string => !!t);
    if (tags.length === 0) continue;
    const n = views.filter((v) => r.testView(v)).length;
    if (n === 0) continue;
    for (const t of new Set(tags)) {
      votes.set(t, (votes.get(t) ?? 0) + n);
      (via.get(t) ?? via.set(t, new Set()).get(t)!).add(r.id);
    }
  }
  if (votes.size === 0) return null;
  const top = [...votes].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, MAX_SIGMAHQ_TAGS).map(([t]) => t);
  const viaRules = [...new Set(top.flatMap((t) => [...via.get(t)!]))].sort();
  return { techniques: top, source: "sigmahq", viaRules };
}
