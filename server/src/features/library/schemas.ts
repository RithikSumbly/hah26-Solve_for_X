/** Response and body schemas of the library routes (every response lists its properties, as the seam requires). */
const S = { type: "string" } as const;
const NS = { type: ["string", "null"] } as const;
const I = { type: "integer" } as const;
const NN = { type: ["number", "null"] } as const;
const B = { type: "boolean" } as const;
const obj = (properties: Record<string, unknown>, required?: string[]) => ({ type: "object", additionalProperties: false, required: required ?? Object.keys(properties), properties }) as const;
const arr = (items: unknown) => ({ type: "array", items }) as const;

export const metrics = {
  type: ["object", "null"], additionalProperties: false,
  properties: {
    seed_recall: NN, seeds: I, mutants_tested: I, mutants_caught: I, mutant_recall: NN, held_out_family: NS, held_out_tested: I, held_out_caught: I, held_out_recall: NN,
    holdout_events: I, holdout_hits: I, holdout_upper95: NN, sigmahq_coverage_delta: I, runtime_share: NN,
  },
} as const;
export const check = obj({ name: S, pass: B, value: S, threshold: S, detail: S });
export const version = obj({
  id: S, version_no: I, source: S, status: S, rule_id: NS, ring: NS, verdict: NS, reasons: arr(S), checks: arr(check), metrics,
  proposed_by: S, note: S, created_at: S, finished_at: NS, yaml_sha256: S, parent_rule_id: NS, exception_id: NS, dry_run: B, batch_id: NS,
});
export const exception = obj({
  id: S, rule_id: S, parent_rule_id: S, version_id: NS, applied_in_rule_id: NS, status: S, scope: obj({ host_glob: NS, conditions: arr(obj({ field: S, op: S, value: S })) }), reason: S,
  expires_at: S, hidden_at_preview: I, created_by: S, created_at: S, needs_removal: B,
});
export const review = obj({ id: S, target: S, reviewer: S, verdict: S, note: S, at: S });
export const reviewSummary = obj({ approvals: I, change_requests: I, latest: arr(obj({ reviewer: S, verdict: S, target: S, at: S })) });
export const packItem = obj({ id: S, name: S, version: S, enabled: B, rules: I, created_by: S, created_at: S });
export const diff = obj({
  from: S, to: S, added: I, removed: I, identical: B, minimal: B,
  lines: arr(obj({ op: S, line: S, a: { type: ["integer", "null"] }, b: { type: ["integer", "null"] } })),
  certificate_changes: arr(obj({ field: S, from: { type: ["string", "number", "boolean", "null"] }, to: { type: ["string", "number", "boolean", "null"] } })),
});
export const ruleRow = obj({
  id: S, title: NS, ring: S, state: S, owner: NS, tags: arr(S), packs: arr(S), techniques: arr(S), last_hit: NS, hits_4w: arr(I), certificate_verified: B, version_no: I, versions: I,
  imported: B, created_at: S,
});
export const importResult = obj({ index: I, status: S, version_id: NS, rule_id: NS, title: NS, reasons: arr(S) });
export const preview = obj({
  preview_id: S, rule_id: S, expires_at: S, through_seq: I, hits_before: I, hits_after: I, hidden: I, complete: B, hidden_event_ids: arr(S),
  alerts_hidden: { type: ["integer", "null"] }, alerts_note: S, note: S,
});
export const scopeBody = {
  type: "object", additionalProperties: false, properties: {
    host_glob: { type: "string", minLength: 1, maxLength: 200 },
    conditions: { type: "array", maxItems: 8, items: { type: "object", additionalProperties: false, required: ["field", "op", "value"], properties: { field: { type: "string", maxLength: 40 }, op: { type: "string", enum: ["equals", "contains", "startswith", "endswith"] }, value: { type: "string", minLength: 1, maxLength: 300 } } } },
  },
} as const;
export const idParam = { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", minLength: 1, maxLength: 80 } } } as const;
export { S, NS, I, NN, B, obj, arr };
