/** JSON schemas shared by the alert routes. */
import { FIELDS, SEVERITIES, STATUSES, VERDICTS } from "./lib.ts";

const nstr = { type: ["string", "null"] } as const;
const nnum = { type: ["number", "null"] } as const;
const obj = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties }) as const;

export const factorsSchema = obj({
  urgency: { type: "number" }, evidence: { type: "number" }, ring: { type: "number" }, recurrence: { type: "number" }, criticality: { type: "integer" },
  terms: obj({ urgency: { type: "number" }, evidence: { type: "number" }, ring: { type: "number" }, recurrence: { type: "number" } }),
  weights: obj({ urgency: { type: "number" }, evidence: { type: "number" }, ring: { type: "number" }, recurrence: { type: "number" } }),
});

export const slaSchema = obj({ first_touch_due: { type: "string" }, resolve_due: { type: "string" }, state: { type: "string", enum: ["ok", "due_soon", "breached", "met"] }, breached_at: nstr });

export const alertItem = obj({
  id: { type: "string" }, kind: { type: "string", enum: ["alert", "signal"] }, rule_id: { type: "string" }, rule_title: nstr, rule_ring: nstr,
  host: nstr, ring: { type: "string" }, source: { type: "string" }, status: { type: "string", enum: [...STATUSES] }, verdict: nstr,
  assignee: nstr, severity: { type: "string", enum: [...SEVERITIES] }, urgency: { type: "string", enum: [...SEVERITIES] }, severity_basis: { type: "string" }, urgency_basis: { type: "string" },
  confidence: { type: "number" }, confidence_basis: { type: "string" }, priority: { type: "integer" }, priority_factors: factorsSchema,
  hit_count: { type: "integer" }, first_seen: { type: "string" }, last_seen: { type: "string" }, updated_at: { type: "string" },
  sla: slaSchema, response_id: nstr, recurrence_of: nstr, suppression_id: nstr,
});

export const countsSchema = obj({
  open: { type: "integer" }, untriaged: { type: "integer" }, untriaged_high: { type: "integer" }, oldest_untriaged_high: nstr,
  suppressed: { type: "integer" }, breached: { type: "integer" }, signals: { type: "integer" },
});

export const scopeSchema = {
  type: "object", additionalProperties: false,
  properties: {
    rule_id: { type: "string", pattern: "^[A-Za-z0-9_.:-]{1,80}$" },
    host_glob: { type: "string", pattern: "^[A-Za-z0-9*?._-]{1,100}$" },
    conditions: { type: "array", maxItems: 5, items: obj({ field: { type: "string", enum: [...FIELDS] }, op: { type: "string", enum: ["equals", "contains"] }, value: { type: "string", minLength: 1, maxLength: 200 } }) },
  },
} as const;

/** The same scope as a response: absent parts come back null or empty. */
export const scopeOut = obj({
  rule_id: nstr, host_glob: nstr,
  conditions: { type: "array", items: obj({ field: { type: "string" }, op: { type: "string" }, value: { type: "string" } }) },
});

export const previewResult = obj({
  past_alerts_hidden: { type: "integer" }, past_alerts_total: { type: "integer" }, events_matched: { type: "integer" }, scanned_through_seq: { type: "integer" },
  by_rule: { type: "array", items: obj({ rule_id: { type: "string" }, events: { type: "integer" }, alerts: { type: "integer" } }) },
  by_host: { type: "array", items: obj({ host: { type: "string" }, events: { type: "integer" }, alerts: { type: "integer" } }) },
  samples: { type: "array", items: obj({ event_id: { type: "string" }, host: nstr, commandline: { type: "string" } }) },
  coverage: obj({ skipped: { type: "integer" } }),
});

export const suppressionItem = obj({
  id: { type: "string" }, name: { type: "string" }, scope: scopeOut, reason: { type: "string" }, expires_at: { type: "string" },
  created_by: { type: "string" }, created_at: { type: "string" }, state: { type: "string", enum: ["active", "expired", "deleted"] }, hidden_alerts: { type: "integer" },
});

export const slaConfig = obj(Object.fromEntries(SEVERITIES.map((s) => [s, obj({ first_touch_min: { type: "integer", minimum: 1, maximum: 43200 }, resolve_min: { type: "integer", minimum: 1, maximum: 43200 } })])));

export const idParams = { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", pattern: "^[a-z]{2,6}_[0-9a-f]{12}$" } } } as const;
export { VERDICTS, STATUSES, SEVERITIES, nstr, nnum, obj };
