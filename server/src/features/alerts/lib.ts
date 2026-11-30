/** Pure helpers for the alert queue: confidence, severity, priority, SLA state, globs, suppression matching, ids. No I/O. */
import { createHash, randomBytes } from "node:crypto";

export const SEVERITIES = ["low", "medium", "high", "critical"] as const;
export type Severity = (typeof SEVERITIES)[number];
export const STATUSES = ["new", "acknowledged", "investigating", "resolved", "suppressed"] as const;
export type Status = (typeof STATUSES)[number];
export const OPEN_STATUSES: Status[] = ["new", "acknowledged", "investigating"];
export const VERDICTS = ["true_positive", "false_positive"] as const;
export const FIELDS = ["image", "commandline", "parentimage", "user"] as const;
export type Field = (typeof FIELDS)[number];
export const MAX_SAMPLE = 50;

export const newId = (prefix: string) => `${prefix}_${randomBytes(6).toString("hex")}`;
export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** Bands, lowest to highest. Severity (what the rule says) and urgency (severity moved by the asset) both use them. */
export const BAND_VALUE: Record<Severity, number> = { critical: 1, high: 0.75, medium: 0.5, low: 0.25 };
/** Terms of the priority score. These weights are this product's choice, not a standard. They sum to 1. */
export const WEIGHTS = { urgency: 0.55, evidence: 0.25, ring: 0.10, recurrence: 0.10 } as const;
export const RING_WEIGHT: Record<string, number> = { shadow: 0.2, canary: 0.5, enforce: 1 };
/** Used when a rule has no readable certificate: its evidence is low. A correlation rule is authored, not bred, so it has none. */
export const NO_CERTIFICATE_CONFIDENCE = 0.25;
/** A rule whose gate did not pass is capped here. */
export const GATE_FAIL_CAP = 0.3;
/** Urgency is capped at this band when the rule's certificate does not verify or its gate did not pass. */
export const CERT_CAP: Severity = "medium";
/** The date the severity and urgency model replaced the earlier one (older rows keep what they were given). */
export const MODEL_CHANGE_DATE = "2026-11-30";
export const LEGACY_BASIS = `computed by the earlier model (before ${MODEL_CHANGE_DATE})`;
/** False-positive upper bound at which the holdout term reaches zero (1%). */
export const FP_BOUND_ZERO = 0.01;
export const DEFAULT_CRITICALITY = 2;
export const DEFAULT_SLA: Record<Severity, { first_touch_min: number; resolve_min: number }> = {
  critical: { first_touch_min: 15, resolve_min: 240 }, high: { first_touch_min: 30, resolve_min: 480 },
  medium: { first_touch_min: 120, resolve_min: 1440 }, low: { first_touch_min: 480, resolve_min: 4320 },
};

/** none: no certificate (an authored rule); unverified: a certificate that does not verify; gate_failed: verifies but the gate did not pass; ok. */
export type CertState = "none" | "unverified" | "gate_failed" | "ok";
export interface Confidence { value: number; basis: string; gate_pass: boolean | null; holdout_upper95: number | null; recall: number | null; cert_state: CertState }

const num = (v: unknown): number | null => (typeof v === "number" && Number.isFinite(v) ? v : null);
const obj = (v: unknown): Record<string, unknown> | null => (v && typeof v === "object" ? (v as Record<string, unknown>) : null);

/** Evidence (the API field stays `confidence`): half the holdout term (1 - upper95 / 1%), half the dose recall; capped when the gate did not pass. */
export function confidenceOf(cert: unknown, verified: boolean): Confidence {
  const body = obj(obj(cert)?.body);
  if (!body) return { value: NO_CERTIFICATE_CONFIDENCE, basis: "no certificate: authored rule", gate_pass: null, holdout_upper95: null, recall: null, cert_state: "none" };
  if (!verified) return { value: NO_CERTIFICATE_CONFIDENCE, basis: "certificate does not verify", gate_pass: null, holdout_upper95: null, recall: null, cert_state: "unverified" };
  const verdict = obj(body.gate)?.verdict;
  const gatePass = typeof verdict === "string" ? ["shadow", "canary", "enforce", "pass"].includes(verdict) : false;
  const metrics = obj(body.metrics);
  const upper = num(obj(metrics?.holdout)?.upper95);
  const recall = num(obj(obj(metrics?.mutants)?.all)?.recall) ?? num(obj(metrics?.seedEvents)?.recall) ?? 0;
  const fp = upper === null ? 0.5 : 1 - Math.min(1, upper / FP_BOUND_ZERO);
  let v = 0.5 * fp + 0.5 * Math.max(0, Math.min(1, recall));
  if (!gatePass) v = Math.min(v, GATE_FAIL_CAP);
  return { value: Math.round(v * 100) / 100, basis: gatePass ? "certificate: holdout bound and dose recall" : "certificate: gate did not pass (capped)", gate_pass: gatePass, holdout_upper95: upper, recall, cert_state: gatePass ? "ok" : "gate_failed" };
}

export interface SeverityOverride { level: Severity; reason: string; set_by: string }
/** The level line of a rule's Sigma text (top level only), lowercased; null when the rule has none. */
export function levelOfYaml(yaml: string | null | undefined): string | null {
  const m = (yaml ?? "").match(/^level:[ \t]*['"]?([A-Za-z]+)['"]?[ \t]*(?:#.*)?$/m);
  return m ? m[1]!.toLowerCase() : null;
}
/** Severity is the rule's own level. Informational counts as low; no level (or an unknown one) counts as medium. An override, if any, wins. */
export function severityFromRule(level: string | null, override: SeverityOverride | null): { severity: Severity; basis: string } {
  if (override) return { severity: override.level, basis: `override ${override.level}, set by ${override.set_by}: ${override.reason} (the rule's own level is ${level ?? "not set"})` };
  if (level === null) return { severity: "medium", basis: "the rule has no level" };
  if ((SEVERITIES as readonly string[]).includes(level)) return { severity: level as Severity, basis: `rule level ${level}` };
  if (level === "informational") return { severity: "low", basis: "rule level informational, counted as low" };
  return { severity: "medium", basis: `the rule level "${level.slice(0, 20)}" is not one Sigma defines` };
}

/** Urgency: severity moved one band by asset criticality (4 up, capped at critical; 1 down, floored at low), then capped when the certificate cannot be trusted. */
export function urgencyOf(severity: Severity, criticality: number, certState: CertState, severityBasis: string): { urgency: Severity; basis: string } {
  let i = SEVERITIES.indexOf(severity);
  let asset: string;
  if (criticality >= 4) { const up = Math.min(SEVERITIES.length - 1, i + 1); asset = up === i ? "critical asset, already at critical" : "critical asset, one band up"; i = up; }
  else if (criticality <= 1) { const dn = Math.max(0, i - 1); asset = dn === i ? "minor asset, already at low" : "minor asset, one band down"; i = dn; }
  else asset = `asset criticality ${criticality}, no change`;
  let note = "";
  if (certState === "unverified" || certState === "gate_failed") {
    const cap = SEVERITIES.indexOf(CERT_CAP);
    if (i > cap) { i = cap; note = `; capped at ${CERT_CAP}: ${certState === "unverified" ? "the rule's certificate does not verify" : "the rule's gate did not pass"}`; }
  }
  const urgency = SEVERITIES[i]!;
  return { urgency, basis: `${urgency}: ${severityBasis}; ${asset}${note}` };
}

export interface Factors { urgency: number; evidence: number; ring: number; recurrence: number; criticality: number; terms: { urgency: number; evidence: number; ring: number; recurrence: number }; weights: typeof WEIGHTS }
export function priorityOf(urgency: Severity, evidence: number, criticality: number, ring: string, recurrence: boolean): { priority: number; factors: Factors } {
  const ringW = RING_WEIGHT[ring] ?? 0;
  const terms = {
    urgency: WEIGHTS.urgency * BAND_VALUE[urgency], evidence: WEIGHTS.evidence * evidence,
    ring: WEIGHTS.ring * ringW, recurrence: WEIGHTS.recurrence * (recurrence ? 1 : 0),
  };
  const priority = Math.round(100 * (terms.urgency + terms.evidence + terms.ring + terms.recurrence));
  const r2 = (n: number) => Math.round(n * 1000) / 1000;
  return { priority, factors: { urgency: BAND_VALUE[urgency], evidence, ring: ringW, recurrence: recurrence ? 1 : 0, criticality, terms: { urgency: r2(terms.urgency), evidence: r2(terms.evidence), ring: r2(terms.ring), recurrence: r2(terms.recurrence) }, weights: WEIGHTS } };
}

/** A glob over host names: `*` and `?` only, case-insensitive, linear time (no regex built from user text except escaped literals). */
export function globMatch(glob: string, text: string): boolean {
  const g = glob.toLowerCase().replace(/\*+/g, "*");
  const t = text.toLowerCase();
  let gi = 0, ti = 0, star = -1, mark = 0;
  while (ti < t.length) {
    if (gi < g.length && (g[gi] === "?" || g[gi] === t[ti])) { gi++; ti++; }
    else if (gi < g.length && g[gi] === "*") { star = gi++; mark = ti; }
    else if (star >= 0) { gi = star + 1; ti = ++mark; }
    else return false;
  }
  while (gi < g.length && g[gi] === "*") gi++;
  return gi === g.length;
}
export const GLOB_RE = /^[A-Za-z0-9*?._-]{1,100}$/;

/** Number of literal characters: the more specific glob wins an asset lookup. */
export const specificity = (glob: string) => glob.replace(/[*?]/g, "").length;
export function criticalityOf(host: string | null, assets: { glob: string; level: number }[]): number {
  if (!host) return DEFAULT_CRITICALITY;
  const hit = assets.filter((a) => globMatch(a.glob, host)).sort((a, b) => specificity(b.glob) - specificity(a.glob) || b.level - a.level)[0];
  return hit ? hit.level : DEFAULT_CRITICALITY;
}

export type SlaState = "ok" | "due_soon" | "breached" | "met";
export interface SlaInput { status: string; created_at: string; first_touch_at: string | null; first_touch_due: string; resolve_due: string; resolved_at: string | null }
export function slaState(a: SlaInput, nowMs: number): SlaState {
  if (a.status === "suppressed") return "ok";
  const ftDue = Date.parse(a.first_touch_due), rsDue = Date.parse(a.resolve_due);
  if (a.status === "resolved" && a.resolved_at) {
    const touched = a.first_touch_at ? Date.parse(a.first_touch_at) <= ftDue : false;
    return Date.parse(a.resolved_at) <= rsDue && touched ? "met" : "breached";
  }
  const untouched = !a.first_touch_at;
  if (untouched ? nowMs > ftDue : false) return "breached";
  if (nowMs > rsDue) return "breached";
  const created = Date.parse(a.created_at);
  const soon = (due: number) => due - nowMs <= Math.min(15 * 60_000, (due - created) * 0.25);
  return (untouched && soon(ftDue)) || soon(rsDue) ? "due_soon" : "ok";
}

export const ALLOWED_NEXT: Record<Status, Status[]> = {
  new: ["acknowledged", "investigating", "resolved", "suppressed"],
  acknowledged: ["investigating", "resolved", "suppressed"],
  investigating: ["acknowledged", "resolved", "suppressed"],
  suppressed: ["new"],
  resolved: [],
};

export interface Condition { field: Field; op: "equals" | "contains"; value: string }
export interface Scope { rule_id?: string; host_glob?: string; conditions?: Condition[] }
export const scopeOnlyHasEventConditions = (s: Scope) => !!s.conditions?.length;
const FIELD_KEY: Record<Field, string> = { image: "Image", commandline: "CommandLine", parentimage: "ParentImage", user: "User" };
export function eventField(e: Record<string, unknown>, f: Field): string {
  const v = e[FIELD_KEY[f]];
  return typeof v === "string" ? v : "";
}
export function conditionsMatch(conds: Condition[] | undefined, e: Record<string, unknown>): boolean {
  return (conds ?? []).every((c) => {
    const v = eventField(e, c.field).toLowerCase(), w = c.value.toLowerCase();
    return c.op === "equals" ? v === w : v.includes(w);
  });
}
/** Rule and host part of a scope (the part decided without reading events). */
export function scopeMatchesKey(s: Scope, ruleId: string, host: string | null): boolean {
  if (s.rule_id && s.rule_id !== ruleId) return false;
  if (s.host_glob && !(host && globMatch(s.host_glob, host))) return false;
  return true;
}
/** Canonical text of a scope (sorted keys), the thing a preview is bound to. */
export function canonScope(s: Scope): string {
  return JSON.stringify({ rule_id: s.rule_id ?? null, host_glob: s.host_glob ? s.host_glob.toLowerCase() : null, conditions: (s.conditions ?? []).map((c) => [c.field, c.op, c.value]).sort() });
}
/** LIKE pattern from text, with the wildcards neutralised (used with ESCAPE '\'). */
export const likeOf = (t: string) => `%${t.replace(/[\\%_]/g, (c) => `\\${c}`)}%`;
