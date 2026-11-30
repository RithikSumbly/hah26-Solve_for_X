/**
 * Parse and validate one Sigma correlation rule (Sigma specification v2.1.0, correlation rules). Everything the spec requires is
 * checked; everything the service does not evaluate is refused with the construct named, never accepted and ignored.
 *
 * Supported: type event_count, value_count, temporal, temporal_ordered; rules (by id or name); group-by; timespan (s, m, h, d);
 * condition with gt, gte, lt, lte, eq, neq and a lower plus upper bound as a range; value_count's condition.field.
 * Refused, by name: aliases, value_sum, value_avg, value_percentile, a correlation referencing another correlation (chaining is not
 * resolved here), a condition on temporal rules, other documents in the same file, unknown fields.
 */
import { createHash } from "node:crypto";
import { parseYaml, splitDocuments, YamlError, type Y } from "./yaml.ts";

export const TYPES = ["event_count", "value_count", "temporal", "temporal_ordered"] as const;
export type CorrType = (typeof TYPES)[number];
export type CondOp = { op: "gt" | "gte" | "lt" | "lte" | "eq" | "neq"; value: number };
const OPS = ["gt", "gte", "lt", "lte", "eq", "neq"] as const;

export interface CorrRule {
  title: string; id: string | null; name: string | null; status: string | null; level: string | null; description: string | null;
  type: CorrType;
  /** Base rule references exactly as written (an id or a name). */
  rules: string[];
  /** Event fields the rule groups by, canonical spelling (`host` is Computer, `user` is User). */
  groupBy: string[];
  timespanS: number;
  cond: CondOp[] | null;
  /** value_count only: the event field whose distinct values are counted. */
  valueField: string | null;
  sha256: string;
}
export interface Problem { path: string; message: string }
export interface Limits { maxYamlBytes: number; maxHitsPerGroup: number; maxTimespanS: number; maxRules: number; maxGroupBy: number }
export const DEFAULT_LIMITS: Limits = { maxYamlBytes: 8192, maxHitsPerGroup: 500, maxTimespanS: 7 * 86_400, maxRules: 10, maxGroupBy: 5 };

/** The event fields of the engine's scope (Sysmon process creation), by lower-case name. `host` and `user` are the common short names. */
const FIELDS = ["Computer", "ProcessGuid", "ProcessId", "Image", "OriginalFileName", "Product", "Company", "Description", "FileVersion", "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "Hashes", "LogonId", "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser"];
const FIELD_BY_LOWER = new Map<string, string>([...FIELDS.map((f) => [f.toLowerCase(), f] as [string, string]), ["host", "Computer"], ["user", "User"]]);
export const canonField = (s: string): string | null => FIELD_BY_LOWER.get(s.trim().toLowerCase()) ?? null;

const TOP_KEYS = new Set(["title", "id", "name", "status", "description", "author", "references", "date", "modified", "taxonomy", "falsepositives", "level", "generate", "tags", "related", "correlation"]);
const CORR_KEYS = new Set(["type", "rules", "group-by", "timespan", "condition", "aliases", "generate"]);
const STATUSES = ["stable", "test", "experimental", "deprecated", "unsupported"];
const LEVELS = ["informational", "low", "medium", "high", "critical"];
const UNSUPPORTED_TYPES = ["value_sum", "value_avg", "value_percentile"];
const obj = (v: Y | undefined): v is { [k: string]: Y } => v !== null && v !== undefined && typeof v === "object" && !Array.isArray(v);
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

export function parseTimespan(v: Y | undefined): number | string {
  if (typeof v !== "string") return "timespan is a positive integer and one unit letter, such as 10m";
  const m = v.match(/^([1-9][0-9]{0,8})([smhd])$/);
  if (!m) return `timespan ${JSON.stringify(v)} is not a positive integer followed by s, m, h or d (write 90m, not 1h30)`;
  return Number(m[1]) * { s: 1, m: 60, h: 3600, d: 86400 }[m[2] as "s"]!;
}

/** Does count `n` satisfy every comparison of the condition. */
export function condHolds(cond: CondOp[], n: number): boolean {
  return cond.every(({ op, value }) => (op === "gt" ? n > value : op === "gte" ? n >= value : op === "lt" ? n < value : op === "lte" ? n <= value : op === "eq" ? n === value : n !== value));
}

export function validateRule(text: string, lim: Limits = DEFAULT_LIMITS): { ok: true; rule: CorrRule } | { ok: false; problems: Problem[] } {
  const problems: Problem[] = [];
  const bad = (path: string, message: string) => { problems.push({ path, message }); };
  const fail = () => ({ ok: false as const, problems });
  if (typeof text !== "string" || text.trim() === "") { bad("", "The rule is empty."); return fail(); }
  if (Buffer.byteLength(text, "utf8") > lim.maxYamlBytes) { bad("", `The rule is ${Buffer.byteLength(text, "utf8")} bytes; the limit is ${lim.maxYamlBytes}.`); return fail(); }
  if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text)) { bad("", "The rule contains control characters."); return fail(); }
  const docs = splitDocuments(text);
  if (docs.length === 0) { bad("", "The rule is empty."); return fail(); }
  if (docs.length > 1) { bad("", `The file holds ${docs.length} documents. Send one correlation rule; base rules are referenced by id or name and must already be in the library.`); return fail(); }
  let y: Y;
  try { y = parseYaml(docs[0]!); } catch (e) { bad("", e instanceof YamlError ? `Not readable as a rule: ${e.message}` : "Not readable as YAML."); return fail(); }
  if (!obj(y)) { bad("", "A correlation rule is a mapping with a title and a correlation section."); return fail(); }
  for (const k of Object.keys(y)) if (!TOP_KEYS.has(k)) bad(k, `${k} is not a field of a Sigma correlation rule.`);
  const str = (k: string, max: number, req = false): string | null => {
    const v = y[k];
    if (v === undefined || v === null) { if (req) bad(k, `${k} is required.`); return null; }
    if (typeof v !== "string") { bad(k, `${k} must be text.`); return null; }
    if (v.length > max) { bad(k, `${k} is longer than ${max} characters.`); return null; }
    return v;
  };
  const title = str("title", 256, true);
  const id = str("id", 100);
  const name = str("name", 100);
  const description = str("description", 65_535);
  const status = str("status", 20);
  const level = str("level", 20);
  if (status && !STATUSES.includes(status)) bad("status", `status ${status} is not one of ${STATUSES.join(", ")}.`);
  if (level && !LEVELS.includes(level)) bad("level", `level ${level} is not one of ${LEVELS.join(", ")}.`);
  if (name && !/^[A-Za-z0-9_.-]{1,100}$/.test(name)) bad("name", "name is letters, digits, underscore, dot and dash.");
  if (y.taxonomy !== undefined && y.taxonomy !== "sigma") bad("taxonomy", "Only the sigma taxonomy is supported; other taxonomies need conversion first.");
  if (y.generate !== undefined && y.generate !== false) bad("generate", "generate is not supported: this service evaluates the correlation and never emits the referenced rules as standalone rules.");
  for (const k of ["date", "modified"]) { const v = y[k]; if (v !== undefined && v !== null && !(typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/.test(v))) bad(k, `${k} is YYYY-MM-DD.`); }
  const c = y.correlation;
  if (c === undefined) { bad("correlation", "There is no correlation section: this is not a correlation rule."); return fail(); }
  if (!obj(c)) { bad("correlation", "correlation must be a mapping with type, rules, group-by and timespan."); return fail(); }
  for (const k of Object.keys(c)) if (!CORR_KEYS.has(k)) bad(`correlation.${k}`, `${k} is not a field of a correlation section.`);
  if (c.aliases !== undefined) bad("correlation.aliases", "Field aliases are not supported. group-by names an event field of the engine's scope; aliases that map different fields per rule are refused.");
  if (c.generate !== undefined && c.generate !== false) bad("correlation.generate", "generate is not supported.");

  const type = c.type;
  let ty: CorrType | null = null;
  if (typeof type !== "string") bad("correlation.type", `type is required: ${TYPES.join(", ")}.`);
  else if (UNSUPPORTED_TYPES.includes(type)) bad("correlation.type", `${type} is part of the specification but is not supported here (supported: ${TYPES.join(", ")}).`);
  else if (!(TYPES as readonly string[]).includes(type)) bad("correlation.type", `type ${type} is not one of ${TYPES.join(", ")}.`);
  else ty = type as CorrType;

  let rules: string[] = [];
  const rr = c.rules;
  if (typeof rr === "string") rules = [rr];
  else if (Array.isArray(rr) && rr.length && rr.every((x) => typeof x === "string" && x.length > 0 && x.length <= 100)) rules = rr as string[];
  else bad("correlation.rules", "rules is one or more base rule ids or names.");
  if (rules.length > lim.maxRules) bad("correlation.rules", `More than ${lim.maxRules} base rules.`);
  if (ty === "temporal" && new Set(rules).size !== rules.length) bad("correlation.rules", "A temporal correlation lists each rule once; the same rule twice cannot be told apart without order. Use temporal_ordered to see one rule twice.");
  if ((ty === "temporal" || ty === "temporal_ordered") && rules.length < 2) bad("correlation.rules", "A temporal correlation needs at least two rules.");

  const gb: string[] = [];
  const g = c["group-by"];
  const garr = typeof g === "string" ? [g] : Array.isArray(g) ? g : null;
  if (!garr || garr.length === 0 || !garr.every((x) => typeof x === "string")) bad("correlation.group-by", "group-by is one or more event fields.");
  else {
    if (garr.length > lim.maxGroupBy) bad("correlation.group-by", `More than ${lim.maxGroupBy} group-by fields.`);
    for (const f of garr as string[]) {
      const cf = canonField(f);
      if (!cf) bad("correlation.group-by", `${JSON.stringify(f)} is not a field the engine's events carry (${FIELDS.join(", ")}; host and user are shorthand).`);
      else if (!gb.includes(cf)) gb.push(cf);
    }
  }

  const ts = parseTimespan(c.timespan);
  let timespanS = 0;
  if (typeof ts === "string") bad("correlation.timespan", ts);
  else if (ts > lim.maxTimespanS) bad("correlation.timespan", `timespan is longer than ${lim.maxTimespanS} s (the memory bound keeps windows at most ${Math.round(lim.maxTimespanS / 86400)} days).`);
  else timespanS = ts;

  let cond: CondOp[] | null = null;
  let valueField: string | null = null;
  const cd = c.condition;
  if (ty === "temporal" || ty === "temporal_ordered") {
    if (cd !== undefined) bad("correlation.condition", "A condition on a temporal rule is not supported: the specification's requirements do not define one, so it is refused rather than guessed.");
  } else if (ty) {
    if (!obj(cd)) bad("correlation.condition", "condition is required: a comparison such as gte: 5 (and field: <name> for value_count).");
    else {
      const ops: CondOp[] = [];
      for (const [k, v] of Object.entries(cd)) {
        if (k === "field") continue;
        if (!(OPS as readonly string[]).includes(k)) { bad(`correlation.condition.${k}`, `${k} is not one of ${OPS.join(", ")}${ty === "value_count" ? ", field" : ""}.`); continue; }
        if (typeof v !== "number" || !Number.isInteger(v) || v < 0) { bad(`correlation.condition.${k}`, `${k} is a whole number of 0 or more.`); continue; }
        if (v > lim.maxHitsPerGroup) bad(`correlation.condition.${k}`, `${k}: ${v} is above the per-group memory bound (${lim.maxHitsPerGroup} hits); the service could never count that high.`);
        ops.push({ op: k as CondOp["op"], value: v });
      }
      if (ops.length === 0) bad("correlation.condition", "condition has no comparison.");
      else if (ops.length > 2) bad("correlation.condition", "condition has at most two comparisons (a range).");
      else if (ops.length === 2) {
        const lo = ops.filter((o) => o.op === "gt" || o.op === "gte").length, hi = ops.filter((o) => o.op === "lt" || o.op === "lte").length;
        if (lo !== 1 || hi !== 1) bad("correlation.condition", "A range is one lower bound (gt or gte) with one upper bound (lt or lte).");
      }
      if (ops.length && ops.length <= 2 && problems.every((p) => !p.path.startsWith("correlation.condition"))) {
        let sat = false;
        for (let n = 1; n <= lim.maxHitsPerGroup && !sat; n++) sat = condHolds(ops, n);
        if (!sat) bad("correlation.condition", `No count from 1 to ${lim.maxHitsPerGroup} satisfies this condition, so the rule could never fire.`);
        cond = ops;
      }
      if (ty === "value_count") {
        if (typeof cd.field !== "string") bad("correlation.condition.field", "value_count needs condition.field: the event field whose distinct values are counted.");
        else { const f = canonField(cd.field); if (!f) bad("correlation.condition.field", `${JSON.stringify(cd.field)} is not a field the engine's events carry.`); else valueField = f; }
      } else if (cd.field !== undefined) bad("correlation.condition.field", "field belongs only to value_count.");
    }
  }
  if (problems.length || !ty || !title) { if (!problems.length) bad("", "The rule is incomplete."); return fail(); }
  return { ok: true, rule: { title, id, name, status, level, description, type: ty, rules, groupBy: gb, timespanS, cond, valueField, sha256: sha(text) } };
}
