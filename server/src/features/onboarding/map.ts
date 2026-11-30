/**
 * Mapping of one raw record to the CONTRACT process-creation event (CONTRACT.md section 3), and the OCSF Process Activity (1007)
 * attribute path each CONTRACT field corresponds to. Pure functions: no I/O, no database.
 *
 * Scope, stated once: the engine reads Sysmon event ID 1 only. This import maps Sysmon EID 1 and Security 4688 (when the record
 * carries the command line) and counts every other event type as "not process creation: not analysed". Nothing is dropped
 * silently: each record is mapped, rejected with a reason, or counted as not process creation.
 */
import { createHash } from "node:crypto";

export const CONTRACT_FIELDS = [
  "UtcTime", "Computer", "ProcessGuid", "ProcessId", "Image", "OriginalFileName", "Product", "Company", "Description", "FileVersion",
  "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "Hashes", "LogonId",
  "ParentProcessGuid", "ParentProcessId", "ParentImage", "ParentCommandLine", "ParentUser",
] as const;
type Field = (typeof CONTRACT_FIELDS)[number];
const INTS = new Set<string>(["ProcessId", "ParentProcessId"]);
/** Keys of the CONTRACT that the import itself sets: a file cannot choose them. */
export const SET_BY_IMPORT = ["id", "_source", "_label", "_technique", "_split"] as const;

/**
 * CONTRACT field to OCSF Process Activity (1007) attribute path. These are OCSF Process Activity (1007) attribute paths, checked
 * against OCSF schema 1.10.0 on 2026-11-30 (https://schema.ocsf.io, listed in fixtures/ocsf-1007-paths.json; a test keeps the table
 * and the fixture in step). Mapping only: the engine is not OCSF-native and the service does not emit OCSF.
 * `null` means the schema has no attribute this build can name with confidence; the field then travels as an unmapped extension.
 */
export const OCSF_TABLE: { field: string; ocsf: string | null; note: string }[] = [
  { field: "UtcTime", ocsf: "time", note: "Epoch milliseconds in OCSF; CONTRACT keeps the text as logged." },
  { field: "Computer", ocsf: "device.hostname", note: "" },
  { field: "ProcessGuid", ocsf: "process.uid", note: "" },
  { field: "ProcessId", ocsf: "process.pid", note: "" },
  { field: "Image", ocsf: "process.file.path", note: "" },
  { field: "OriginalFileName", ocsf: null, note: "OCSF 1.10.0 has no attribute for the PE original file name (file.internal_name is a different value); carried as an unmapped extension." },
  { field: "Product", ocsf: "process.file.product.name", note: "" },
  { field: "Company", ocsf: "process.file.company_name", note: "" },
  { field: "Description", ocsf: "process.file.desc", note: "" },
  { field: "FileVersion", ocsf: "process.file.version", note: "" },
  { field: "CommandLine", ocsf: "process.cmd_line", note: "" },
  { field: "CurrentDirectory", ocsf: "process.working_directory", note: "OCSF 1.10.0 has no process.cwd; the attribute is working_directory." },
  { field: "User", ocsf: "process.user.name", note: "The user of the new process." },
  { field: "IntegrityLevel", ocsf: "process.integrity", note: "" },
  { field: "Hashes", ocsf: "process.file.hashes", note: "OCSF holds a list of {algorithm, value}; CONTRACT keeps the Sysmon text." },
  { field: "LogonId", ocsf: "actor.session.uid", note: "" },
  { field: "ParentProcessGuid", ocsf: "actor.process.uid", note: "" },
  { field: "ParentProcessId", ocsf: "actor.process.pid", note: "" },
  { field: "ParentImage", ocsf: "actor.process.file.path", note: "" },
  { field: "ParentCommandLine", ocsf: "actor.process.cmd_line", note: "" },
  { field: "ParentUser", ocsf: "actor.user.name", note: "" },
];
export const OCSF_CHECKED = { schema_version: "1.10.0", checked_on: "2026-11-30" } as const;
export const OCSF_CONSTANTS = { class_uid: 1007, class_name: "Process Activity", category_uid: 1, activity_id: 1, activity_name: "Launch", ...OCSF_CHECKED };
export const OCSF_OF: Map<string, string | null> = new Map(OCSF_TABLE.map((r) => [r.field, r.ocsf]));

/** Names a source may use for a CONTRACT field, lower case, first present wins. Dotted names are flattened ECS-style paths. */
const ALIASES: Record<Field, string[]> = {
  UtcTime: ["utctime", "@timestamp", "timestamp"],
  Computer: ["computer", "hostname", "host.name", "host"],
  ProcessGuid: ["processguid", "process.entity_id"],
  ProcessId: ["processid", "process.pid"],
  Image: ["image", "process.executable", "process.image"],
  OriginalFileName: ["originalfilename", "process.pe.original_file_name"],
  Product: ["product", "process.pe.product"],
  Company: ["company", "process.pe.company"],
  Description: ["description", "process.pe.description"],
  FileVersion: ["fileversion", "process.pe.file_version"],
  CommandLine: ["commandline", "process.command_line", "cmdline"],
  CurrentDirectory: ["currentdirectory", "process.working_directory"],
  User: ["user", "user.name"],
  IntegrityLevel: ["integritylevel"],
  Hashes: ["hashes"],
  LogonId: ["logonid"],
  ParentProcessGuid: ["parentprocessguid", "process.parent.entity_id"],
  ParentProcessId: ["parentprocessid", "process.parent.pid"],
  ParentImage: ["parentimage", "process.parent.executable"],
  ParentCommandLine: ["parentcommandline", "process.parent.command_line"],
  ParentUser: ["parentuser"],
};
/** Security 4688 field to CONTRACT field. */
const SEC4688: Record<string, { to: Field; transform?: Transform }> = {
  newprocessname: { to: "Image" },
  parentprocessname: { to: "ParentImage" },
  commandline: { to: "CommandLine" },
  newprocessid: { to: "ProcessId", transform: "hex_int" },
  processid: { to: "ParentProcessId", transform: "hex_int" },
  subjectlogonid: { to: "LogonId" },
  mandatorylabel: { to: "IntegrityLevel", transform: "mandatory_label" },
  computer: { to: "Computer" },
  utctime: { to: "UtcTime" },
};
type Transform = "hex_int" | "mandatory_label" | "domain_user";
const LABELS: Record<string, string> = { "S-1-16-4096": "Low", "S-1-16-8192": "Medium", "S-1-16-12288": "High", "S-1-16-16384": "System" };

export type Scalar = string | number | boolean | null;
export type Flat = Map<string, Scalar>;

const EVENT_ID_KEYS = ["eventid", "event_id", "eventcode", "event.code"];
const PROVIDER_KEYS = ["channel", "provider", "providername", "sourcename", "_provider", "winlog.provider_name"];
const TS_OK = /^\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2}/;

/** One record as a flat map of scalar values. Nested objects become dotted keys (to depth 5); an array is kept as its JSON text. */
export function flatten(rec: unknown): Flat | null {
  if (!rec || typeof rec !== "object" || Array.isArray(rec)) return null;
  const out: Flat = new Map();
  const walk = (o: Record<string, unknown>, prefix: string, depth: number) => {
    for (const [k, v] of Object.entries(o)) {
      if (k === "__proto__") continue;
      const key = prefix ? `${prefix}.${k}` : k;
      if (v === null || typeof v === "string" || typeof v === "number" || typeof v === "boolean") out.set(key, v);
      else if (Array.isArray(v)) out.set(key, JSON.stringify(v).slice(0, 500));
      else if (typeof v === "object" && depth < 5) walk(v as Record<string, unknown>, key, depth + 1);
      else out.set(key, JSON.stringify(v)?.slice(0, 500) ?? null);
    }
  };
  const r = rec as Record<string, unknown>;
  // evtx_dump JSON: {"Event": {"System": {...}, "EventData": {...}}}. Same flattening as data/lib/benign_extract.py `flat`.
  const ev = r["Event"];
  if (ev && typeof ev === "object" && !Array.isArray(ev) && (ev as Record<string, unknown>)["System"]) {
    const e = ev as Record<string, any>;
    const sys = e["System"] ?? {};
    const data = e["EventData"] && typeof e["EventData"] === "object" ? (e["EventData"] as Record<string, unknown>) : {};
    for (const [k, v] of Object.entries(data)) out.set(k, v && typeof v === "object" ? ((v as Record<string, unknown>)["#text"] as Scalar) ?? null : (v as Scalar));
    const eid = sys["EventID"];
    out.set("EventID", eid && typeof eid === "object" ? eid["#text"] : eid);
    out.set("Computer", sys["Computer"] ?? null);
    const prov = sys["Provider"];
    out.set("_provider", prov && typeof prov === "object" ? prov["#attributes"]?.["Name"] ?? null : prov ?? null);
    const st = sys["TimeCreated"]?.["#attributes"]?.["SystemTime"];
    if (st && !out.has("UtcTime")) out.set("UtcTime", st);
    return out;
  }
  walk(r, "", 0);
  return out;
}

const lowerIndex = (f: Flat): Map<string, string> => {
  const m = new Map<string, string>();
  for (const k of f.keys()) { const l = k.toLowerCase(); if (!m.has(l)) m.set(l, k); }
  return m;
};

export interface Pair { from: string; to: string; transform: string | null }
export type Mapped =
  | { kind: "event"; event: Record<string, unknown>; pairs: Pair[]; used: Set<string>; eid: number | null }
  | { kind: "not_process"; eid: number | null; why: string }
  | { kind: "reject"; reason: string };

const present = (v: Scalar | undefined): v is string | number | boolean => v !== undefined && v !== null && v !== "";

function eventId(f: Flat, idx: Map<string, string>): number | null {
  for (const a of EVENT_ID_KEYS) {
    const k = idx.get(a);
    if (k === undefined) continue;
    const v = f.get(k);
    if (typeof v === "number" && Number.isInteger(v)) return v;
    if (typeof v === "string" && /^\d{1,6}$/.test(v.trim())) return Number(v.trim());
  }
  return null;
}
function provider(f: Flat, idx: Map<string, string>): string | null {
  for (const a of PROVIDER_KEYS) { const k = idx.get(a); if (k !== undefined && typeof f.get(k) === "string") return String(f.get(k)); }
  return null;
}

/** Map one flattened record. `maxField` is the longest text a field may hold (the core's own limit). */
export function mapRecord(f: Flat, maxField: number): Mapped {
  const idx = lowerIndex(f);
  const eid = eventId(f, idx);
  const prov = provider(f, idx);
  const get = (lower: string): { key: string; value: Scalar } | null => {
    const k = idx.get(lower);
    if (k === undefined) return null;
    const v = f.get(k) as Scalar;
    return present(v) ? { key: k, value: v } : null;
  };
  const event: Record<string, unknown> = {};
  const pairs: Pair[] = [];
  const used = new Set<string>();
  const put = (field: Field, key: string, value: Scalar, transform: Transform | null): string | null => {
    let v: unknown = value;
    if (transform === "hex_int") {
      const s = String(value).trim();
      const n = /^0x[0-9a-f]{1,16}$/i.test(s) ? parseInt(s, 16) : /^\d{1,15}$/.test(s) ? Number(s) : NaN;
      if (!Number.isSafeInteger(n)) return `${field} is not an integer (${JSON.stringify(s.slice(0, 40))}).`;
      v = n;
    } else if (transform === "mandatory_label") {
      v = LABELS[String(value).trim()] ?? String(value);
    } else if (INTS.has(field)) {
      const n = typeof value === "number" ? value : /^\d{1,15}$/.test(String(value).trim()) ? Number(String(value).trim()) : NaN;
      if (!Number.isSafeInteger(n) || n < 0) return `${field} is not an integer (${JSON.stringify(String(value).slice(0, 40))}).`;
      v = n;
    } else {
      if (typeof value === "boolean") return `${field} is not text.`;
      v = String(value);
      if ((v as string).length > maxField) return `${field} is longer than ${maxField} characters.`;
    }
    event[field] = v;
    used.add(key);
    pairs.push({ from: key, to: field, transform: transform ?? (INTS.has(field) && typeof value !== "number" ? "int" : null) });
    return null;
  };

  const is4688 = eid === 4688;
  if (eid !== null && eid !== 1 && eid !== 4688) return { kind: "not_process", eid, why: `event ID ${eid}` };
  if (eid === 1 && prov && !/sysmon/i.test(prov)) return { kind: "not_process", eid, why: `event ID 1 from ${prov.slice(0, 60)}, not Sysmon` };
  if (is4688 && prov && !/security/i.test(prov)) return { kind: "not_process", eid, why: `event ID 4688 from ${prov.slice(0, 60)}, not the Security log` };

  if (is4688) {
    for (const [lower, m] of Object.entries(SEC4688)) {
      const g = get(lower);
      if (!g) continue;
      const bad = put(m.to, g.key, g.value, m.transform ?? null);
      if (bad) return { kind: "reject", reason: bad };
    }
    const u = get("subjectusername");
    if (u) {
      const d = get("subjectdomainname");
      const name = d ? `${String(d.value)}\\${String(u.value)}` : String(u.value);
      if (name.length > maxField) return { kind: "reject", reason: `User is longer than ${maxField} characters.` };
      event["User"] = name;
      used.add(u.key);
      if (d) used.add(d.key);
      pairs.push({ from: d ? `${d.key}\\${u.key}` : u.key, to: "User", transform: d ? "domain_user" : null });
    }
    if (event["CommandLine"] === undefined) return { kind: "reject", reason: "Security 4688 without CommandLine: the audit policy does not record the command line, so it cannot be analysed." };
  } else {
    for (const field of CONTRACT_FIELDS) {
      for (const alias of ALIASES[field]) {
        const g = get(alias);
        if (!g) continue;
        const bad = put(field, g.key, g.value, null);
        if (bad) return { kind: "reject", reason: bad };
        break;
      }
    }
    if (eid === null && event["Image"] === undefined && event["CommandLine"] === undefined) return { kind: "reject", reason: "No event ID and no Image or CommandLine: this is not a process-creation record." };
  }
  if (typeof event["Image"] !== "string" || event["Image"] === "") return { kind: "reject", reason: "Missing Image (the executable path)." };
  if (typeof event["CommandLine"] !== "string") return { kind: "reject", reason: "Missing CommandLine." };
  if (typeof event["UtcTime"] !== "string" || !TS_OK.test(event["UtcTime"] as string)) return { kind: "reject", reason: "Missing or unreadable UtcTime (expected a date and time, for example 2024-01-31 10:00:00.000)." };
  return { kind: "event", event, pairs, used, eid };
}

/** The CONTRACT's id: first 16 hex of sha256(_source + ":" + ordinal). */
export const eventIdOf = (source: string, ordinal: string): string => createHash("sha256").update(`${source}:${ordinal}`).digest("hex").slice(0, 16);

/** Running totals for one import. Bounded: at most `maxFields` distinct unmapped names, three examples each. */
export class Tally {
  total = 0; mapped = 0; rejected = 0; notProcess = 0;
  readonly byEid = new Map<string, number>();
  readonly rejectReasons = new Map<string, number>();
  readonly rejects: { line: number; reason: string; excerpt: string }[] = [];
  readonly pairs = new Map<string, { from: string; to: string; transform: string | null; count: number }>();
  readonly unmapped = new Map<string, { count: number; examples: string[] }>();
  overflowFields = 0;
  private readonly maxFields: number;
  private readonly maxRejects: number;
  constructor(maxFields = 500, maxRejects = 1000) { this.maxFields = maxFields; this.maxRejects = maxRejects; }
  reject(line: number, reason: string, excerpt: string): void {
    this.total++; this.rejected++;
    const r = reason.replace(/\d+ characters/, "N characters");
    this.rejectReasons.set(r, (this.rejectReasons.get(r) ?? 0) + 1);
    if (this.rejects.length < this.maxRejects) this.rejects.push({ line, reason, excerpt: excerpt.slice(0, 200) });
  }
  skip(eid: number | null, why: string): void {
    this.total++; this.notProcess++;
    const k = eid === null ? why : String(eid);
    this.byEid.set(k, (this.byEid.get(k) ?? 0) + 1);
  }
  accept(f: Flat, m: Extract<Mapped, { kind: "event" }>): void {
    this.total++; this.mapped++;
    for (const p of m.pairs) {
      const k = `${p.from}\u0000${p.to}`;
      const e = this.pairs.get(k);
      if (e) e.count++; else this.pairs.set(k, { ...p, count: 1 });
    }
    for (const [k, v] of f) {
      if (m.used.has(k)) continue;
      let e = this.unmapped.get(k);
      if (!e) {
        if (this.unmapped.size >= this.maxFields) { this.overflowFields++; continue; }
        e = { count: 0, examples: [] };
        this.unmapped.set(k, e);
      }
      e.count++;
      if (v !== null && v !== "" && e.examples.length < 3) {
        const s = String(v).slice(0, 80);
        if (!e.examples.includes(s)) e.examples.push(s);
      }
    }
  }
}
