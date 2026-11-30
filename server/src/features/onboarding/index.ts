/**
 * Data onboarding (F9): bring a file of process-creation events (EVTX or JSONL) from a new source into the service, see what
 * maps to the CONTRACT schema and what does not, keep the accepted events as a NAMED SOURCE with provenance, summarise what is
 * normal in each source, and turn STIX 2.1 and MISP threat intel into the input of the engine's intel step.
 *
 * What this feature is not, said where it matters:
 *  - Imported events are not sensor events. They are stored in this feature's own table (onboarding_event), never in the core's
 *    `events` table, so they never enter analysis, never count toward shadow sources or canary exposure (the core counts
 *    only `events` rows sent by an active sensor key), and no sensor key is created for them.
 *  - The engine reads Sysmon event ID 1 only. EVTX and JSONL records of any other type are counted and shown, not analysed.
 *  - A baseline mark is a recorded intent that a second person confirms. It does not change the engine's measurement corpus.
 *  - Threat-intel input is parsed as data and never executed; the engine's intel step runs through POST /v1/intel/run.
 * The mapping to OCSF Process Activity (1007) attribute paths is a table, checked against OCSF schema 1.10.0 on 2026-11-30
 * (map.ts OCSF_CHECKED and fixtures/ocsf-1007-paths.json, which a test keeps in step). The engine is not OCSF-native and the service does not emit OCSF.
 *
 * Uploads: a chunk is raw bytes (application/octet-stream, up to MITHRIDATE_F_ONBOARDING_CHUNK_MAX_BYTES) or, for old clients,
 * base64 in JSON. The ledger holds one entry for the start and one for the end of an import (with its total bytes, chunk count and
 * sha256), never one per chunk; per-chunk progress is in `onboarding_chunk`. Entries `onboarding.chunk_received` written by earlier
 * versions stay in the ledger and verify as before.
 */
import { createHash, randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ServiceError, defineFeature, type FeatureContext, type Principal } from "../runtime.ts";
import { IntelRefusal, fromMisp, fromStix, toReportText } from "./intel.ts";
import { CONTRACT_FIELDS, OCSF_CHECKED, OCSF_CONSTANTS, OCSF_OF, OCSF_TABLE, SET_BY_IMPORT, Tally } from "./map.ts";
import { ParseStop, parseJsonl } from "./parse.ts";
import { JobError, runJob } from "./run.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const DATA_LIB = path.join(ROOT, "data", "lib");
const DATA = path.join(ROOT, "data");
const SCRIPT = path.join(path.dirname(fileURLToPath(import.meta.url)), "evtx_extract.py");
const SOURCE_RX = /^[a-z0-9][a-z0-9._-]{1,47}$/;
const ID_RX = /^imp_[0-9a-f]{12}$/;
const INTEL_ID_RX = /^ob-[0-9a-f]{12}$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;
const CHUNK_MAX = 786_432; // the base64 JSON form: decoded bytes, as before
const CHUNK_NOTE = "A staged upload chunk. The import's own ledger entries carry its total bytes, chunk count and sha256.";
const OCSF_NOTE = `OCSF Process Activity (1007) attribute paths, checked against OCSF schema ${OCSF_CHECKED.schema_version} on ${OCSF_CHECKED.checked_on}.`;
/** The part of the intelimport API this feature uses (see features/intelimport: `api()`). Declared here: a feature imports only the runtime. */
interface IntelRunApi { run(principal: Principal, body: unknown): { id: string; done: Promise<{ id: string; report_url: string; tdos: number; covered: number; brittle: number; gaps: number; rules_bred: number }> } }
const STALE_UPLOAD_MS = 60 * 60_000;
const SCOPE = "The engine reads Sysmon process creation (event ID 1) only. Security 4688 is mapped when it carries the command line; every other event type is counted and shown as not process creation, not analysed.";
const NOT_SENSOR = "Imported events are not sensor events: they are never analysed as live telemetry and never count as canary or shadow evidence.";
const BASELINE_NOTE = "A confirmed baseline is a recorded intent. The engine's measurement corpus is not changed by it.";

const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
const nowIso = () => new Date().toISOString();
/** sha256 of a file on disk, read in 1 MiB steps; null when it is not there. */
const fileSha = (file: string): string | null => {
  try {
    const h = createHash("sha256"), fd = fs.openSync(file, "r"), buf = Buffer.allocUnsafe(1 << 20);
    try { for (;;) { const n = fs.readSync(fd, buf, 0, buf.length, null); if (!n) break; h.update(buf.subarray(0, n)); } } finally { fs.closeSync(fd); }
    return h.digest("hex");
  } catch { return null; }
};
const whoOf = (p: Principal) => p.person ?? p.ref;

interface ImportRow {
  id: string; source: string; filename: string; kind: string; declared_size: number; received_bytes: number; next_chunk: number; sha256: string | null; status: string;
  counts: string | null; mapping: string | null; unmapped: string | null; created_by: string; credential: string; created_at: string; finished_at: string | null; error: string | null;
}
interface SourceRow {
  name: string; created_by: string; created_at: string; baseline_state: string; baseline_marked_by: string | null; baseline_marked_at: string | null;
  baseline_confirmed_by: string | null; baseline_confirmed_at: string | null; baseline_note: string | null; baseline_snapshot: string | null;
}

const countItem = (k: string, v: string) => ({ type: "object", additionalProperties: false, required: [k, v], properties: { [k]: { type: "string" }, [v]: { type: "integer" } } }) as const;
const importSchema = {
  type: "object", additionalProperties: false,
  required: ["id", "source", "filename", "kind", "status", "size", "received_bytes", "sha256", "imported_by", "credential", "created_at", "finished_at", "error", "counts", "mapping", "unmapped", "rejects", "sensor_evidence", "scope"],
  properties: {
    id: { type: "string" }, source: { type: "string" }, filename: { type: "string" }, kind: { type: "string", enum: ["jsonl", "evtx"] },
    status: { type: "string", enum: ["uploading", "parsing", "committed", "rejected", "failed", "abandoned"] },
    size: { type: "integer" }, received_bytes: { type: "integer" }, sha256: { type: ["string", "null"], description: "sha256 of the uploaded file, computed by the service." },
    imported_by: { type: "string" }, credential: { type: "string" }, created_at: { type: "string" }, finished_at: { type: ["string", "null"] }, error: { type: ["string", "null"] },
    counts: {
      type: ["object", "null"], additionalProperties: false, required: ["total", "mapped", "rejected", "not_process_creation", "by_event_id", "reject_reasons", "overflow_fields", "read_error"],
      properties: {
        total: { type: "integer", description: "Records read." }, mapped: { type: "integer" }, rejected: { type: "integer" }, not_process_creation: { type: "integer", description: "Counted, not analysed." },
        by_event_id: { type: "array", items: countItem("event_id", "count") }, reject_reasons: { type: "array", items: countItem("reason", "count") },
        overflow_fields: { type: "integer", description: "Unmapped field names beyond the tracked limit." }, read_error: { type: ["string", "null"], description: "An EVTX file that ended in a damaged chunk: what was read before it stands." },
      },
    },
    mapping: {
      type: ["array", "null"],
      items: { type: "object", additionalProperties: false, required: ["from", "to", "transform", "ocsf", "count"], properties: { from: { type: "string" }, to: { type: "string" }, transform: { type: ["string", "null"] }, ocsf: { type: ["string", "null"], description: `The OCSF Process Activity (1007) attribute path for this CONTRACT field. ${OCSF_NOTE}` }, count: { type: "integer" } } },
    },
    unmapped: {
      type: ["array", "null"],
      items: { type: "object", additionalProperties: false, required: ["field", "count", "examples", "note"], properties: { field: { type: "string" }, count: { type: "integer" }, examples: { type: "array", items: { type: "string" } }, note: { type: ["string", "null"] } } },
    },
    rejects: { type: "array", description: "The first 20 rejected records.", items: { type: "object", additionalProperties: false, required: ["line", "reason"], properties: { line: { type: "integer" }, reason: { type: "string" } } } },
    sensor_evidence: { type: "boolean", description: "Always false: imported events are not sensor evidence." },
    scope: { type: "string" },
  },
} as const;
const snapshotItem = { type: "object", additionalProperties: false, required: ["import_id", "sha256", "events"], properties: { import_id: { type: "string" }, sha256: { type: "string" }, events: { type: "integer" } } } as const;
const topItem = { type: "object", additionalProperties: false, required: ["value", "count"], properties: { value: { type: "string" }, count: { type: "integer" } } } as const;
const baselineSchema = {
  type: "object", additionalProperties: false, required: ["state", "marked_by", "marked_at", "confirmed_by", "confirmed_at", "note", "snapshot", "applied_to_engine", "explanation"],
  properties: {
    state: { type: "string", enum: ["none", "pending", "confirmed"] }, marked_by: { type: ["string", "null"] }, marked_at: { type: ["string", "null"] },
    confirmed_by: { type: ["string", "null"] }, confirmed_at: { type: ["string", "null"] }, note: { type: ["string", "null"] },
    snapshot: { type: ["array", "null"], items: snapshotItem }, applied_to_engine: { type: "boolean" }, explanation: { type: "string" },
  },
} as const;
const sourceListItem = {
  type: "object", additionalProperties: false, required: ["name", "events", "imports", "first_import_at", "last_import_at", "created_by", "baseline_state", "sensor_evidence"],
  properties: { name: { type: "string" }, events: { type: "integer" }, imports: { type: "integer" }, first_import_at: { type: ["string", "null"] }, last_import_at: { type: ["string", "null"] }, created_by: { type: "string" }, baseline_state: { type: "string", enum: ["none", "pending", "confirmed"] }, sensor_evidence: { type: "boolean" } },
} as const;
const nameParam = { type: "object", additionalProperties: false, required: ["name"], properties: { name: { type: "string", maxLength: 48 } } } as const;
const idParam = { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", maxLength: 40 } } } as const;

export default defineFeature({
  name: "onboarding",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    // `onboarding.chunk_received` is no longer written. It stays declared because ledgers made by earlier versions hold it.
    "onboarding.import_started", "onboarding.parse_started", "onboarding.chunk_received", "onboarding.import_committed", "onboarding.import_failed", "onboarding.import_abandoned",
    "onboarding.baseline_marked", "onboarding.baseline_confirmed", "onboarding.baseline_withdrawn", "onboarding.intel_converted",
  ],
  securityKinds: ["onboarding.baseline_marked", "onboarding.baseline_confirmed", "onboarding.baseline_withdrawn"],
  migrations: "migrations",
  config: {
    maxUploadBytes: { type: "int", default: 100 * 1024 * 1024, min: 1024, max: 500 * 1024 * 1024 },
    chunkMaxBytes: { type: "int", default: 8_388_608, min: 1024, max: 16_777_216 },
    maxEvents: { type: "int", default: 250_000, min: 1, max: 5_000_000 },
    maxLineBytes: { type: "int", default: 262_144, min: 1024, max: 4_194_304 },
    evtxTimeoutMs: { type: "int", default: 300_000, min: 1000, max: 900_000 },
    openUploadsPerPerson: { type: "int", default: 3, min: 1, max: 50 },
  },
  routePrefixes: ["/v1/onboarding"],
  register(ctx) {
    const uploads = ctx.coreConfig.dbPath === ":memory:" ? path.join(os.tmpdir(), `mithridate-onboarding-${process.pid}`) : path.join(path.dirname(ctx.coreConfig.dbPath), "onboarding-uploads");
    const partFile = (id: string) => path.join(uploads, `${id}.part`);
    // The public sandbox caps one upload lower than the feature's own limit (Config.uploadMaxBytes).
    const maxUpload = Math.min(ctx.cfg.maxUploadBytes, ctx.coreConfig.sandbox ? ctx.coreConfig.uploadMaxBytes ?? Infinity : Infinity);
    const chunkMax = ctx.coreConfig.sandbox ? Math.min(ctx.cfg.chunkMaxBytes, 1_048_576) : ctx.cfg.chunkMaxBytes;
    /** The EVTX reader is `uv run python` with the data/ environment. Absent `uv` or that environment: not available. Checked only in the sandbox, where an unreadable log must say so plainly. */
    const evtxParserPresent = (): boolean => {
      const dirs = (process.env.PATH ?? "").split(path.delimiter).filter(Boolean);
      return dirs.some((d) => fs.existsSync(path.join(d, "uv"))) && fs.existsSync(path.join(DATA, ".venv"));
    };
    const active = new Set<string>();
    const activeRuns = new Set<string>();
    const maxField = ctx.coreConfig.maxFieldChars;
    const J = <T>(s: string | null): T | null => { if (!s) return null; try { return JSON.parse(s) as T; } catch { return null; } };

    const getImport = (tenant: string, id: string): ImportRow => {
      const r = ctx.db.prepare("SELECT * FROM onboarding_import WHERE tenant_id=? AND id=?").get(tenant, id) as ImportRow | undefined;
      if (!r) throw new ServiceError(404, "not_found", "No such import.");
      return r;
    };
    const getSource = (tenant: string, name: string): SourceRow => {
      const r = ctx.db.prepare("SELECT * FROM onboarding_source WHERE tenant_id=? AND name=?").get(tenant, name) as SourceRow | undefined;
      if (!r) throw new ServiceError(404, "not_found", `No source called ${JSON.stringify(name.slice(0, 48))}.`);
      return r;
    };
    const importView = (tenant: string, r: ImportRow) => {
      const c = J<{ total: number; mapped: number; rejected: number; not_process_creation: number; by_event_id: unknown[]; reject_reasons: unknown[]; overflow_fields: number; read_error: string | null }>(r.counts);
      const rejects = ctx.db.prepare("SELECT line, reason FROM onboarding_reject WHERE tenant_id=? AND import_id=? ORDER BY line LIMIT 20").all(tenant, r.id) as { line: number; reason: string }[];
      return {
        id: r.id, source: r.source, filename: r.filename, kind: r.kind, status: r.status, size: r.declared_size, received_bytes: r.received_bytes, sha256: r.sha256,
        imported_by: r.created_by, credential: r.credential, created_at: r.created_at, finished_at: r.finished_at, error: r.error,
        counts: c, mapping: J(r.mapping), unmapped: J(r.unmapped), rejects, sensor_evidence: false, scope: SCOPE,
      };
    };
    const sourceCounts = (tenant: string, name: string) => ctx.db.prepare(
      "SELECT (SELECT COUNT(*) FROM onboarding_event WHERE tenant_id=? AND source=?) events, (SELECT COUNT(*) FROM onboarding_import WHERE tenant_id=? AND source=? AND status='committed') imports, (SELECT MIN(finished_at) FROM onboarding_import WHERE tenant_id=? AND source=? AND status='committed') first_at, (SELECT MAX(finished_at) FROM onboarding_import WHERE tenant_id=? AND source=? AND status='committed') last_at",
    ).get(tenant, name, tenant, name, tenant, name, tenant, name) as { events: number; imports: number; first_at: string | null; last_at: string | null };
    const snapshotOf = (tenant: string, name: string) => (ctx.db.prepare(
      "SELECT i.id import_id, i.sha256 sha256, (SELECT COUNT(*) FROM onboarding_event e WHERE e.tenant_id=i.tenant_id AND e.import_id=i.id) events FROM onboarding_import i WHERE i.tenant_id=? AND i.source=? AND i.status='committed' ORDER BY i.finished_at, i.id",
    ).all(tenant, name) as { import_id: string; sha256: string; events: number }[]);
    const baselineView = (s: SourceRow) => ({
      state: s.baseline_state, marked_by: s.baseline_marked_by, marked_at: s.baseline_marked_at, confirmed_by: s.baseline_confirmed_by, confirmed_at: s.baseline_confirmed_at,
      note: s.baseline_note, snapshot: J<unknown[]>(s.baseline_snapshot), applied_to_engine: false, explanation: BASELINE_NOTE,
    });
    const top = (tenant: string, name: string, path_: string, limit = 10) => (ctx.db.prepare(
      `SELECT lower(json_extract(json, '${path_}')) value, COUNT(*) count FROM onboarding_event WHERE tenant_id=? AND source=? AND json_extract(json, '${path_}') IS NOT NULL GROUP BY value ORDER BY count DESC, value LIMIT ?`,
    ).all(tenant, name, limit) as { value: string; count: number }[]);

    // ---- housekeeping: an upload nobody finished, an import that was parsing when the process died ----
    const reconcile = () => {
      const tenantRows = ctx.db.prepare("SELECT tenant_id, id, status, created_at FROM onboarding_import WHERE status IN ('uploading','parsing')").all() as { tenant_id: string; id: string; status: string; created_at: string }[];
      for (const r of tenantRows) {
        const stale = r.status === "uploading" && Date.parse(r.created_at) < Date.now() - STALE_UPLOAD_MS;
        const dead = r.status === "parsing" && !active.has(r.id);
        if (!stale && !dead) continue;
        const total = fileSha(partFile(r.id));
        const row = ctx.db.prepare("SELECT declared_size, received_bytes, next_chunk FROM onboarding_import WHERE tenant_id=? AND id=?").get(r.tenant_id, r.id) as { declared_size: number; received_bytes: number; next_chunk: number };
        ctx.store.tx(() => {
          ctx.db.prepare("DELETE FROM onboarding_event WHERE tenant_id=? AND import_id=?").run(r.tenant_id, r.id);
          ctx.db.prepare("UPDATE onboarding_import SET status=?, finished_at=?, error=? WHERE tenant_id=? AND id=?").run(dead ? "failed" : "abandoned", nowIso(), dead ? "The service stopped while this file was being read. Nothing from it was kept." : "The upload was not finished within an hour and was discarded.", r.tenant_id, r.id);
          ctx.record("onboarding", dead ? "onboarding.import_failed" : "onboarding.import_abandoned", r.id, { reason: dead ? "interrupted" : "stale_upload", bytes: row.received_bytes, chunks: row.next_chunk, declared_size: row.declared_size, sha256: total });
        });
        try { fs.rmSync(partFile(r.id), { force: true }); } catch { /* already gone */ }
      }
      // An intel run that was started here and whose process stopped before it ended.
      const runs = ctx.db.prepare("SELECT tenant_id, id FROM onboarding_intel WHERE run_state='running'").all() as { tenant_id: string; id: string }[];
      for (const r of runs) {
        if (activeRuns.has(r.id)) continue;
        ctx.store.tx(() => { ctx.db.prepare("UPDATE onboarding_intel SET run_state='failed', run_error=?, run_finished_at=? WHERE tenant_id=? AND id=? AND run_state='running'").run(JSON.stringify({ code: "interrupted", message: "The service stopped before the run ended. Check Intel for a stored run with this id." }), nowIso(), r.tenant_id, r.id); });
      }
    };
    ctx.jobs.every("reconcile", 60, reconcile);

    // ---- schema and OCSF mapping table ----
    ctx.route({
      method: "GET", url: "/v1/onboarding/schema", role: "viewer",
      schema: {
        summary: "The CONTRACT event schema and the OCSF Process Activity mapping table",
        description: `Each CONTRACT field with an OCSF Process Activity (1007) attribute path. ${OCSF_NOTE} This is a mapping table only: the engine is not OCSF-native and the service does not emit OCSF.`,
        response: { 200: { type: "object", additionalProperties: false, required: ["scope", "ocsf", "fields", "set_by_import"], properties: {
          scope: { type: "string" },
          ocsf: { type: "object", additionalProperties: false, required: ["class_uid", "class_name", "category_uid", "activity_id", "activity_name", "schema_version", "checked_on"], properties: { class_uid: { type: "integer" }, class_name: { type: "string" }, category_uid: { type: "integer" }, activity_id: { type: "integer" }, activity_name: { type: "string" }, schema_version: { type: "string", description: "The OCSF schema release the attribute paths were checked against." }, checked_on: { type: "string", description: "The date they were checked." } } },
          fields: { type: "array", items: { type: "object", additionalProperties: false, required: ["field", "ocsf", "note"], properties: { field: { type: "string" }, ocsf: { type: ["string", "null"] }, note: { type: "string" } } } },
          set_by_import: { type: "array", items: { type: "string" }, description: "CONTRACT keys the import sets itself; a file cannot choose them." },
        } } },
      },
      handler: () => ({ scope: SCOPE, ocsf: OCSF_CONSTANTS, fields: OCSF_TABLE, set_by_import: [...SET_BY_IMPORT] }),
    });

    // ---- import: begin, chunks, finish ----
    ctx.route({
      method: "POST", url: "/v1/onboarding/imports", role: "analyst",
      schema: {
        summary: "Begin an import of an EVTX or JSONL file (analyst)",
        description: "Declares the file; the bytes follow as chunks (PUT .../chunks/:n, in order from 0, raw bytes up to `chunk_bytes_max` each) and POST .../finish parses them. The declared size is capped (MITHRIDATE_F_ONBOARDING_MAX_UPLOAD_BYTES) and the service refuses bytes beyond it. The file is stored on disk while it uploads and read as a stream. The ledger records the start and the end of the import, not each chunk. Imported events are not sensor events.",
        body: { type: "object", additionalProperties: false, required: ["source", "filename", "kind", "size"], properties: {
          source: { type: "string", pattern: "^[a-z0-9][a-z0-9._-]{1,47}$", description: "The source name: lower case letters, digits, dot, dash, underscore." },
          filename: { type: "string", minLength: 1, maxLength: 200 }, kind: { type: "string", enum: ["jsonl", "evtx"] }, size: { type: "integer", minimum: 1 },
        } },
        response: { 201: { type: "object", additionalProperties: false, required: ["id", "status", "next_chunk", "chunk_bytes_max", "chunk_bytes_max_base64", "max_bytes"], properties: { id: { type: "string" }, status: { type: "string" }, next_chunk: { type: "integer" }, chunk_bytes_max: { type: "integer", description: "The most bytes one raw (application/octet-stream) chunk may hold." }, chunk_bytes_max_base64: { type: "integer", description: "The most decoded bytes one base64 JSON chunk may hold (the old form)." }, max_bytes: { type: "integer" } } } },
      },
      handler(req, reply) {
        const p = ctx.principal(req), tenant = ctx.tenant(req);
        const b = req.body as { source: string; filename: string; kind: "jsonl" | "evtx"; size: number };
        if (b.kind === "evtx" && ctx.coreConfig.sandbox && !evtxParserPresent()) throw new ServiceError(422, "not_available_in_sandbox", "Not imported. EVTX upload is not available in the public sandbox: it needs a Python parser that this sandbox does not carry. Import the events as JSONL instead.");
        if (b.size > maxUpload) throw new ServiceError(413, "too_large", `Not imported. The file is ${b.size} bytes; the limit is ${maxUpload}${ctx.coreConfig.sandbox ? " in the public sandbox" : " (MITHRIDATE_F_ONBOARDING_MAX_UPLOAD_BYTES)"}. Split it${ctx.coreConfig.sandbox ? "" : ", or ask an admin to raise the limit"}.`);
        const open = (ctx.db.prepare("SELECT COUNT(*) c FROM onboarding_import WHERE tenant_id=? AND created_by=? AND status IN ('uploading','parsing')").get(tenant, whoOf(p)) as { c: number }).c;
        if (open >= ctx.cfg.openUploadsPerPerson) throw new ServiceError(429, "busy", `Not started. You already have ${open} uploads open; finish or wait for them (an unfinished upload is discarded after an hour).`, 60);
        const id = `imp_${randomBytes(6).toString("hex")}`;
        fs.mkdirSync(uploads, { recursive: true });
        fs.writeFileSync(partFile(id), Buffer.alloc(0));
        try {
          ctx.store.tx(() => {
            ctx.db.prepare("INSERT INTO onboarding_import (tenant_id, id, source, filename, kind, declared_size, status, created_by, credential, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(tenant, id, b.source, b.filename.replace(/[\u0000-\u001f]/g, " "), b.kind, b.size, "uploading", whoOf(p), p.kind, nowIso());
            ctx.record(p, "onboarding.import_started", id, { source: b.source, kind: b.kind, size: b.size, filename: b.filename.replace(/[\u0000-\u001f]/g, " ").slice(0, 200) });
          });
        } catch (e) { fs.rmSync(partFile(id), { force: true }); throw e; }
        reply.status(201);
        return { id, status: "uploading", next_chunk: 0, chunk_bytes_max: chunkMax, chunk_bytes_max_base64: CHUNK_MAX, max_bytes: maxUpload };
      },
    });

    const chunkParams = { type: "object", additionalProperties: false, required: ["id", "n"], properties: { id: { type: "string", maxLength: 40 }, n: { type: "integer", minimum: 0 } } } as const;
    ctx.route({
      method: "PUT", url: "/v1/onboarding/imports/:id/chunks/:n", role: "analyst",
      // Raw bytes need a body limit of their own: the larger of one raw chunk and the core's JSON limit (the base64 form).
      rawBody: true, bodyLimit: Math.max(chunkMax, ctx.coreConfig.bodyLimit),
      noLedger: CHUNK_NOTE,
      schema: {
        summary: "Upload one chunk of a declared import (analyst, the importer)",
        description: `Send the chunk as raw bytes with Content-Type: application/octet-stream, 1 to \`chunk_bytes_max\` bytes (MITHRIDATE_F_ONBOARDING_CHUNK_MAX_BYTES, default 8,388,608). Old clients may send JSON \`{"data": "<base64>"}\` instead, at most 786,432 decoded bytes. Chunks arrive in order from 0; a chunk that would take the file past its declared size is refused with 413 and nothing is stored. Progress is kept per chunk (number, bytes, sha256, time); the ledger gets no entry per chunk. The import's end entry carries the total bytes, the chunk count and the sha256 of the whole file.`,
        params: chunkParams,
        body: { content: { "application/json": { schema: { type: "object", additionalProperties: false, required: ["data"], properties: { data: { type: "string", maxLength: 1_048_000 } } } } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["id", "received_bytes", "next_chunk"], properties: { id: { type: "string" }, received_bytes: { type: "integer" }, next_chunk: { type: "integer" } } } },
      },
      handler(req) {
        const p = ctx.principal(req), tenant = ctx.tenant(req);
        const { id, n } = req.params as { id: string; n: number };
        if (!ID_RX.test(id)) throw new ServiceError(404, "not_found", "No such import.");
        const r = getImport(tenant, id);
        if (r.created_by !== whoOf(p) && p.role !== "admin") throw new ServiceError(403, "forbidden", "Not accepted. This upload belongs to another person.");
        if (r.status !== "uploading") throw new ServiceError(409, "not_uploading", `Not accepted. This import is ${r.status}, not waiting for bytes.`);
        if (n !== r.next_chunk) throw new ServiceError(409, "chunk_out_of_order", `Not accepted. The next chunk is number ${r.next_chunk}; this was number ${n}.`);
        let bytes: Buffer;
        if (Buffer.isBuffer(req.body)) {
          bytes = req.body;
          if (bytes.length > chunkMax) throw new ServiceError(413, "too_large", `Not accepted. A chunk holds at most ${chunkMax} bytes; this held ${bytes.length}. Nothing was stored.`);
          if (bytes.length === 0) throw new ServiceError(400, "rejected", `Not accepted. A chunk holds 1 to ${chunkMax} bytes; this held 0.`);
        } else {
          const data = (req.body as { data?: string } | undefined)?.data;
          if (typeof data !== "string") throw new ServiceError(400, "rejected", "Not accepted. Send the chunk as raw bytes (application/octet-stream) or as JSON with a base64 `data` field.");
          if (!B64.test(data)) throw new ServiceError(400, "rejected", "Not accepted. The chunk is not valid base64.");
          bytes = Buffer.from(data, "base64");
          if (bytes.length === 0 || bytes.length > CHUNK_MAX) throw new ServiceError(400, "rejected", `Not accepted. A chunk holds 1 to ${CHUNK_MAX} bytes; this held ${bytes.length}.`);
        }
        if (r.received_bytes + bytes.length > r.declared_size) throw new ServiceError(413, "too_large", `Not accepted. The chunk would take the file to ${r.received_bytes + bytes.length} bytes, past the ${r.declared_size} declared. Nothing was stored.`);
        fs.appendFileSync(partFile(id), bytes);
        const received = r.received_bytes + bytes.length;
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE onboarding_import SET received_bytes=?, next_chunk=? WHERE tenant_id=? AND id=?").run(received, n + 1, tenant, id);
          ctx.db.prepare("INSERT OR REPLACE INTO onboarding_chunk (tenant_id, import_id, n, bytes, sha256, received_at) VALUES (?,?,?,?,?,?)").run(tenant, id, n, bytes.length, sha256(bytes), nowIso());
        });
        return { id, received_bytes: received, next_chunk: n + 1 };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/onboarding/imports/:id/finish", role: "analyst",
      schema: {
        summary: "Parse an uploaded file and store its process-creation events as a named source (analyst, the importer)",
        description: "Checks the byte count and the file type, computes the sha256, parses (EVTX in a sandboxed Python job through the existing data/lib parser; JSONL as a stream), maps and validates every record against the CONTRACT schema, and stores the accepted events with their provenance (import id, file sha256, the importing person). A file with no mappable process-creation event is kept as `rejected` with its mapping view and stores nothing. Importing into a source whose baseline was marked or confirmed resets that mark: the evidence changed.",
        params: idParam,
        response: { 201: importSchema },
      },
      async handler(req, reply) {
        const p = ctx.principal(req), tenant = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        if (!ID_RX.test(id)) throw new ServiceError(404, "not_found", "No such import.");
        const r = getImport(tenant, id);
        if (r.created_by !== whoOf(p) && p.role !== "admin") throw new ServiceError(403, "forbidden", "Not finished. This upload belongs to another person.");
        if (r.status !== "uploading") throw new ServiceError(409, "not_uploading", `Not finished. This import is ${r.status}.`);
        if (active.size >= 2) throw new ServiceError(429, "busy", "Not finished. Two files are being read; try again in a little while.", 30);
        const file = partFile(id);
        const abort = (code: string, status: number, message: string, status2 = "failed", knownSha: string | null = null): never => {
          // The end entry carries what arrived: total bytes, chunk count and the sha256 of the whole file as stored.
          const total = knownSha ?? fileSha(file);
          ctx.store.tx(() => {
            ctx.db.prepare("UPDATE onboarding_import SET status=?, finished_at=?, error=? WHERE tenant_id=? AND id=?").run(status2, nowIso(), message, tenant, id);
            ctx.record(p, "onboarding.import_failed", id, { source: r.source, reason: code, bytes: r.received_bytes, chunks: r.next_chunk, declared_size: r.declared_size, sha256: total });
          });
          try { fs.rmSync(file, { force: true }); } catch { /* gone */ }
          throw new ServiceError(status, code, message);
        };
        let size = -1;
        try { size = fs.statSync(file).size; } catch { size = -1; }
        if (r.received_bytes !== r.declared_size || size !== r.declared_size) return abort("size_mismatch", 422, `Not imported. ${r.received_bytes} of the ${r.declared_size} declared bytes arrived (${size < 0 ? "the stored file is missing" : `${size} on disk`}). Upload the file again.`);
        const head = Buffer.alloc(8);
        const fd = fs.openSync(file, "r");
        try { fs.readSync(fd, head, 0, 8, 0); } finally { fs.closeSync(fd); }
        const isEvtx = head.toString("latin1", 0, 7) === "ElfFile";
        if (r.kind === "evtx" && !isEvtx) return abort("wrong_type", 422, "Not imported. The file is not an EVTX log (it does not start with the ElfFile header). Choose JSONL if it is JSON lines.");
        if (r.kind === "jsonl" && (isEvtx || head.includes(0))) return abort("wrong_type", 422, isEvtx ? "Not imported. This is an EVTX log, not JSON lines. Choose EVTX." : "Not imported. The file holds binary data, not JSON lines.");

        // sha256, streamed.
        const h = createHash("sha256");
        for await (const c of fs.createReadStream(file) as AsyncIterable<Buffer>) h.update(c);
        const digest = h.digest("hex");
        const dup = ctx.db.prepare("SELECT id FROM onboarding_import WHERE tenant_id=? AND source=? AND sha256=? AND status='committed'").get(tenant, r.source, digest) as { id: string } | undefined;
        if (dup) return abort("already_imported", 409, `Not imported. This exact file (sha256 ${digest.slice(0, 16)}) is already in source ${r.source} as ${dup.id}.`, "rejected", digest);
        ctx.store.tx(() => { ctx.db.prepare("UPDATE onboarding_import SET status='parsing', sha256=? WHERE tenant_id=? AND id=?").run(digest, tenant, id); ctx.record(p, "onboarding.parse_started", id, { phase: "parsing", sha256: digest }); });

        active.add(id);
        const work = fs.mkdtempSync(path.join(os.tmpdir(), "mith-onboard-"));
        const tally = new Tally();
        let readError: string | null = null;
        let evtxOther: Record<string, number> = {};
        let evtxTotal = 0;
        let failure: { code: string; status: number; message: string } | null = null;
        try {
          let source = file;
          if (r.kind === "evtx") {
            const out = path.join(work, "records.jsonl");
            const res = await runJob("uv", ["run", "--offline", "python", "-I", SCRIPT, DATA_LIB, file, out], { cwd: DATA, timeoutMs: ctx.cfg.evtxTimeoutMs, env: { UV_OFFLINE: "1" }, actor: whoOf(p), tenant: ctx.tenantId })
              .catch((e) => {
                if (e instanceof JobError && e.kind === "busy") throw new ServiceError(429, "busy", `Not imported. ${e.message[0]!.toUpperCase()}${e.message.slice(1)}. Try again in a little while.`, 30);
                if (e instanceof JobError) throw new ServiceError(e.kind === "timeout" ? 504 : 503, e.kind === "timeout" ? "evtx_timeout" : "evtx_unavailable", `Not imported. ${e.message}. An operator checks that uv and the data/ environment are installed.`);
                throw e;
              });
            if (res.code !== 0) throw new ServiceError(422, "evtx_unreadable", `Not imported. The EVTX reader exited ${res.code}: ${res.stderr.trim().split("\n").pop()?.slice(0, 200) ?? ""}. The file may be damaged.`);
            const sum = JSON.parse(res.stdout.trim().split("\n").pop() ?? "{}") as { total?: number; other?: Record<string, number>; error?: string | null };
            evtxOther = sum.other ?? {}; evtxTotal = sum.total ?? 0; readError = sum.error ?? null;
            source = out;
          }
          await parseJsonl(source, {
            source: r.source, importId: id, maxLine: ctx.cfg.maxLineBytes, maxEvents: ctx.coreConfig.sandbox ? Math.min(ctx.cfg.maxEvents, 20_000) : ctx.cfg.maxEvents, maxField, tally,
            onBatch: (batch) => ctx.store.tx(() => {
              const ins = ctx.db.prepare("INSERT INTO onboarding_event (tenant_id, import_id, seq, source, id, json) VALUES (?,?,?,?,?,?)");
              for (const e of batch) ins.run(tenant, id, e.seq, r.source, e.id, e.json);
            }),
          });
        } catch (e) {
          if (e instanceof ParseStop) failure = { code: "too_many_events", status: 413, message: `Not imported. ${e.message}` };
          else if (e instanceof ServiceError) failure = { code: e.code, status: e.status, message: e.message };
          else { ctx.log.error({ feature: "onboarding", err: String((e as Error).message).slice(0, 200) }, "import failed"); failure = { code: "import_failed", status: 500, message: "Not imported. The file could not be read. Nothing from it was kept." }; }
        } finally {
          active.delete(id);
          fs.rmSync(work, { recursive: true, force: true });
        }
        if (failure) {
          ctx.store.tx(() => { ctx.db.prepare("DELETE FROM onboarding_event WHERE tenant_id=? AND import_id=?").run(tenant, id); });
          return abort(failure.code, failure.status, failure.message, "failed", digest);
        }

        // EVTX records of other types were counted by the reader; fold them in.
        for (const [k, v] of Object.entries(evtxOther)) { tally.total += v; tally.notProcess += v; tally.byEid.set(k, (tally.byEid.get(k) ?? 0) + v); }
        void evtxTotal;
        const counts = {
          total: tally.total, mapped: tally.mapped, rejected: tally.rejected, not_process_creation: tally.notProcess,
          by_event_id: [...tally.byEid].sort((a, b) => b[1] - a[1]).map(([event_id, count]) => ({ event_id, count })),
          reject_reasons: [...tally.rejectReasons].sort((a, b) => b[1] - a[1]).map(([reason, count]) => ({ reason, count })),
          overflow_fields: tally.overflowFields, read_error: readError,
        };
        const mapping = [...tally.pairs.values()].sort((a, b) => CONTRACT_FIELDS.indexOf(a.to as never) - CONTRACT_FIELDS.indexOf(b.to as never) || b.count - a.count)
          .map((m) => ({ from: m.from, to: m.to, transform: m.transform, ocsf: OCSF_OF.get(m.to) ?? null, count: m.count }));
        const unmapped = [...tally.unmapped].sort((a, b) => b[1].count - a[1].count).map(([field, v]) => ({
          field, count: v.count, examples: v.examples,
          note: (SET_BY_IMPORT as readonly string[]).includes(field) ? "Set by the import itself: the file's value is ignored." : null,
        }));
        const empty = tally.mapped === 0;
        const reason = empty ? "No process-creation record mapped, so nothing was stored. Read the rejects and the unmapped fields, fix the file, and import it again." : null;
        let baselineReset = false;
        ctx.store.tx(() => {
          const rej = ctx.db.prepare("INSERT OR IGNORE INTO onboarding_reject (tenant_id, import_id, line, reason, excerpt) VALUES (?,?,?,?,?)");
          for (const x of tally.rejects) rej.run(tenant, id, x.line, x.reason, x.excerpt);
          ctx.db.prepare("UPDATE onboarding_import SET status=?, counts=?, mapping=?, unmapped=?, finished_at=?, error=? WHERE tenant_id=? AND id=?")
            .run(empty ? "rejected" : "committed", JSON.stringify(counts), JSON.stringify(mapping), JSON.stringify(unmapped), nowIso(), reason, tenant, id);
          if (empty) {
            ctx.record(p, "onboarding.import_failed", id, { source: r.source, reason: "no_mapped_events", sha256: digest, bytes: r.declared_size, chunks: r.next_chunk, total: counts.total, rejected: counts.rejected, not_process_creation: counts.not_process_creation });
            return;
          }
          const s = ctx.db.prepare("SELECT baseline_state FROM onboarding_source WHERE tenant_id=? AND name=?").get(tenant, r.source) as { baseline_state: string } | undefined;
          if (!s) ctx.db.prepare("INSERT INTO onboarding_source (tenant_id, name, created_by, created_at) VALUES (?,?,?,?)").run(tenant, r.source, whoOf(p), nowIso());
          else if (s.baseline_state !== "none") {
            baselineReset = true;
            ctx.db.prepare("UPDATE onboarding_source SET baseline_state='none', baseline_marked_by=NULL, baseline_marked_at=NULL, baseline_confirmed_by=NULL, baseline_confirmed_at=NULL, baseline_note=NULL, baseline_snapshot=NULL WHERE tenant_id=? AND name=?").run(tenant, r.source);
          }
          ctx.record(p, "onboarding.import_committed", id, { source: r.source, kind: r.kind, sha256: digest, size: r.declared_size, bytes: r.declared_size, chunks: r.next_chunk, imported_by: whoOf(p), mapped: counts.mapped, rejected: counts.rejected, not_process_creation: counts.not_process_creation, baseline_reset: baselineReset });
        });
        try { fs.rmSync(file, { force: true }); } catch { /* gone */ }
        reply.status(201);
        return importView(tenant, getImport(tenant, id));
      },
    });

    ctx.route({
      method: "GET", url: "/v1/onboarding/imports", role: "viewer",
      schema: {
        summary: "Imports, newest first",
        querystring: { type: "object", additionalProperties: false, properties: { source: { type: "string", maxLength: 48 }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["imports"], properties: { imports: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "source", "filename", "kind", "status", "size", "sha256", "imported_by", "created_at", "mapped", "rejected", "not_process_creation"], properties: {
          id: { type: "string" }, source: { type: "string" }, filename: { type: "string" }, kind: { type: "string" }, status: { type: "string" }, size: { type: "integer" }, sha256: { type: ["string", "null"] }, imported_by: { type: "string" }, created_at: { type: "string" },
          mapped: { type: ["integer", "null"] }, rejected: { type: ["integer", "null"] }, not_process_creation: { type: ["integer", "null"] },
        } } } } } },
      },
      handler(req) {
        const q = req.query as { source?: string; limit?: number };
        const rows = (q.source
          ? ctx.db.prepare("SELECT * FROM onboarding_import WHERE tenant_id=? AND source=? ORDER BY created_at DESC, id LIMIT ?").all(ctx.tenant(req), q.source, q.limit ?? 50)
          : ctx.db.prepare("SELECT * FROM onboarding_import WHERE tenant_id=? ORDER BY created_at DESC, id LIMIT ?").all(ctx.tenant(req), q.limit ?? 50)) as unknown as ImportRow[];
        return { imports: rows.map((r) => { const c = J<{ mapped: number; rejected: number; not_process_creation: number }>(r.counts); return { id: r.id, source: r.source, filename: r.filename, kind: r.kind, status: r.status, size: r.declared_size, sha256: r.sha256, imported_by: r.created_by, created_at: r.created_at, mapped: c?.mapped ?? null, rejected: c?.rejected ?? null, not_process_creation: c?.not_process_creation ?? null }; }) };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/onboarding/imports/:id", role: "viewer",
      schema: { summary: "One import: counts, the mapping view (mapped fields with their OCSF path, unmapped fields with counts), and the first rejects", params: idParam, response: { 200: importSchema } },
      handler(req) {
        const id = (req.params as { id: string }).id;
        if (!ID_RX.test(id)) throw new ServiceError(404, "not_found", "No such import.");
        return importView(ctx.tenant(req), getImport(ctx.tenant(req), id));
      },
    });

    // ---- sources and baselines ----
    ctx.route({
      method: "GET", url: "/v1/onboarding/sources", role: "viewer",
      schema: { summary: "Named sources made by imports", description: NOT_SENSOR, response: { 200: { type: "object", additionalProperties: false, required: ["sources", "note"], properties: { sources: { type: "array", items: sourceListItem }, note: { type: "string" } } } } },
      handler(req) {
        const tenant = ctx.tenant(req);
        const rows = ctx.db.prepare("SELECT name, created_by, baseline_state FROM onboarding_source WHERE tenant_id=? ORDER BY name").all(tenant) as { name: string; created_by: string; baseline_state: string }[];
        return {
          note: NOT_SENSOR,
          sources: rows.map((s) => { const c = sourceCounts(tenant, s.name); return { name: s.name, events: c.events, imports: c.imports, first_import_at: c.first_at, last_import_at: c.last_at, created_by: s.created_by, baseline_state: s.baseline_state, sensor_evidence: false }; }),
        };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/onboarding/sources/:name", role: "viewer",
      schema: {
        summary: "One source: provenance of each import, and what normal looks like in it (top images, parents and users)",
        description: `${NOT_SENSOR} The summary counts the source's own events, lower-cased. ${BASELINE_NOTE}`,
        params: nameParam,
        response: { 200: { type: "object", additionalProperties: false, required: ["name", "created_by", "created_at", "events", "hosts", "first_utc", "last_utc", "distinct_images", "top_images", "top_parents", "top_users", "imports", "baseline", "sensor_evidence", "note"], properties: {
          name: { type: "string" }, created_by: { type: "string" }, created_at: { type: "string" }, events: { type: "integer" }, hosts: { type: "integer" },
          first_utc: { type: ["string", "null"] }, last_utc: { type: ["string", "null"] }, distinct_images: { type: "integer" },
          top_images: { type: "array", items: topItem }, top_parents: { type: "array", items: topItem }, top_users: { type: "array", items: topItem },
          imports: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "filename", "kind", "sha256", "imported_by", "credential", "finished_at", "mapped"], properties: { id: { type: "string" }, filename: { type: "string" }, kind: { type: "string" }, sha256: { type: ["string", "null"] }, imported_by: { type: "string" }, credential: { type: "string" }, finished_at: { type: ["string", "null"] }, mapped: { type: "integer" } } } },
          baseline: baselineSchema, sensor_evidence: { type: "boolean" }, note: { type: "string" },
        } } },
      },
      handler(req) {
        const tenant = ctx.tenant(req), name = (req.params as { name: string }).name;
        if (!SOURCE_RX.test(name)) throw new ServiceError(404, "not_found", "No such source.");
        const s = getSource(tenant, name);
        const c = sourceCounts(tenant, name);
        const agg = ctx.db.prepare("SELECT COUNT(DISTINCT lower(json_extract(json,'$.Computer'))) hosts, MIN(json_extract(json,'$.UtcTime')) first_utc, MAX(json_extract(json,'$.UtcTime')) last_utc, COUNT(DISTINCT lower(json_extract(json,'$.Image'))) images FROM onboarding_event WHERE tenant_id=? AND source=?").get(tenant, name) as { hosts: number; first_utc: string | null; last_utc: string | null; images: number };
        const imports = (ctx.db.prepare("SELECT * FROM onboarding_import WHERE tenant_id=? AND source=? AND status='committed' ORDER BY finished_at, id").all(tenant, name) as unknown as ImportRow[])
          .map((i) => ({ id: i.id, filename: i.filename, kind: i.kind, sha256: i.sha256, imported_by: i.created_by, credential: i.credential, finished_at: i.finished_at, mapped: J<{ mapped: number }>(i.counts)?.mapped ?? 0 }));
        return {
          name, created_by: s.created_by, created_at: s.created_at, events: c.events, hosts: agg.hosts, first_utc: agg.first_utc, last_utc: agg.last_utc, distinct_images: agg.images,
          top_images: top(tenant, name, "$.Image"), top_parents: top(tenant, name, "$.ParentImage"), top_users: top(tenant, name, "$.User"),
          imports, baseline: baselineView(s), sensor_evidence: false, note: NOT_SENSOR,
        };
      },
    });

    const needPerson = (p: Principal) => { if (!p.person) throw new ServiceError(403, "person_required", "Not done. A baseline needs a named person on both steps; this credential has none."); return p.person; };

    ctx.route({
      method: "POST", url: "/v1/onboarding/sources/:name/baseline", role: "approver",
      schema: {
        summary: "Mark a source as benign baseline material for future measurement (approver; a second person must confirm)",
        description: `Records the intent and snapshots the source's imports. It takes effect only after a different person confirms (POST .../baseline/confirm). ${BASELINE_NOTE}`,
        params: nameParam,
        body: { type: "object", additionalProperties: false, properties: { note: { type: "string", maxLength: 500 } } },
        response: { 201: baselineSchema },
      },
      handler(req, reply) {
        const p = ctx.principal(req), tenant = ctx.tenant(req), name = (req.params as { name: string }).name;
        const who = needPerson(p);
        if (!SOURCE_RX.test(name)) throw new ServiceError(404, "not_found", "No such source.");
        const s = getSource(tenant, name);
        if (s.baseline_state !== "none") throw new ServiceError(409, "baseline_exists", `Not marked. This source's baseline is already ${s.baseline_state}${s.baseline_state === "pending" ? ` (marked by ${s.baseline_marked_by}, waiting for a second person)` : ""}.`);
        const snap = snapshotOf(tenant, name);
        if (!snap.length || snap.every((x) => x.events === 0)) throw new ServiceError(409, "no_events", "Not marked. The source holds no events.");
        const note = (req.body as { note?: string } | undefined)?.note?.trim() || null;
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE onboarding_source SET baseline_state='pending', baseline_marked_by=?, baseline_marked_at=?, baseline_note=?, baseline_snapshot=? WHERE tenant_id=? AND name=?").run(who, nowIso(), note, JSON.stringify(snap), tenant, name);
          ctx.record(p, "onboarding.baseline_marked", name, { source: name, imports: snap, note, state: "pending" });
        });
        reply.status(201);
        return baselineView(getSource(tenant, name));
      },
    });

    ctx.route({
      method: "POST", url: "/v1/onboarding/sources/:name/baseline/confirm", role: "approver",
      schema: {
        summary: "Confirm another person's baseline mark (approver; not the person who marked it)",
        description: `Confirms only if the source still holds exactly the imports that were marked. Recorded in the ledger. ${BASELINE_NOTE}`,
        params: nameParam,
        response: { 200: baselineSchema },
      },
      handler(req) {
        const p = ctx.principal(req), tenant = ctx.tenant(req), name = (req.params as { name: string }).name;
        const who = needPerson(p);
        if (!SOURCE_RX.test(name)) throw new ServiceError(404, "not_found", "No such source.");
        const s = getSource(tenant, name);
        if (s.baseline_state !== "pending") throw new ServiceError(409, "nothing_to_confirm", `Not confirmed. The baseline is ${s.baseline_state}; there is no mark waiting for confirmation.`);
        if (s.baseline_marked_by === who) throw new ServiceError(403, "same_person", "Not confirmed. The person who marked a baseline cannot confirm it: a second person decides.");
        const now = JSON.stringify(snapshotOf(tenant, name));
        if (now !== s.baseline_snapshot) throw new ServiceError(409, "source_changed", "Not confirmed. The source's imports changed since it was marked. Withdraw the mark and mark it again.");
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE onboarding_source SET baseline_state='confirmed', baseline_confirmed_by=?, baseline_confirmed_at=? WHERE tenant_id=? AND name=?").run(who, nowIso(), tenant, name);
          ctx.record(p, "onboarding.baseline_confirmed", name, { source: name, marked_by: s.baseline_marked_by, imports: J(s.baseline_snapshot), applied_to_engine: false });
        });
        return baselineView(getSource(tenant, name));
      },
    });

    ctx.route({
      method: "POST", url: "/v1/onboarding/sources/:name/baseline/withdraw", role: "approver",
      schema: { summary: "Withdraw a pending or confirmed baseline mark (approver)", params: nameParam, response: { 200: baselineSchema } },
      handler(req) {
        const p = ctx.principal(req), tenant = ctx.tenant(req), name = (req.params as { name: string }).name;
        needPerson(p);
        if (!SOURCE_RX.test(name)) throw new ServiceError(404, "not_found", "No such source.");
        const s = getSource(tenant, name);
        if (s.baseline_state === "none") throw new ServiceError(409, "nothing_to_withdraw", "Not withdrawn. This source has no baseline mark.");
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE onboarding_source SET baseline_state='none', baseline_marked_by=NULL, baseline_marked_at=NULL, baseline_confirmed_by=NULL, baseline_confirmed_at=NULL, baseline_note=NULL, baseline_snapshot=NULL WHERE tenant_id=? AND name=?").run(tenant, name);
          ctx.record(p, "onboarding.baseline_withdrawn", name, { source: name, was: s.baseline_state, marked_by: s.baseline_marked_by, confirmed_by: s.baseline_confirmed_by });
        });
        return baselineView(getSource(tenant, name));
      },
    });

    ctx.route({
      method: "GET", url: "/v1/onboarding/baseline-intents", role: "viewer",
      schema: {
        summary: "Sources whose baseline mark a second person confirmed: the recorded intent for future measurement",
        description: BASELINE_NOTE,
        response: { 200: { type: "object", additionalProperties: false, required: ["applied_to_engine", "explanation", "intents"], properties: {
          applied_to_engine: { type: "boolean" }, explanation: { type: "string" },
          intents: { type: "array", items: { type: "object", additionalProperties: false, required: ["source", "events", "imports", "marked_by", "marked_at", "confirmed_by", "confirmed_at", "note"], properties: {
            source: { type: "string" }, events: { type: "integer" }, imports: { type: "array", items: snapshotItem }, marked_by: { type: "string" }, marked_at: { type: "string" }, confirmed_by: { type: "string" }, confirmed_at: { type: "string" }, note: { type: ["string", "null"] },
          } } },
        } } },
      },
      handler(req) {
        const tenant = ctx.tenant(req);
        const rows = ctx.db.prepare("SELECT * FROM onboarding_source WHERE tenant_id=? AND baseline_state='confirmed' ORDER BY baseline_confirmed_at, name").all(tenant) as unknown as SourceRow[];
        return {
          applied_to_engine: false, explanation: BASELINE_NOTE,
          intents: rows.map((s) => { const snap = J<{ import_id: string; sha256: string; events: number }[]>(s.baseline_snapshot) ?? []; return { source: s.name, events: snap.reduce((a, x) => a + x.events, 0), imports: snap, marked_by: s.baseline_marked_by ?? "", marked_at: s.baseline_marked_at ?? "", confirmed_by: s.baseline_confirmed_by ?? "", confirmed_at: s.baseline_confirmed_at ?? "", note: s.baseline_note }; }),
        };
      },
    });

    // ---- threat-intel input ----
    const intelItem = {
      type: "object", additionalProperties: false, required: ["id", "source", "format", "content_sha256", "input_id", "title", "observables", "techniques", "created_by", "created_at"],
      properties: { id: { type: "string" }, source: { type: "string" }, format: { type: "string", enum: ["stix", "misp"] }, content_sha256: { type: "string" }, input_id: { type: "string" }, title: { type: "string" }, observables: { type: "integer" }, techniques: { type: "array", items: { type: "string" } }, created_by: { type: "string" }, created_at: { type: "string" } },
    } as const;
    const convertBody = {
      type: "object", additionalProperties: false, required: ["source", "content"], properties: {
        source: { type: "string", pattern: "^[a-z0-9][a-z0-9._-]{1,47}$", description: "Where the input came from, as a name (a feed, a vendor, a ticket)." },
        format: { type: "string", enum: ["auto", "stix", "misp"], default: "auto" },
        content: { type: "string", minLength: 2, maxLength: 1_000_000, description: "The bundle or event, as JSON text." },
      },
    } as const;
    const convertedSchema = { type: "object", additionalProperties: false, required: ["id", "source", "format", "content_sha256", "input_id", "title", "techniques", "observables", "skipped", "run_request"], properties: {
      id: { type: "string" }, source: { type: "string" }, format: { type: "string", enum: ["stix", "misp"] }, content_sha256: { type: "string" }, input_id: { type: "string" }, title: { type: "string" }, techniques: { type: "array", items: { type: "string" } },
      observables: { type: "array", items: { type: "object", additionalProperties: false, required: ["command", "label", "techniques", "ref"], properties: { command: { type: "string" }, label: { type: "string" }, techniques: { type: "array", items: { type: "string" } }, ref: { type: "string" } } } },
      skipped: { type: "array", items: { type: "object", additionalProperties: false, required: ["ref", "reason"], properties: { ref: { type: "string" }, reason: { type: "string" } } } },
      run_request: { type: "object", additionalProperties: false, required: ["id", "url", "text"], properties: { id: { type: "string" }, url: { type: "string" }, text: { type: "string" } } },
    } } as const;
    type ConvertBody = { source: string; format?: "auto" | "stix" | "misp"; content: string };
    /** Reads the input as data and builds the run input. Writes nothing; refuses with the reason. */
    const convertInput = (b: ConvertBody) => {
      let doc: unknown;
      try { doc = JSON.parse(b.content); } catch (e) { throw new ServiceError(422, "unreadable", `Not converted. The content is not JSON: ${String((e as Error).message).slice(0, 120)}.`); }
      const o = doc && typeof doc === "object" && !Array.isArray(doc) ? (doc as Record<string, unknown>) : null;
      const fmt = b.format && b.format !== "auto" ? b.format : o?.["type"] === "bundle" ? "stix" : o && (o["Event"] || o["response"]) ? "misp" : null;
      if (!fmt) throw new ServiceError(422, "unknown_format", "Not converted. The content is neither a STIX 2.1 bundle (\"type\": \"bundle\") nor a MISP event (\"Event\").");
      const sha = sha256(b.content);
      let conv;
      try { conv = fmt === "stix" ? fromStix(doc) : fromMisp(doc); } catch (e) { if (e instanceof IntelRefusal) throw new ServiceError(422, "not_usable", `Not converted. ${e.message}`); throw e; }
      const id = `ob-${sha.slice(0, 12)}`;
      const url = `https://onboarding.invalid/${b.source}/${sha.slice(0, 12)}`;
      const text = toReportText(conv, { source: b.source, sha256: sha });
      const techniques = [...new Set(conv.observables.flatMap((x) => x.techniques))].sort();
      return { conv, sha, id, url, text, techniques };
    };
    type Converted = ReturnType<typeof convertInput>;
    /** Stores the converted input and its ledger entry in one transaction (the same two records for both routes). */
    const saveConverted = (p: Principal, tenant: string, b: ConvertBody, c: Converted, running: boolean) => {
      const { conv, sha, id, url, text, techniques } = c;
      ctx.store.tx(() => {
        // Insert, or refresh the converted fields of the same content; the run columns are kept.
        const at = nowIso();
        ctx.db.prepare("INSERT OR IGNORE INTO onboarding_intel (tenant_id, id, source, format, content_sha256, size, input_id, title, text, url, observables, skipped, techniques, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .run(tenant, id, b.source, conv.format, sha, Buffer.byteLength(b.content), conv.inputId, conv.title, text, url, conv.observables.length, JSON.stringify(conv.skipped.slice(0, 100)), JSON.stringify(techniques), whoOf(p), at);
        ctx.db.prepare("UPDATE onboarding_intel SET source=?, format=?, size=?, input_id=?, title=?, text=?, url=?, observables=?, skipped=?, techniques=?, created_by=?, created_at=? WHERE tenant_id=? AND id=?")
          .run(b.source, conv.format, Buffer.byteLength(b.content), conv.inputId, conv.title, text, url, conv.observables.length, JSON.stringify(conv.skipped.slice(0, 100)), JSON.stringify(techniques), whoOf(p), at, tenant, id);
        if (running) ctx.db.prepare("UPDATE onboarding_intel SET run_state='running', run_error=NULL, run_result=NULL, run_started_at=?, run_finished_at=NULL WHERE tenant_id=? AND id=?").run(nowIso(), tenant, id);
        ctx.record(p, "onboarding.intel_converted", id, { source: b.source, format: conv.format, content_sha256: sha, input_id: conv.inputId, observables: conv.observables.length, skipped: conv.skipped.length, techniques });
      });
      return { id, source: b.source, format: conv.format, content_sha256: sha, input_id: conv.inputId, title: conv.title, techniques, observables: conv.observables, skipped: conv.skipped.slice(0, 100), run_request: { id, url, text } };
    };
    ctx.route({
      method: "POST", url: "/v1/onboarding/intel", role: "analyst",
      schema: {
        summary: "Turn a STIX 2.1 bundle or a MISP event into the input of the engine's intel step (analyst)",
        description: "Reads indicator and attack-pattern objects (STIX) or process and command-line attributes (MISP) as data, and writes the report text the engine's intel step reads, with the source recorded in the text and the ledger. Nothing is executed or fetched. Input that does not parse, or holds no process or command-line observable, is refused with the reason. The answer carries `run_request`: post it to POST /v1/intel/run to run the engine step, or use POST /v1/onboarding/intel/run to convert and start the run in one call.",
        body: convertBody,
        response: { 201: convertedSchema },
      },
      handler(req, reply) {
        const b = req.body as ConvertBody;
        const out = saveConverted(ctx.principal(req), ctx.tenant(req), b, convertInput(b), false);
        reply.status(201);
        return out;
      },
    });

    const runView = (tenant: string, id: string) => {
      const r = ctx.db.prepare("SELECT id, run_state, run_error, run_result, run_started_at, run_finished_at FROM onboarding_intel WHERE tenant_id=? AND id=?").get(tenant, id) as { id: string; run_state: string | null; run_error: string | null; run_result: string | null; run_started_at: string | null; run_finished_at: string | null } | undefined;
      if (!r) throw new ServiceError(404, "not_found", "No such converted input.");
      return { id: r.id, run_id: r.id, state: r.run_state ?? "none", error: J<{ code: string; message: string }>(r.run_error), result: J<Record<string, unknown>>(r.run_result), started_at: r.run_started_at, finished_at: r.run_finished_at };
    };
    const runViewSchema = { type: "object", additionalProperties: false, required: ["id", "run_id", "state", "error", "result", "started_at", "finished_at"], properties: {
      id: { type: "string", description: "The converted input." }, run_id: { type: "string", description: "The intel run it started: read it with GET /v1/intel/runs/:id once the state is done." },
      state: { type: "string", enum: ["none", "running", "done", "failed"], description: "none: no run was started from this input here." },
      error: { type: ["object", "null"], additionalProperties: false, required: ["code", "message"], properties: { code: { type: "string" }, message: { type: "string" } } },
      result: { type: ["object", "null"], additionalProperties: false, required: ["id", "report_url", "tdos", "covered", "brittle", "gaps", "rules_bred"], properties: { id: { type: "string" }, report_url: { type: "string" }, tdos: { type: "integer" }, covered: { type: "integer" }, brittle: { type: "integer" }, gaps: { type: "integer" }, rules_bred: { type: "integer" } } },
      started_at: { type: ["string", "null"] }, finished_at: { type: ["string", "null"] },
    } } as const;
    ctx.route({
      method: "POST", url: "/v1/onboarding/intel/run", role: "analyst",
      schema: {
        summary: "Convert a STIX 2.1 bundle or a MISP event and start the engine's intel run in one call (analyst)",
        description: "Does what POST /v1/onboarding/intel and then POST /v1/intel/run do, with the same checks, refusals, ledger entries and job queue; the caller needs the role POST /v1/intel/run needs (analyst). The run is a job: this answers 202 at once with the run id and state `running`, and the run ends in seconds. Poll GET /v1/onboarding/intel/:id/run, then read the run with GET /v1/intel/runs/:id. A refusal from the conversion or from the run's start (for example 409 `run_exists` or 429 `busy`) is returned as it is, and nothing is stored. A failure while the job runs is shown by the poll.",
        body: convertBody,
        response: { 202: { type: "object", additionalProperties: false, required: ["id", "run_id", "status", "converted"], properties: { id: { type: "string" }, run_id: { type: "string" }, status: { type: "string", enum: ["running"] }, converted: convertedSchema } } },
      },
      handler(req, reply) {
        const p = ctx.principal(req), tenant = ctx.tenant(req);
        const b = req.body as ConvertBody;
        const intel = ctx.features.get<IntelRunApi>("intelimport");
        if (!intel) throw new ServiceError(503, "intel_run_unavailable", "Not started. The intel run feature (intelimport) is not active, so no run can start. An operator checks /v1/status. POST /v1/onboarding/intel still converts the input.");
        const c = convertInput(b);
        // The run's own checks come first: a refusal here (role, body, run_exists, busy) leaves nothing stored.
        const started = intel.run(p, { text: c.text, url: c.url, id: c.id });
        activeRuns.add(c.id);
        started.done.then(
          (res) => ctx.store.tx(() => { ctx.db.prepare("UPDATE onboarding_intel SET run_state='done', run_result=?, run_finished_at=? WHERE tenant_id=? AND id=?").run(JSON.stringify(res), nowIso(), tenant, c.id); }),
          (e) => ctx.store.tx(() => { ctx.db.prepare("UPDATE onboarding_intel SET run_state='failed', run_error=?, run_finished_at=? WHERE tenant_id=? AND id=?").run(JSON.stringify(e instanceof ServiceError ? { code: e.code, message: e.message } : { code: "run_failed", message: "Not run. The engine step failed. Logged by the service." }), nowIso(), tenant, c.id); }),
        ).catch((e) => ctx.log.error({ err: String((e as Error).message).slice(0, 200) }, "intel run bookkeeping failed")).finally(() => activeRuns.delete(c.id));
        const converted = saveConverted(p, tenant, b, c, true);
        reply.status(202);
        return { id: c.id, run_id: c.id, status: "running" as const, converted };
      },
    });
    ctx.route({
      method: "GET", url: "/v1/onboarding/intel/:id/run", role: "viewer",
      schema: { summary: "Where the intel run started from a converted input stands", params: idParam, response: { 200: runViewSchema } },
      handler(req) {
        const id = (req.params as { id: string }).id;
        if (!INTEL_ID_RX.test(id)) throw new ServiceError(404, "not_found", "No such converted input.");
        return runView(ctx.tenant(req), id);
      },
    });

    ctx.route({
      method: "GET", url: "/v1/onboarding/intel", role: "viewer",
      schema: { summary: "Threat-intel inputs converted so far", response: { 200: { type: "object", additionalProperties: false, required: ["inputs"], properties: { inputs: { type: "array", items: intelItem } } } } },
      handler(req) {
        const rows = ctx.db.prepare("SELECT id, source, format, content_sha256, input_id, title, observables, techniques, created_by, created_at FROM onboarding_intel WHERE tenant_id=? ORDER BY created_at DESC, id LIMIT 100").all(ctx.tenant(req)) as (Record<string, unknown> & { techniques: string })[];
        return { inputs: rows.map((r) => ({ ...r, techniques: J<string[]>(r.techniques) ?? [] })) };
      },
    });
  },
});
