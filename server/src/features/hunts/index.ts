/**
 * F4 search and hunting: event search over stored events (filters, top values, counts over time), saved searches, scheduled
 * hunts (a saved query or a Sigma rule, run on a leased job over events after a high-water mark), findings with the matched event
 * ids, and "turn these events into an incident" through the facade. Deviation from the spec: search is a GET with plain
 * parameters (it changes nothing, so it writes no ledger entry); the query itself is logged to `hunts_searchlog`, not the chain.
 */
import { createHash, randomBytes } from "node:crypto";
import { ServiceError, defineFeature, type FastifyRequest, type FeatureContext, type Principal } from "../runtime.ts";
import { FIELDS, bucketMs, execute, resolveRange, compile, type Agg, type Filters, type Limits, type Row } from "./query.ts";

const id = (p: string) => `${p}_${randomBytes(6).toString("hex")}`;
const now = () => new Date().toISOString();
const refuse = (status: number, code: string, m: string) => new ServiceError(status, code, m);
const FILTER_KEYS = Object.keys(FIELDS);
const filterProps = Object.fromEntries([...FILTER_KEYS, "text"].map((k) => [k, { type: "string", minLength: 1, maxLength: 300 }]));
const NAME = { type: "string", minLength: 1, maxLength: 80 } as const;
const RUN_CAP = 500;

const eventRow = {
  type: "object", additionalProperties: false,
  required: ["seq", "id", "received_at", "utc_time", "disposition", "response_id", "host", "user", "image", "parent", "command", "parent_command", "integrity"],
  properties: {
    seq: { type: "integer" }, id: { type: "string" }, received_at: { type: "string" }, utc_time: { type: ["string", "null"] }, disposition: { type: "string" },
    response_id: { type: ["string", "null"] }, host: { type: ["string", "null"] }, user: { type: ["string", "null"] }, image: { type: ["string", "null"] },
    parent: { type: ["string", "null"] }, command: { type: ["string", "null"] }, parent_command: { type: ["string", "null"] }, integrity: { type: ["string", "null"] },
  },
} as const;
const str = (x: unknown): string | null => (typeof x === "string" ? x : null);
function shape(r: Row) {
  let e: Record<string, unknown> = {};
  try { e = JSON.parse(r.json) as Record<string, unknown>; } catch { /* an unreadable row is shown with empty fields */ }
  return {
    seq: r.seq, id: r.id, received_at: r.received_at, utc_time: str(e.UtcTime), disposition: r.disposition, response_id: r.response_id,
    host: str(e.Computer), user: str(e.User), image: str(e.Image), parent: str(e.ParentImage), command: str(e.CommandLine),
    parent_command: str(e.ParentCommandLine), integrity: str(e.IntegrityLevel),
  };
}

/** The filter part of a saved search or a query hunt: field values, which are exact, and a bare word. */
const queryBody = {
  type: "object", additionalProperties: false,
  properties: { ...filterProps, exact: { type: "array", maxItems: 12, items: { type: "string", enum: FILTER_KEYS } } },
} as const;
function filtersOf(o: Record<string, unknown>): Filters {
  const values: Record<string, string> = {};
  for (const k of FILTER_KEYS) if (typeof o[k] === "string") values[k] = o[k] as string;
  const exact = Array.isArray(o.exact) ? (o.exact as unknown[]).filter((x): x is string => typeof x === "string") : [];
  return { values, exact, ...(typeof o.text === "string" ? { text: o.text } : {}) };
}
function parseAggs(s: string | undefined): Agg[] {
  if (!s) return [];
  const out: Agg[] = [];
  for (const part of s.split(",")) {
    const [kind, a, b] = part.trim().split(":");
    if (kind === "top" && a && a in FIELDS) {
      const n = b === undefined ? 10 : Number(b);
      if (!Number.isInteger(n) || n < 1 || n > 20) throw refuse(400, "rejected", "Rejected. top takes a count from 1 to 20.");
      out.push({ kind: "top", field: a, n });
    } else if (kind === "time" && (a === "1m" || a === "5m" || a === "1h" || a === "1d")) out.push({ kind: "time", bucket: a });
    else throw refuse(400, "rejected", `Rejected. aggs is a comma list of top:<field>[:n] and time:<1m|5m|1h|1d>; ${part.slice(0, 40)} is neither.`);
  }
  if (out.length > 6) throw refuse(400, "rejected", "Rejected. At most 6 aggregations per search.");
  return out;
}
const cursorOf = (c: string | undefined): number | null => {
  if (!c) return null;
  const n = Number(Buffer.from(c, "base64url").toString("utf8"));
  if (!Number.isInteger(n) || n < 1) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued.");
  return n;
};

interface HuntRow { id: string; name: string; kind: string; body: string; every_s: number; enabled: number; notify: number; last_seq: number; created_by: string; created_at: string; updated_at: string; last_run_at: string | null; last_run_id: string | null }
interface RunOut { scanned: number; matched: number; from_seq: number; through_seq: number; partial: boolean; partial_reason: string | null; error: string | null; event_ids: string[] }

export default defineFeature({
  name: "hunts",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["hunts.created", "hunts.updated", "hunts.deleted", "hunts.enabled", "hunts.disabled", "hunts.run_completed", "hunts.dry_run", "hunts.finding_triaged", "hunts.search_saved", "hunts.search_deleted", "hunts.incident_opened"],
  migrations: "migrations",
  routePrefixes: ["/v1/hunts", "/v1/search", "/v1/searches"],
  config: {
    maxScanRows: { type: "int", default: 500_000, min: 1000, max: 5_000_000 },
    deadlineMs: { type: "int", default: 5000, min: 100, max: 60_000 },
    maxRangeDays: { type: "int", default: 30, min: 1, max: 365 },
    minEveryS: { type: "int", default: 300, min: 1, max: 86_400 },
    maxHunts: { type: "int", default: 100, min: 1, max: 1000 },
    maxSaved: { type: "int", default: 200, min: 1, max: 5000 },
  },
  register(ctx) {
    const T = (req: FastifyRequest) => ctx.tenant(req);
    const limits: Limits = { maxScan: ctx.cfg.maxScanRows, deadlineMs: ctx.cfg.deadlineMs, maxRangeDays: ctx.cfg.maxRangeDays };
    const who = (p: Principal) => p.person ?? p.label;

    // ---- search -------------------------------------------------------------------------------------------------
    ctx.route({
      method: "GET", url: "/v1/search/fields", role: "viewer",
      schema: {
        summary: "Searchable fields and what each costs",
        response: { 200: { type: "object", additionalProperties: false, required: ["fields", "limits"], properties: {
          fields: { type: "array", items: { type: "object", additionalProperties: false, required: ["name", "label", "cost"], properties: { name: { type: "string" }, label: { type: "string" }, cost: { type: "string", enum: ["indexed", "scan"] } } } },
          limits: { type: "object", additionalProperties: false, required: ["max_scan_rows", "deadline_ms", "max_range_days", "max_limit"], properties: { max_scan_rows: { type: "integer" }, deadline_ms: { type: "integer" }, max_range_days: { type: "integer" }, max_limit: { type: "integer" } } },
        } } },
      },
      handler: () => ({
        fields: Object.entries(FIELDS).map(([name, d]) => ({ name, label: d.label, cost: d.cost })),
        limits: { max_scan_rows: limits.maxScan, deadline_ms: limits.deadlineMs, max_range_days: limits.maxRangeDays, max_limit: 200 },
      }),
    });

    ctx.route({
      method: "GET", url: "/v1/search", role: "viewer",
      schema: {
        summary: "Search stored events",
        description: "Each field is a case-insensitive substring match of 3 or more characters, or an exact match for fields listed in `exact` (comma list). `text` is a bare word searched in the five indexed fields. The time range defaults to the last 24 hours. The trigram index only narrows candidates; every result is confirmed against the stored event. The answer says how many rows were scanned and whether a cap stopped it. `aggs` is a comma list of `top:<field>[:n]` and `time:<1m|5m|1h|1d>`.",
        querystring: { type: "object", additionalProperties: false, properties: { ...filterProps, exact: { type: "string", maxLength: 200 }, from: { type: "string", maxLength: 40 }, to: { type: "string", maxLength: 40 }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string", maxLength: 40 }, aggs: { type: "string", maxLength: 200 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["events", "next_cursor", "matched", "scanned", "truncated", "partial_reason", "from", "to", "plan", "aggs", "took_ms", "newest_event_at"], properties: {
          events: { type: "array", items: eventRow }, next_cursor: { type: ["string", "null"] },
          matched: { type: ["integer", "null"], description: "Matches among the scanned events; null when paging stopped early." },
          scanned: { type: "integer" }, truncated: { type: "boolean" }, partial_reason: { type: ["string", "null"] }, from: { type: "string" }, to: { type: "string" },
          plan: { type: "object", additionalProperties: false, required: ["mode", "reason"], properties: { mode: { type: "string" }, reason: { type: "string" } } },
          aggs: { type: "object", additionalProperties: false, required: ["top", "missing", "time"], properties: {
            top: { type: "object", additionalProperties: { type: "array", items: { type: "object", additionalProperties: false, required: ["value", "count"], properties: { value: { type: "string" }, count: { type: "integer" } } } } },
            missing: { type: "object", additionalProperties: { type: "integer" } },
            time: { type: ["array", "null"], items: { type: "object", additionalProperties: false, required: ["bucket", "count"], properties: { bucket: { type: "string" }, count: { type: "integer" } } } },
          } },
          took_ms: { type: "integer" }, newest_event_at: { type: ["string", "null"] },
        } } },
      },
      async handler(req) {
        const p = ctx.principal(req);
        const q = req.query as Record<string, string | number | undefined>;
        const filters = filtersOf(q);
        filters.exact = typeof q.exact === "string" && q.exact ? q.exact.split(",").map((s) => s.trim()) : [];
        compile(filters);
        const aggs = parseAggs(q.aggs as string | undefined);
        const r = resolveRange(ctx.db, q.from as string | undefined, q.to as string | undefined, limits);
        const time = aggs.find((a) => a.kind === "time");
        if (time && time.kind === "time" && (Date.parse(r.toIso) - Date.parse(r.fromIso)) / bucketMs(time.bucket) > 2000) throw refuse(400, "rejected", "Rejected. That bucket size gives more than 2,000 buckets for this range. Use a larger bucket or a shorter range.");
        const cur = cursorOf(q.cursor as string | undefined);
        const limit = Number(q.limit ?? 50);
        const t0 = Date.now();
        const out = await execute(ctx.db, ctx.facade, { fromSeq: r.fromSeq, toSeq: cur ? Math.min(r.toSeq, cur - 1) : r.toSeq, filters, order: "desc", rowCap: limit + 1, aggs, stopAtCap: true, limits });
        const page = out.rows.slice(0, limit);
        const more = out.rows.length > limit;
        const took = Date.now() - t0;
        const hash = createHash("sha256").update(JSON.stringify({ f: filters, aggs })).digest("hex");
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO hunts_searchlog (tenant_id, id, person, qhash, from_ts, to_ts, scanned, matched, ts) VALUES (?,?,?,?,?,?,?,?,?)").run(T(req), id("sl"), who(p), hash, r.fromIso, r.toIso, out.scanned, out.matched, now());
        });
        const newest = (ctx.db.prepare("SELECT received_at FROM events ORDER BY seq DESC LIMIT 1").get() as { received_at: string } | undefined)?.received_at ?? null;
        return {
          events: page.map(shape), next_cursor: more ? Buffer.from(String(page[page.length - 1]!.seq)).toString("base64url") : null,
          matched: out.matched, scanned: out.scanned, truncated: out.truncated, partial_reason: out.partial_reason, from: r.fromIso, to: r.toIso,
          plan: out.plan, aggs: out.aggs, took_ms: took, newest_event_at: newest,
        };
      },
    });

    // ---- searches run (audit) ------------------------------------------------------------------------------------
    /** Admins, and people the identity feature tags `auditor`, may read who searched what. The route floor is viewer; this is the rest. */
    const auditor = (p: Principal) => {
      if (p.role === "admin") return;
      let tags: string[] = [];
      try {
        const row = ctx.db.prepare("SELECT tags, status FROM identity_people WHERE tenant_id=? AND person=?").get(p.tenant, p.person ?? "") as { tags: string; status: string } | undefined;
        if (row && row.status !== "disabled") tags = JSON.parse(row.tags) as string[];
      } catch { /* no identity feature, or unreadable tags: admin only */ }
      if (!Array.isArray(tags) || !tags.includes("auditor")) throw refuse(403, "auditor_required", "Refused. The record of searches run is for admins and for people with the auditor tag. An admin can add the tag.");
    };
    const logItem = { type: "object", additionalProperties: false, required: ["id", "person", "query_hash", "from", "to", "scanned", "matched", "at"], properties: { id: { type: "string" }, person: { type: "string" }, query_hash: { type: "string" }, from: { type: "string" }, to: { type: "string" }, scanned: { type: "integer" }, matched: { type: ["integer", "null"] }, at: { type: "string" } } } as const;
    ctx.route({
      method: "GET", url: "/v1/search/log", role: "viewer",
      schema: {
        summary: "Searches run: who searched, when, the query hash and the result counts (admin or auditor)",
        description: "One row per search made through `GET /v1/search`, newest first. The query itself is not stored, only its SHA-256 (so the same query can be recognised, not read), the time range searched, the rows scanned and the matches. Kept 90 days. `person` and `since` narrow it.",
        querystring: { type: "object", additionalProperties: false, properties: { person: { type: "string", minLength: 1, maxLength: 120 }, since: { type: "string", maxLength: 40 }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string", maxLength: 40 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["searches", "next_cursor"], properties: { searches: { type: "array", items: logItem }, next_cursor: { type: ["string", "null"] } } } },
      },
      handler(req) {
        auditor(ctx.principal(req));
        const q = req.query as { person?: string; since?: string; limit?: number; cursor?: string };
        const limit = Number(q.limit ?? 50);
        const where = ["tenant_id=?"];
        const args: (string | number)[] = [T(req)];
        if (q.person) { where.push("person=?"); args.push(q.person); }
        if (q.since) {
          const ms = Date.parse(q.since);
          if (!Number.isFinite(ms)) throw refuse(400, "rejected", "Rejected. since is not a time. Use an ISO time such as 2026-11-30T09:00:00Z.");
          where.push("ts>=?"); args.push(new Date(ms).toISOString());
        }
        if (q.cursor) {
          const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8"));
          if (!Number.isInteger(n) || n < 1) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued.");
          where.push("rowid<?"); args.push(n);
        }
        const rows = ctx.db.prepare(`SELECT rowid rid, id, person, qhash, from_ts, to_ts, scanned, matched, ts FROM hunts_searchlog WHERE ${where.join(" AND ")} ORDER BY rowid DESC LIMIT ?`).all(...args, limit + 1) as { rid: number; id: string; person: string; qhash: string; from_ts: string; to_ts: string; scanned: number; matched: number | null; ts: string }[];
        const page = rows.slice(0, limit);
        return {
          searches: page.map((r) => ({ id: r.id, person: r.person, query_hash: r.qhash, from: r.from_ts, to: r.to_ts, scanned: r.scanned, matched: r.matched, at: r.ts })),
          next_cursor: rows.length > limit ? Buffer.from(String(page[page.length - 1]!.rid)).toString("base64url") : null,
        };
      },
    });

    // ---- saved searches -----------------------------------------------------------------------------------------
    const savedItem = { type: "object", additionalProperties: false, required: ["id", "name", "owner", "shared", "query", "created_at"], properties: { id: { type: "string" }, name: { type: "string" }, owner: { type: "string" }, shared: { type: "boolean" }, query: queryBody, created_at: { type: "string" } } } as const;
    const savedOut = (r: { id: string; name: string; owner: string; shared: number; query: string; created_at: string }) => ({ id: r.id, name: r.name, owner: r.owner, shared: !!r.shared, query: JSON.parse(r.query) as Record<string, unknown>, created_at: r.created_at });
    ctx.route({
      method: "GET", url: "/v1/searches", role: "viewer",
      schema: { summary: "Saved searches: yours and the shared ones", response: { 200: { type: "object", additionalProperties: false, required: ["searches"], properties: { searches: { type: "array", items: savedItem } } } } },
      handler(req) {
        const p = ctx.principal(req);
        const rows = ctx.db.prepare("SELECT id, name, owner, shared, query, created_at FROM hunts_saved WHERE tenant_id=? AND (owner=? OR shared=1) ORDER BY created_at DESC LIMIT 200").all(T(req), who(p)) as never[];
        return { searches: rows.map(savedOut) };
      },
    });
    ctx.route({
      method: "POST", url: "/v1/searches", role: "analyst",
      schema: {
        summary: "Save a search",
        body: { type: "object", additionalProperties: false, required: ["name", "query"], properties: { name: NAME, shared: { type: "boolean" }, query: queryBody } },
        response: { 201: savedItem },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        const b = req.body as { name: string; shared?: boolean; query: Record<string, unknown> };
        compile(filtersOf(b.query));
        const n = (ctx.db.prepare("SELECT COUNT(*) c FROM hunts_saved WHERE tenant_id=?").get(T(req)) as { c: number }).c;
        if (n >= ctx.cfg.maxSaved) throw refuse(409, "limit", `Not saved. ${ctx.cfg.maxSaved} saved searches exist. Delete one first.`);
        const sid = id("sv");
        const row = { id: sid, name: b.name.trim(), owner: who(p), shared: b.shared ? 1 : 0, query: JSON.stringify(b.query), created_at: now() };
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO hunts_saved (tenant_id, id, name, owner, shared, query, created_at) VALUES (?,?,?,?,?,?,?)").run(T(req), row.id, row.name, row.owner, row.shared, row.query, row.created_at);
          ctx.record(p, "hunts.search_saved", sid, { name: row.name, shared: !!row.shared });
        });
        reply.status(201);
        return savedOut(row);
      },
    });
    ctx.route({
      method: "DELETE", url: "/v1/searches/:id", role: "analyst",
      schema: { summary: "Delete a saved search (its owner, or an admin)", params: { type: "object", required: ["id"], properties: { id: { type: "string", maxLength: 40 } } }, response: { 200: { type: "object", additionalProperties: false, required: ["deleted"], properties: { deleted: { type: "string" } } } } },
      handler(req) {
        const p = ctx.principal(req);
        const sid = (req.params as { id: string }).id;
        const r = ctx.db.prepare("SELECT owner FROM hunts_saved WHERE tenant_id=? AND id=?").get(T(req), sid) as { owner: string } | undefined;
        if (!r) throw refuse(404, "not_found", "No such saved search.");
        if (r.owner !== who(p) && p.role !== "admin") throw refuse(403, "forbidden", "Not deleted. Only the person who saved a search, or an admin, can delete it.");
        ctx.store.tx(() => {
          ctx.db.prepare("DELETE FROM hunts_saved WHERE tenant_id=? AND id=?").run(T(req), sid);
          ctx.record(p, "hunts.search_deleted", sid, {});
        });
        return { deleted: sid };
      },
    });

    // ---- events to response -------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/search/incident", role: "analyst",
      schema: {
        summary: "Turn stored events into an incident (an immune response)",
        description: "Starts the same response as POST /v1/responses, through the service's facade, with the same cap on events and the same de-duplication. Give event ids, or a finding id to use its events (the finding is then marked promoted).",
        body: { type: "object", additionalProperties: false, required: ["reason"], properties: { event_ids: { type: "array", minItems: 1, maxItems: 500, items: { type: "string", maxLength: 100 } }, finding_id: { type: "string", maxLength: 40 }, reason: { type: "string", minLength: 3, maxLength: 500 } } },
        response: { 202: { type: "object", additionalProperties: false, required: ["response_id", "events", "status"], properties: { response_id: { type: ["string", "null"] }, events: { type: "integer" }, status: { type: ["string", "null"] } } } },
      },
      async handler(req, reply) {
        const p = ctx.principal(req);
        const b = req.body as { event_ids?: string[]; finding_id?: string; reason: string };
        let ids = b.event_ids ?? [];
        let finding: { id: string; event_ids: string } | undefined;
        if (b.finding_id) {
          finding = ctx.db.prepare("SELECT id, event_ids FROM hunts_finding WHERE tenant_id=? AND id=?").get(T(req), b.finding_id) as typeof finding;
          if (!finding) throw refuse(404, "not_found", "No such finding.");
          ids = JSON.parse(finding.event_ids) as string[];
        }
        ids = [...new Set(ids)];
        if (!ids.length) throw refuse(400, "rejected", "Rejected. Give event ids or a finding id.");
        const cap = ctx.coreConfig.maxIncidentEvents;
        if (ids.length > cap) throw refuse(400, "rejected", `Rejected. One incident takes at most ${cap} events. Select fewer, or narrow the search first.`);
        const found = ctx.facade.eventsByIds(ids);
        if (found.length !== ids.length) throw refuse(404, "not_found", `Not opened. ${ids.length - found.length} of the ${ids.length} events are not in the store.`);
        const res = await ctx.facade.openResponse(ids, p, b.reason, req.id);
        const rid = typeof res.id === "string" ? res.id : typeof res.response_id === "string" ? res.response_id : null;
        ctx.store.tx(() => {
          if (finding) ctx.db.prepare("UPDATE hunts_finding SET status='promoted', response_id=?, triaged_by=? WHERE tenant_id=? AND id=?").run(rid, who(p), T(req), finding.id);
          ctx.record(p, "hunts.incident_opened", rid, { events: ids.length, finding_id: finding?.id ?? null });
        });
        reply.status(202);
        return { response_id: rid, events: ids.length, status: typeof res.status === "string" ? res.status : null };
      },
    });

    // ---- hunts --------------------------------------------------------------------------------------------------
    const huntItem = { type: "object", additionalProperties: false, required: ["id", "name", "kind", "body", "every_s", "enabled", "notify", "created_by", "created_at", "last_run_at", "findings_new", "last_run"], properties: {
      id: { type: "string" }, name: { type: "string" }, kind: { type: "string", enum: ["query", "sigma"] }, body: { type: "string" }, every_s: { type: "integer" }, enabled: { type: "boolean" }, notify: { type: "boolean" },
      created_by: { type: "string" }, created_at: { type: "string" }, last_run_at: { type: ["string", "null"] }, findings_new: { type: "integer" },
      last_run: { type: ["object", "null"], additionalProperties: false, properties: { id: { type: "string" }, scanned: { type: "integer" }, matched: { type: "integer" }, partial: { type: "boolean" }, error: { type: ["string", "null"] } } },
    } } as const;
    const huntOut = (h: HuntRow, tenant: string) => {
      const fn = (ctx.db.prepare("SELECT COUNT(*) c FROM hunts_finding WHERE tenant_id=? AND hunt_id=? AND status='new'").get(tenant, h.id) as { c: number }).c;
      const lr = h.last_run_id ? ctx.db.prepare("SELECT id, scanned, matched, partial, error FROM hunts_run WHERE tenant_id=? AND id=?").get(tenant, h.last_run_id) as { id: string; scanned: number; matched: number; partial: number; error: string | null } | undefined : undefined;
      return { id: h.id, name: h.name, kind: h.kind, body: h.body, every_s: h.every_s, enabled: !!h.enabled, notify: !!h.notify, created_by: h.created_by, created_at: h.created_at, last_run_at: h.last_run_at, findings_new: fn, last_run: lr ? { id: lr.id, scanned: lr.scanned, matched: lr.matched, partial: !!lr.partial, error: lr.error } : null };
    };
    /** Refuses a body that does not compile, at save time, so a bad hunt never runs and never silently matches. */
    async function validate(kind: string, body: string): Promise<string> {
      if (kind === "query") {
        let o: unknown;
        try { o = JSON.parse(body); } catch { throw refuse(400, "rejected", "Rejected. A query hunt's body is a JSON object of field filters."); }
        if (typeof o !== "object" || o === null || Array.isArray(o)) throw refuse(400, "rejected", "Rejected. A query hunt's body is a JSON object of field filters.");
        const f = filtersOf(o as Record<string, unknown>);
        if (!Object.keys(f.values).length && f.text === undefined) throw refuse(400, "rejected", "Rejected. A hunt with no filter would match every event.");
        compile(f);
        return JSON.stringify({ ...f.values, ...(f.text !== undefined ? { text: f.text } : {}), ...(f.exact.length ? { exact: f.exact } : {}) });
      }
      if (body.length > 20_000) throw refuse(400, "rejected", "Rejected. The rule is over 20,000 characters.");
      const newest = (ctx.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
      await ctx.facade.scanSigma(body, { fromSeq: newest, toSeq: newest, limit: 1 }); // compiles; scans nothing
      return body;
    }
    async function runBody(kind: string, body: string, fromSeq: number, toSeq: number): Promise<RunOut> {
      if (toSeq <= fromSeq) return { scanned: 0, matched: 0, from_seq: fromSeq, through_seq: toSeq, partial: false, partial_reason: null, error: null, event_ids: [] };
      if (kind === "sigma") {
        try {
          const s = await ctx.facade.scanSigma(body, { fromSeq, toSeq, limit: RUN_CAP });
          return { scanned: s.events_scanned, matched: s.hits, from_seq: fromSeq, through_seq: s.through_seq, partial: false, partial_reason: null, error: null, event_ids: s.hit_event_ids };
        } catch (e) {
          return { scanned: 0, matched: 0, from_seq: fromSeq, through_seq: fromSeq, partial: false, partial_reason: null, error: (e as Error).message.slice(0, 300), event_ids: [] };
        }
      }
      try {
        const o = await execute(ctx.db, ctx.facade, { fromSeq, toSeq, filters: filtersOf(JSON.parse(body) as Record<string, unknown>), order: "asc", rowCap: RUN_CAP, limits });
        return { scanned: o.scanned, matched: o.matched ?? 0, from_seq: fromSeq, through_seq: o.through, partial: o.truncated, partial_reason: o.partial_reason, error: null, event_ids: o.rows.map((r) => r.id) };
      } catch (e) {
        return { scanned: 0, matched: 0, from_seq: fromSeq, through_seq: fromSeq, partial: false, partial_reason: null, error: (e as Error).message.slice(0, 300), event_ids: [] };
      }
    }
    const newestSeq = () => (ctx.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;

    /** One scheduled run: the findings, the run row, the new high-water mark and the ledger entry commit together. */
    async function runHunt(h: HuntRow, tenant: string): Promise<{ run_id: string; finding_id: string | null } & RunOut | null> {
      const newest = newestSeq();
      if (newest <= h.last_seq) {
        ctx.store.tx(() => { ctx.db.prepare("UPDATE hunts_hunt SET last_run_at=? WHERE tenant_id=? AND id=?").run(now(), tenant, h.id); });
        return null; // nothing new: no run row and no ledger entry
      }
      const started = now();
      const o = await runBody(h.kind, h.body, h.last_seq, newest);
      const runId = id("hr");
      let findingId: string | null = null;
      ctx.store.tx(() => {
        ctx.db.prepare("INSERT INTO hunts_run (tenant_id, id, hunt_id, started, finished, from_seq, through_seq, scanned, matched, partial, partial_reason, error) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
          .run(tenant, runId, h.id, started, now(), o.from_seq, o.through_seq, o.scanned, o.matched, o.partial ? 1 : 0, o.partial_reason, o.error);
        if (o.matched > 0 && !o.error) {
          findingId = id("hf");
          ctx.db.prepare("INSERT INTO hunts_finding (tenant_id, id, hunt_id, run_id, event_ids, matched, ts, status) VALUES (?,?,?,?,?,?,?,'new')").run(tenant, findingId, h.id, runId, JSON.stringify(o.event_ids), o.matched, now());
          if (h.notify && ctx.facade.webhookEnabled) ctx.facade.notify("hunts", "hunts.finding", { hunt_id: h.id, finding_id: findingId, matched: o.matched });
        }
        // An errored run does not move the mark, so the same events are tried again.
        ctx.db.prepare("UPDATE hunts_hunt SET last_seq=?, last_run_at=?, last_run_id=? WHERE tenant_id=? AND id=?").run(o.error ? h.last_seq : o.through_seq, now(), runId, tenant, h.id);
        ctx.record("hunts", "hunts.run_completed", h.id, { run_id: runId, scanned: o.scanned, matched: o.matched, partial: o.partial, error: o.error, finding_id: findingId });
      });
      if (findingId) ctx.bus.emit("detection.hit", { rule_id: `hunt:${h.id}`, event_ids: o.event_ids.slice(0, 200), count: o.matched, host: null, ring: "shadow", ts: now(), source: "hunt" });
      return { run_id: runId, finding_id: findingId, ...o };
    }
    async function runDue(): Promise<number> {
      const rows = ctx.db.prepare("SELECT * FROM hunts_hunt WHERE enabled=1").all() as unknown as (HuntRow & { tenant_id: string })[];
      let ran = 0;
      for (const h of rows) {
        if (h.last_run_at && Date.now() - Date.parse(h.last_run_at) < h.every_s * 1000) continue;
        try { await runHunt(h, h.tenant_id); ran++; } catch (e) { ctx.log.error({ hunt: h.id, err: (e as Error).message }, "A hunt run failed."); }
      }
      const cutoff = new Date(Date.now() - 90 * 86_400_000).toISOString();
      ctx.db.prepare("DELETE FROM hunts_searchlog WHERE ts < ?").run(cutoff);
      return ran;
    }
    ctx.jobs.every("run", 30, async () => { await runDue(); }, { heavy: true, timeoutMs: 300_000 });
    
    const get = (req: FastifyRequest, hid: string): HuntRow => {
      const h = ctx.db.prepare("SELECT * FROM hunts_hunt WHERE tenant_id=? AND id=?").get(T(req), hid) as HuntRow | undefined;
      if (!h) throw refuse(404, "not_found", "No such hunt.");
      return h;
    };
    const idParam = { type: "object", required: ["id"], properties: { id: { type: "string", maxLength: 40 } } } as const;
    ctx.route({
      method: "GET", url: "/v1/hunts", role: "viewer",
      schema: { summary: "Scheduled hunts", response: { 200: { type: "object", additionalProperties: false, required: ["hunts"], properties: { hunts: { type: "array", items: huntItem } } } } },
      handler(req) {
        const rows = ctx.db.prepare("SELECT * FROM hunts_hunt WHERE tenant_id=? ORDER BY created_at DESC LIMIT 200").all(T(req)) as unknown as HuntRow[];
        return { hunts: rows.map((h) => huntOut(h, T(req))) };
      },
    });
    const huntBody = { kind: { type: "string", enum: ["query", "sigma"] }, body: { type: "string", minLength: 1, maxLength: 20_000 }, every_s: { type: "integer", minimum: 1, maximum: 86_400 }, enabled: { type: "boolean" }, notify: { type: "boolean" } };
    const checkEvery = (n: number) => { if (n < ctx.cfg.minEveryS) throw refuse(400, "rejected", `Rejected. A hunt runs at most every ${ctx.cfg.minEveryS} seconds.`); };
    ctx.route({
      method: "POST", url: "/v1/hunts", role: "analyst",
      schema: {
        summary: "Create a scheduled hunt (a saved query or a Sigma rule)",
        description: "Each run checks only events stored after the hunt's high-water mark, which starts at the newest event now (`backfill: true` starts from the beginning of the store). A body that does not compile is refused here, never run.",
        body: { type: "object", additionalProperties: false, required: ["name", "kind", "body", "every_s"], properties: { name: NAME, ...huntBody, backfill: { type: "boolean" } } },
        response: { 201: huntItem },
      },
      async handler(req, reply) {
        const p = ctx.principal(req);
        const b = req.body as { name: string; kind: string; body: string; every_s: number; enabled?: boolean; notify?: boolean; backfill?: boolean };
        checkEvery(b.every_s);
        const n = (ctx.db.prepare("SELECT COUNT(*) c FROM hunts_hunt WHERE tenant_id=?").get(T(req)) as { c: number }).c;
        if (n >= ctx.cfg.maxHunts) throw refuse(409, "limit", `Not created. ${ctx.cfg.maxHunts} hunts exist. Delete one first.`);
        const body = await validate(b.kind, b.body);
        const hid = id("hu");
        const t = now();
        const row: HuntRow = { id: hid, name: b.name.trim(), kind: b.kind, body, every_s: b.every_s, enabled: b.enabled === false ? 0 : 1, notify: b.notify ? 1 : 0, last_seq: b.backfill ? 0 : newestSeq(), created_by: who(p), created_at: t, updated_at: t, last_run_at: null, last_run_id: null };
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO hunts_hunt (tenant_id, id, name, kind, body, every_s, enabled, notify, last_seq, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .run(T(req), row.id, row.name, row.kind, row.body, row.every_s, row.enabled, row.notify, row.last_seq, row.created_by, t, t);
          ctx.record(p, "hunts.created", hid, { name: row.name, kind: row.kind, every_s: row.every_s, enabled: !!row.enabled, backfill: !!b.backfill });
        });
        reply.status(201);
        return huntOut(row, T(req));
      },
    });
    ctx.route({
      method: "PATCH", url: "/v1/hunts/:id", role: "analyst",
      schema: {
        summary: "Change a hunt: name, body, schedule, enabled, notify",
        params: idParam,
        body: { type: "object", additionalProperties: false, minProperties: 1, properties: { name: NAME, body: huntBody.body, every_s: huntBody.every_s, enabled: huntBody.enabled, notify: huntBody.notify } },
        response: { 200: huntItem },
      },
      async handler(req) {
        const p = ctx.principal(req);
        const h = get(req, (req.params as { id: string }).id);
        const b = req.body as { name?: string; body?: string; every_s?: number; enabled?: boolean; notify?: boolean };
        if (b.every_s !== undefined) checkEvery(b.every_s);
        const body = b.body !== undefined ? await validate(h.kind, b.body) : h.body;
        const next: HuntRow = { ...h, name: b.name?.trim() ?? h.name, body, every_s: b.every_s ?? h.every_s, enabled: b.enabled === undefined ? h.enabled : b.enabled ? 1 : 0, notify: b.notify === undefined ? h.notify : b.notify ? 1 : 0, updated_at: now() };
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE hunts_hunt SET name=?, body=?, every_s=?, enabled=?, notify=?, updated_at=? WHERE tenant_id=? AND id=?").run(next.name, next.body, next.every_s, next.enabled, next.notify, next.updated_at, T(req), h.id);
          if (next.enabled !== h.enabled) ctx.record(p, next.enabled ? "hunts.enabled" : "hunts.disabled", h.id, {});
          if (next.name !== h.name || next.body !== h.body || next.every_s !== h.every_s || next.notify !== h.notify) ctx.record(p, "hunts.updated", h.id, { body_changed: next.body !== h.body, every_s: next.every_s });
          else if (next.enabled === h.enabled) ctx.record(p, "hunts.updated", h.id, {});
        });
        return huntOut(next, T(req));
      },
    });
    ctx.route({
      method: "DELETE", url: "/v1/hunts/:id", role: "analyst",
      schema: { summary: "Delete a hunt and its runs and findings", params: idParam, response: { 200: { type: "object", additionalProperties: false, required: ["deleted"], properties: { deleted: { type: "string" } } } } },
      handler(req) {
        const p = ctx.principal(req);
        const h = get(req, (req.params as { id: string }).id);
        ctx.store.tx(() => {
          for (const tbl of ["hunts_finding", "hunts_run"]) ctx.db.prepare(`DELETE FROM ${tbl} WHERE tenant_id=? AND hunt_id=?`).run(T(req), h.id);
          ctx.db.prepare("DELETE FROM hunts_hunt WHERE tenant_id=? AND id=?").run(T(req), h.id);
          ctx.record(p, "hunts.deleted", h.id, { name: h.name });
        });
        return { deleted: h.id };
      },
    });

    const dryOut = { type: "object", additionalProperties: false, required: ["scanned", "matched", "partial", "partial_reason", "error", "sample_event_ids", "dry_run"], properties: { scanned: { type: "integer" }, matched: { type: "integer" }, partial: { type: "boolean" }, partial_reason: { type: ["string", "null"] }, error: { type: ["string", "null"] }, sample_event_ids: { type: "array", items: { type: "string" } }, dry_run: { type: "boolean" } } } as const;
    async function dry(req: FastifyRequest, kind: string, body: string, target: string): Promise<unknown> {
      const p = ctx.principal(req);
      const newest = newestSeq();
      const from = Math.max(0, newest - ctx.cfg.maxScanRows);
      const o = await runBody(kind, body, from, newest);
      ctx.store.tx(() => { ctx.record(p, "hunts.dry_run", target, { kind, scanned: o.scanned, matched: o.matched, partial: o.partial, error: o.error }); });
      return { scanned: o.scanned, matched: o.matched, partial: o.partial, partial_reason: o.partial_reason, error: o.error, sample_event_ids: o.event_ids.slice(0, 20), dry_run: true };
    }
    ctx.route({
      method: "POST", url: "/v1/hunts/dry-run", role: "analyst",
      schema: { summary: "Try a hunt body over the newest stored events without saving it or creating findings", body: { type: "object", additionalProperties: false, required: ["kind", "body"], properties: { kind: huntBody.kind, body: huntBody.body } }, response: { 200: dryOut } },
      async handler(req) {
        const b = req.body as { kind: string; body: string };
        const body = await validate(b.kind, b.body);
        return dry(req, b.kind, body, "draft");
      },
    });
    ctx.route({
      method: "POST", url: "/v1/hunts/:id/run", role: "analyst",
      schema: { summary: "Dry run: what this hunt would find over the newest stored events (no findings, no change to its mark)", params: idParam, response: { 200: dryOut } },
      async handler(req) {
        const h = get(req, (req.params as { id: string }).id);
        return dry(req, h.kind, h.body, h.id);
      },
    });
    ctx.route({
      method: "GET", url: "/v1/hunts/:id/runs", role: "viewer",
      schema: { summary: "A hunt's runs, newest first", params: idParam, response: { 200: { type: "object", additionalProperties: false, required: ["runs"], properties: { runs: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "started", "finished", "from_seq", "through_seq", "scanned", "matched", "partial", "partial_reason", "error"], properties: { id: { type: "string" }, started: { type: "string" }, finished: { type: "string" }, from_seq: { type: "integer" }, through_seq: { type: "integer" }, scanned: { type: "integer" }, matched: { type: "integer" }, partial: { type: "boolean" }, partial_reason: { type: ["string", "null"] }, error: { type: ["string", "null"] } } } } } } } },
      handler(req) {
        const h = get(req, (req.params as { id: string }).id);
        const rows = ctx.db.prepare("SELECT id, started, finished, from_seq, through_seq, scanned, matched, partial, partial_reason, error FROM hunts_run WHERE tenant_id=? AND hunt_id=? ORDER BY started DESC, id DESC LIMIT 100").all(T(req), h.id) as { partial: number }[];
        return { runs: rows.map((r) => ({ ...r, partial: !!r.partial })) };
      },
    });

    const STATUSES = ["new", "triaged", "promoted", "dismissed"] as const;
    const findingItem = { type: "object", additionalProperties: false, required: ["id", "hunt_id", "hunt_name", "run_id", "event_ids", "matched", "ts", "status", "response_id", "triaged_by"], properties: { id: { type: "string" }, hunt_id: { type: "string" }, hunt_name: { type: ["string", "null"] }, run_id: { type: "string" }, event_ids: { type: "array", items: { type: "string" } }, matched: { type: "integer" }, ts: { type: "string" }, status: { type: "string", enum: [...STATUSES] }, response_id: { type: ["string", "null"] }, triaged_by: { type: ["string", "null"] } } } as const;
    ctx.route({
      method: "GET", url: "/v1/hunts/findings", role: "viewer",
      schema: { summary: "Hunt findings, newest first", querystring: { type: "object", additionalProperties: false, properties: { status: { type: "string", enum: [...STATUSES] }, hunt_id: { type: "string", maxLength: 40 }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 } } }, response: { 200: { type: "object", additionalProperties: false, required: ["findings"], properties: { findings: { type: "array", items: findingItem } } } } },
      handler(req) {
        const q = req.query as { status?: string; hunt_id?: string; limit?: number };
        const args: (string | number)[] = [T(req)];
        let w = "";
        if (q.status) { w += " AND f.status=?"; args.push(q.status); }
        if (q.hunt_id) { w += " AND f.hunt_id=?"; args.push(q.hunt_id); }
        args.push(q.limit ?? 50);
        const rows = ctx.db.prepare(`SELECT f.id, f.hunt_id, h.name hunt_name, f.run_id, f.event_ids, f.matched, f.ts, f.status, f.response_id, f.triaged_by FROM hunts_finding f LEFT JOIN hunts_hunt h ON h.tenant_id=f.tenant_id AND h.id=f.hunt_id WHERE f.tenant_id=?${w} ORDER BY f.ts DESC, f.id DESC LIMIT ?`).all(...args) as { event_ids: string }[];
        return { findings: rows.map((r) => ({ ...r, event_ids: JSON.parse(r.event_ids) as string[] })) };
      },
    });
    ctx.route({
      method: "PATCH", url: "/v1/hunts/findings/:id", role: "analyst",
      schema: { summary: "Triage a finding", params: idParam, body: { type: "object", additionalProperties: false, required: ["status"], properties: { status: { type: "string", enum: ["triaged", "dismissed"] } } }, response: { 200: { type: "object", additionalProperties: false, required: ["id", "status"], properties: { id: { type: "string" }, status: { type: "string" } } } } },
      handler(req) {
        const p = ctx.principal(req);
        const fid = (req.params as { id: string }).id;
        const f = ctx.db.prepare("SELECT status FROM hunts_finding WHERE tenant_id=? AND id=?").get(T(req), fid) as { status: string } | undefined;
        if (!f) throw refuse(404, "not_found", "No such finding.");
        if (f.status === "promoted") throw refuse(409, "conflict", "Not changed. This finding already became an incident.");
        const status = (req.body as { status: string }).status;
        ctx.store.tx(() => {
          ctx.db.prepare("UPDATE hunts_finding SET status=?, triaged_by=? WHERE tenant_id=? AND id=?").run(status, who(p), T(req), fid);
          ctx.record(p, "hunts.finding_triaged", fid, { from: f.status, to: status });
        });
        return { id: fid, status };
      },
    });
    // exposed for tests and for the job: run every due hunt now
    handles.set(ctx as unknown as FeatureContext, {
      runDue,
      runHunt: (hid: string, tenant = ctx.tenantId) => runHunt(ctx.db.prepare("SELECT * FROM hunts_hunt WHERE tenant_id=? AND id=?").get(tenant, hid) as unknown as HuntRow, tenant),
    });
  },
  /** For tests and other features: run every due hunt now, or one hunt. */
  api(ctx) {
    return handles.get(ctx as unknown as FeatureContext)!;
  },
});
const handles = new WeakMap<FeatureContext, { runDue: () => Promise<number>; runHunt: (id: string, tenant?: string) => Promise<unknown> }>();
