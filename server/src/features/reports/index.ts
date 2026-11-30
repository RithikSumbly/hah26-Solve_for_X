/**
 * F8 Reporting. SOC figures over a chosen period, the base-rate bound at this service's real event volume, and an export that
 * links every number to the rows behind it. Reads the tables of the other features (never writes them); writes only `reports_*`.
 * A generated report is a stored, immutable snapshot with its sha256, and generating one is a ledger entry.
 */
import { createHash, randomBytes } from "node:crypto";
import { ServiceError, defineFeature, type FastifyReply, type Principal } from "../runtime.ts";
import { buildReport, parsePeriod, takeSnapshot, type Env } from "./kpis.ts";
import type { ReportData } from "./model.ts";
import { inlineConsoleCss, reportHtml, tableCsv } from "./render.ts";

const obj = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties }) as const;
const nstr = { type: ["string", "null"] } as const;
const idParams = { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", pattern: "^rpt_[0-9a-f]{12}$" } } } as const;
const periodQuery = { type: "object", additionalProperties: false, properties: { from: { type: "string", minLength: 10, maxLength: 40 }, to: { type: "string", minLength: 10, maxLength: 40 } } } as const;
const tableSchema = obj({
  id: { type: "string" }, title: { type: "string" }, method: { type: "string" }, source: { type: "string" },
  columns: { type: "array", items: { type: "string" } }, rows: { type: "array", items: { type: "array", items: {} } }, unavailable: { type: "string" },
}, ["id", "title", "method", "source", "columns", "rows"]);
const reportSchema = obj({
  schema: { type: "string" }, period: obj({ from: { type: "string" }, to: { type: "string" } }), generated_at: { type: "string" }, generated_by: { type: "string" },
  ledger_head: { anyOf: [{ type: "null" }, obj({ seq: { type: "integer" }, hash: { type: "string" } })] }, scope: { type: "string" },
  volume: obj({ events: { type: "integer" }, days: { type: "number" }, mean_per_day: { type: ["number", "null"] }, peak_day: nstr, peak_per_day: { type: ["integer", "null"] } }),
  tables: { type: "array", items: tableSchema },
});
const summary = obj({ id: { type: "string" }, period_from: { type: "string" }, period_to: { type: "string" }, generated_by: { type: "string" }, generated_at: { type: "string" }, sha256: { type: "string" }, ledger_seq: { type: "integer" } });
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const who = (p: Principal) => p.person ?? p.label;

interface Row { id: string; period_from: string; period_to: string; generated_by: string; generated_at: string; sha256: string; ledger_seq: number; data: string }

export default defineFeature({
  name: "reports",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["reports.generated", "reports.exported"],
  migrations: "migrations",
  config: {},
  api(ctx) {
    const pbr: Env["projectBaseRate"] = (h, n, d) => ctx.facade.projectBaseRate(h, n, d);
    return {
      /** Takes today's coverage snapshot if it is not there yet (the daily job calls this). `now` is for tests. */
      snapshotNow: (now = Date.now(), tenant = ctx.tenantId) => takeSnapshot(ctx.db, tenant, now, (f) => ctx.store.tx(f)),
      build: (from: string, to: string, now = Date.now(), tenant = ctx.tenantId, by = "test") => {
        const per = parsePeriod(from, to, now);
        if (!per.ok) throw new ServiceError(400, "rejected", per.message);
        return buildReport({ db: ctx.db, tenant, now, projectBaseRate: pbr }, per.p, by, null);
      },
    };
  },
  register(ctx) {
    const pbr: Env["projectBaseRate"] = (h, n, d) => ctx.facade.projectBaseRate(h, n, d);
    const head = () => {
      const r = ctx.db.prepare("SELECT json FROM ledger ORDER BY seq DESC LIMIT 1").get() as { json: string } | undefined;
      if (!r) return null;
      const e = JSON.parse(r.json) as { seq: number; hash: string };
      return { seq: e.seq, hash: e.hash };
    };
    const period = (q: { from?: string; to?: string }) => {
      const r = parsePeriod(q.from, q.to, Date.now());
      if (!r.ok) throw new ServiceError(400, "rejected", r.message);
      return r.p;
    };
    const load = (t: string, id: string): Row => {
      const r = ctx.db.prepare("SELECT id, period_from, period_to, generated_by, generated_at, sha256, ledger_seq, data FROM reports_report WHERE tenant_id=? AND id=?").get(t, id) as Row | undefined;
      if (!r) throw new ServiceError(404, "not_found", `No report ${id}. List them with GET /v1/reports.`);
      return r;
    };

    /**
     * The sha256 the signed ledger entry recorded when the report was generated, or null when that entry is missing, is not one this
     * deployment signed, or is not the entry for this report. The row's own `sha256` is only a copy: someone who can write the database
     * can change `data` and `sha256` together, so integrity is judged against the ledger (L2).
     */
    const ledgerDigest = (r: Row): string | null => {
      // The table's row number is the entry's seq plus one; the entry's own seq is what counts, so look it up by that if the two ever differ.
      const at = ctx.db.prepare("SELECT json, sig FROM ledger WHERE seq=?").get(r.ledger_seq + 1) as { json: string; sig: string | null } | undefined;
      const row = at && (JSON.parse(at.json) as { seq?: number }).seq === r.ledger_seq ? at : ctx.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json, '$.seq')=?").get(r.ledger_seq) as { json: string; sig: string | null } | undefined;
      if (!row || !ctx.facade.ledgerEntryAuthentic(row.json, row.sig)) return null;
      try {
        const e = JSON.parse(row.json) as { kind?: string; data?: { target?: string; sha256?: unknown } };
        return e.kind === "reports.generated" && e.data?.target === r.id && typeof e.data.sha256 === "string" ? e.data.sha256 : null;
      } catch { return null; }
    };
    const isIntact = (r: Row): boolean => { const l = ledgerDigest(r); return l !== null && l === r.sha256 && sha(r.data) === l; };

    // The daily snapshot: a trend exists from the first day this runs. Safe to repeat (a day is written once).
    const snap = () => { try { takeSnapshot(ctx.db, ctx.tenantId, Date.now(), (f) => ctx.store.tx(f)); } catch (err) { ctx.log.error({ err: (err as Error).message }, "Coverage snapshot failed."); } };
    ctx.jobs.every("coverage-snapshot", 3600, snap);
    snap();

    ctx.route({
      method: "GET", url: "/v1/reports/kpis", role: "viewer",
      schema: { summary: "SOC figures for a period, computed now (viewer)", description: "`from` and `to` are dates or UTC date-times (default: the last 7 days; at most 366). Nothing is stored; POST /v1/reports stores one.", querystring: periodQuery, response: { 200: reportSchema } },
      handler(req) {
        const p = ctx.principal(req);
        return buildReport({ db: ctx.db, tenant: ctx.tenant(req), now: Date.now(), projectBaseRate: pbr }, period(req.query as { from?: string; to?: string }), who(p), head());
      },
    });

    ctx.route({
      method: "POST", url: "/v1/reports", role: "analyst",
      schema: { summary: "Generate and store a report for a period (analyst); recorded in the ledger", body: { type: "object", additionalProperties: false, properties: { from: { type: "string", minLength: 10, maxLength: 40 }, to: { type: "string", minLength: 10, maxLength: 40 } } }, response: { 201: summary } },
      handler(req, reply) {
        const p = ctx.principal(req);
        const t = ctx.tenant(req);
        const per = period(req.body as { from?: string; to?: string });
        const now = Date.now();
        const data = buildReport({ db: ctx.db, tenant: t, now, projectBaseRate: pbr }, per, who(p), head());
        const text = JSON.stringify(data);
        const id = `rpt_${randomBytes(6).toString("hex")}`;
        const digest = sha(text);
        let seq = 0;
        ctx.store.tx(() => {
          seq = ctx.record(p, "reports.generated", id, { sha256: digest, from: per.from, to: per.to, tables: data.tables.length, ledger_head_seq: data.ledger_head?.seq ?? null }).seq;
          ctx.db.prepare("INSERT INTO reports_report (tenant_id, id, period_from, period_to, generated_by, generated_at, sha256, ledger_seq, data) VALUES (?,?,?,?,?,?,?,?,?)").run(t, id, per.from, per.to, who(p), data.generated_at, digest, seq, text);
        });
        reply.status(201);
        return { id, period_from: per.from, period_to: per.to, generated_by: who(p), generated_at: data.generated_at, sha256: digest, ledger_seq: seq };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/reports", role: "viewer",
      schema: {
        summary: "Stored reports, newest first (viewer)",
        querystring: { type: "object", additionalProperties: false, properties: { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: { type: "string", maxLength: 120 } } },
        response: { 200: obj({ reports: { type: "array", items: summary }, next_cursor: nstr }) },
      },
      handler(req) {
        const q = req.query as { limit?: number; cursor?: string };
        const limit = q.limit ?? 50;
        let before = "9999";
        let beforeId = "~";
        if (q.cursor) {
          const [a, b] = Buffer.from(q.cursor, "base64url").toString("utf8").split("|");
          if (!a || !b || !/^\d{4}-/.test(a)) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
          before = a; beforeId = b;
        }
        const rows = ctx.db.prepare("SELECT id, period_from, period_to, generated_by, generated_at, sha256, ledger_seq FROM reports_report WHERE tenant_id=? AND (generated_at<? OR (generated_at=? AND id<?)) ORDER BY generated_at DESC, id DESC LIMIT ?")
          .all(ctx.tenant(req), before, before, beforeId, limit + 1) as Omit<Row, "data">[];
        const page = rows.slice(0, limit);
        const last = page[page.length - 1];
        return { reports: page, next_cursor: rows.length > limit && last ? Buffer.from(`${last.generated_at}|${last.id}`).toString("base64url") : null };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/reports/:id", role: "viewer",
      schema: { summary: "One stored report with its figures and whether its text still matches its recorded sha256 (viewer)", params: idParams, response: { 200: obj({ report: summary, intact: { type: "boolean" }, data: reportSchema }) } },
      handler(req) {
        const r = load(ctx.tenant(req), (req.params as { id: string }).id);
        const { data, ...rest } = r;
        return { report: rest, intact: isIntact(r), data: JSON.parse(data) as ReportData };
      },
    });

    const exported = (req: Parameters<typeof ctx.principal>[0], id: string, format: string, extra: Record<string, unknown> = {}) =>
      ctx.store.tx(() => { ctx.record(ctx.principal(req), "reports.exported", id, { format, ...extra }); });
    const intactOrRefuse = (r: Row) => {
      if (!isIntact(r)) throw new ServiceError(409, "report_altered", `Not exported. Report ${r.id} no longer matches the sha256 the signed ledger recorded when it was generated (ledger entry ${r.ledger_seq}); the stored copy was changed. An administrator should restore it from a backup.`);
    };

    ctx.route({
      method: "GET", url: "/v1/reports/:id/csv", role: "viewer",
      schema: { summary: "One table of a stored report as CSV (viewer); cells starting = + - @ are prefixed with '", params: idParams, querystring: { type: "object", additionalProperties: false, required: ["table"], properties: { table: { type: "string", minLength: 1, maxLength: 60, pattern: "^[a-z_]+$" } } }, response: { 200: { type: "string" } } },
      handler(req, reply: FastifyReply) {
        const r = load(ctx.tenant(req), (req.params as { id: string }).id);
        intactOrRefuse(r);
        const d = JSON.parse(r.data) as ReportData;
        const tbl = (req.query as { table: string }).table;
        const t = d.tables.find((x) => x.id === tbl);
        if (!t) throw new ServiceError(404, "not_found", `No table ${tbl} in this report. Tables: ${d.tables.map((x) => x.id).join(", ")}.`);
        if (t.unavailable) throw new ServiceError(404, "not_found", `Table ${tbl} is not in this report: ${t.unavailable}`);
        exported(req, r.id, "csv", { table: tbl });
        reply.type("text/csv; charset=utf-8").header("content-disposition", `attachment; filename="${r.id}-${tbl}.csv"`).header("x-content-type-options", "nosniff");
        return tableCsv(t);
      },
    });

    ctx.route({
      method: "GET", url: "/v1/reports/:id/html", role: "viewer",
      schema: { summary: "A stored report as one printable, self-contained page: no script, no external request (viewer)", params: idParams, response: { 200: { type: "string" } } },
      handler(req, reply: FastifyReply) {
        const r = load(ctx.tenant(req), (req.params as { id: string }).id);
        intactOrRefuse(r);
        exported(req, r.id, "html");
        reply.type("text/html; charset=utf-8").header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'").header("x-content-type-options", "nosniff");
        return reportHtml(JSON.parse(r.data) as ReportData, { id: r.id, sha256: r.sha256, ledgerSeq: r.ledger_seq, css: inlineConsoleCss(ctx.coreConfig.consoleDir) });
      },
    });
  },
});
