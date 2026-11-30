/**
 * F3 Cases. One case groups alerts, an immune response or a hunt finding with the hosts and users and the rules involved; it has an
 * owner, a status, tasks, comments and hand-offs. Every change is a ledger entry and the case's activity is read back from those
 * entries. Linked items are read by id from the tables of other features (never written). See notes/DASHBOARD_SPEC.md section 5.
 *
 * Integration: the alerts feature calls `features.get("cases").createFromAlert(...)` for POST /v1/alerts/:id/case.
 */
import { randomBytes } from "node:crypto";
import { ServiceError, defineFeature, type FeatureContext, type Principal } from "../runtime.ts";

const STATUSES = ["open", "investigating", "contained", "resolved", "closed"] as const;
const PRIORITIES = ["low", "medium", "high", "critical"] as const;
const OUTCOMES = ["true_positive", "benign", "false_positive", "undetermined"] as const;
const LINK_KINDS = ["alert", "response", "rule", "entity", "event", "hunt_finding", "response_action"] as const;
const SOURCES = ["alert", "response", "rule", "entity", "event", "hunt", "case", "task", "comment"] as const;
/** A case opened from alerts starts at the highest urgency among them (urgency, not the rule's own severity, says how soon a person must act). */
const URGENCY_PRIORITY: Record<string, string> = { critical: "critical", high: "high", medium: "medium", low: "low" };

const nowIso = () => new Date().toISOString();
const newId = (p: string) => `${p}_${randomBytes(6).toString("hex")}`;
const refuse = (status: number, code: string, message: string) => new ServiceError(status, code, message);
const who = (p: Principal) => p.person ?? p.label;
const NAME = /^[A-Za-z0-9._@\\-]{1,64}$/;
const likeEsc = (s: string) => s.replace(/[\\%_]/g, (c) => `\\${c}`);

const obj = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties }) as const;
const anyObj = { type: "object", additionalProperties: true } as const;
const nstr = { type: ["string", "null"] } as const;
const idParams = { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", pattern: "^case_[0-9a-f]{12}$" } } } as const;
const subParams = { type: "object", additionalProperties: false, required: ["id", "sub"], properties: { id: { type: "string", pattern: "^case_[0-9a-f]{12}$" }, sub: { type: "string", pattern: "^[a-z]{2,6}_[0-9a-f]{12}$" } } } as const;

interface CaseRow {
  id: string; number: number; title: string; status: string; priority: string; owner: string | null; created_by: string; outcome: string | null; lessons: string | null;
  rule_to_improve: string | null; waived_tasks: string | null; due_at: string | null; created_at: string; updated_at: string; closed_at: string | null;
  handoff_to: string | null; handoff_from: string | null; handoff_note: string | null; handoff_at: string | null;
}
interface LinkRow { id: string; kind: string; ref: string; added_by: string; added_at: string }
interface TaskRow { id: string; title: string; assignee: string | null; due_at: string | null; status: string; created_by: string; created_at: string; done_at: string | null }

const caseItem = obj({
  id: { type: "string" }, number: { type: "integer" }, title: { type: "string" }, status: { type: "string" }, priority: { type: "string" }, owner: nstr, created_by: { type: "string" },
  outcome: nstr, due_at: nstr, created_at: { type: "string" }, updated_at: { type: "string" }, closed_at: nstr, handoff_to: nstr, overdue: { type: "boolean" }, open_tasks: { type: "integer" }, links: { type: "integer" },
});
const caseFull = obj({
  id: { type: "string" }, number: { type: "integer" }, title: { type: "string" }, status: { type: "string" }, priority: { type: "string" }, owner: nstr, created_by: { type: "string" },
  outcome: nstr, lessons: nstr, rule_to_improve: nstr, waived_tasks: nstr, due_at: nstr, created_at: { type: "string" }, updated_at: { type: "string" }, closed_at: nstr,
  handoff_to: nstr, handoff_from: nstr, handoff_note: nstr, handoff_at: nstr, overdue: { type: "boolean" },
});

export default defineFeature({
  name: "cases",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    "cases.created", "cases.updated", "cases.closed", "cases.reopened", "cases.link_added", "cases.link_removed", "cases.task_created", "cases.task_updated",
    "cases.comment", "cases.handoff_requested", "cases.handoff_accepted", "cases.handoff_declined",
  ],
  migrations: "migrations",
  config: {},
  register(ctx) {
    const impl = make(ctx as FeatureContext);
    impls.set(ctx, impl);
    const T_ = (req: Parameters<typeof ctx.tenant>[0]) => ctx.tenant(req);
    const { db } = ctx;

    // ---- Overview tile: open cases and how many are past their due date
    ctx.overview.tile({
      id: "open_cases", title: "Open cases", role: "viewer",
      read(tenant) {
        const c = (sql: string, ...a: unknown[]) => Number((db.prepare(sql).get(...(a as never[])) as { c: number }).c);
        const open = c("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND status != 'closed'", tenant);
        const overdue = c("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND status != 'closed' AND due_at IS NOT NULL AND due_at < ?", tenant, nowIso());
        return { value: open, unit: "cases", state: overdue > 0 ? "attention" : "ok", detail: overdue ? `${overdue} past their due date.` : "None past their due date.", href: overdue ? "#/cases?tab=overdue" : "#/cases" };
      },
    });

    // ---- list -----------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "GET", url: "/v1/cases", role: "viewer",
      schema: {
        summary: "List cases (viewer)",
        querystring: {
          type: "object", additionalProperties: false,
          properties: {
            status: { anyOf: [{ type: "string", enum: [...STATUSES] }, { type: "array", maxItems: 5, items: { type: "string", enum: [...STATUSES] } }] },
            owner: { type: "string", maxLength: 64 }, priority: { type: "string", enum: [...PRIORITIES] }, outcome: { type: "string", enum: [...OUTCOMES] },
            q: { type: "string", maxLength: 200 }, entity: { type: "string", maxLength: 200 }, rule: { type: "string", maxLength: 80 },
            handoff_to: { type: "string", maxLength: 64 }, overdue: { type: "boolean" }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 },
          },
        },
        response: { 200: obj({ cases: { type: "array", items: caseItem }, counts: obj({ open: { type: "integer" }, handoffs: { type: "integer" }, overdue: { type: "integer" }, unassigned: { type: "integer" } }), next_cursor: nstr }) },
      },
      handler(req) {
        const t = T_(req);
        const q = req.query as Record<string, unknown>;
        const where = ["c.tenant_id=?"]; const args: any[] = [t];
        const st = q.status === undefined ? null : Array.isArray(q.status) ? (q.status as string[]) : [q.status as string];
        if (st) { where.push(`c.status IN (${st.map(() => "?").join(",")})`); args.push(...st); }
        if (typeof q.owner === "string") { if (q.owner === "unassigned") where.push("c.owner IS NULL"); else { where.push("c.owner=?"); args.push(q.owner); } }
        if (q.priority) { where.push("c.priority=?"); args.push(q.priority); }
        if (q.outcome) { where.push("c.outcome=?"); args.push(q.outcome); }
        if (typeof q.handoff_to === "string") { where.push("c.handoff_to=?"); args.push(q.handoff_to); }
        if (q.overdue === true) { where.push("c.status != 'closed' AND c.due_at IS NOT NULL AND c.due_at < ?"); args.push(nowIso()); }
        if (typeof q.q === "string" && q.q.trim()) { where.push("(c.title LIKE ? ESCAPE '\\' OR c.owner LIKE ? ESCAPE '\\' OR c.id=? OR CAST(c.number AS TEXT)=?)"); const l = `%${likeEsc(q.q.trim())}%`; args.push(l, l, q.q.trim(), q.q.trim().replace(/^#/, "")); }
        if (typeof q.entity === "string") { where.push("EXISTS (SELECT 1 FROM cases_link l WHERE l.tenant_id=c.tenant_id AND l.case_id=c.id AND l.kind='entity' AND l.ref=?)"); args.push(q.entity); }
        if (typeof q.rule === "string") { where.push("EXISTS (SELECT 1 FROM cases_link l WHERE l.tenant_id=c.tenant_id AND l.case_id=c.id AND l.kind='rule' AND l.ref=?)"); args.push(q.rule); }
        const limit = (q.limit as number | undefined) ?? 50;
        const offset = q.cursor ? impl.decodeCursor(q.cursor as string) : 0;
        const rows = db.prepare(`SELECT c.*, (SELECT COUNT(*) FROM cases_task k WHERE k.tenant_id=c.tenant_id AND k.case_id=c.id AND k.status='open') open_tasks, (SELECT COUNT(*) FROM cases_link l WHERE l.tenant_id=c.tenant_id AND l.case_id=c.id) links
          FROM cases_case c WHERE ${where.join(" AND ")} ORDER BY CASE c.status WHEN 'closed' THEN 1 ELSE 0 END, CASE c.priority WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, c.updated_at DESC, c.id LIMIT ? OFFSET ?`).all(...args, limit + 1, offset) as unknown as (CaseRow & { open_tasks: number; links: number })[];
        const page = rows.slice(0, limit);
        const now = nowIso();
        const one = (sql: string, ...a: any[]) => (db.prepare(sql).get(...a) as { c: number }).c;
        return {
          cases: page.map((r) => ({ id: r.id, number: r.number, title: r.title, status: r.status, priority: r.priority, owner: r.owner, created_by: r.created_by, outcome: r.outcome, due_at: r.due_at, created_at: r.created_at, updated_at: r.updated_at, closed_at: r.closed_at, handoff_to: r.handoff_to, overdue: impl.isOverdue(r, now), open_tasks: r.open_tasks, links: r.links })),
          counts: {
            open: one("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND status != 'closed'", t), handoffs: one("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND handoff_to IS NOT NULL", t),
            overdue: one("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND status != 'closed' AND due_at IS NOT NULL AND due_at < ?", t, now), unassigned: one("SELECT COUNT(*) c FROM cases_case WHERE tenant_id=? AND status != 'closed' AND owner IS NULL", t),
          },
          next_cursor: rows.length > limit ? impl.encodeCursor(offset + limit) : null,
        };
      },
    });

    // ---- create ---------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/cases", role: "analyst",
      schema: {
        summary: "Create a case from alerts, a response, a hunt finding or events (analyst)",
        body: {
          type: "object", additionalProperties: false, required: ["title", "source"],
          properties: {
            title: { type: "string", minLength: 3, maxLength: 200 }, priority: { type: "string", enum: [...PRIORITIES] },
            source: {
              type: "object", additionalProperties: false, minProperties: 1, maxProperties: 1,
              properties: {
                alert_ids: { type: "array", minItems: 1, maxItems: 50, uniqueItems: true, items: { type: "string", pattern: "^[a-z]{2,6}_[0-9a-f]{12}$" } },
                response_id: { type: "string", minLength: 1, maxLength: 64 }, hunt_finding_id: { type: "string", minLength: 1, maxLength: 64 },
                event_ids: { type: "array", minItems: 1, maxItems: 200, uniqueItems: true, items: { type: "string", minLength: 1, maxLength: 64 } },
              },
            },
          },
        },
        response: { 201: obj({ id: { type: "string" }, number: { type: "integer" }, links: { type: "integer" } }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        const b = req.body as { title: string; priority?: string; source: { alert_ids?: string[]; response_id?: string; hunt_finding_id?: string; event_ids?: string[] } };
        const out = impl.create(T_(req), p, { title: b.title.trim(), priority: b.priority, source: b.source, note: null });
        reply.status(201);
        return out;
      },
    });

    // ---- read -----------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "GET", url: "/v1/cases/:id", role: "viewer",
      schema: {
        summary: "One case with its links, tasks, comments, timeline and activity (viewer)", params: idParams,
        response: { 200: obj({ case: caseFull, links: { type: "array", items: anyObj }, rules: { type: "array", items: anyObj }, tasks: { type: "array", items: anyObj }, comments: { type: "array", items: anyObj }, timeline: { type: "array", items: anyObj }, activity: { type: "array", items: anyObj }, nudge: nstr }) },
      },
      handler(req) {
        const t = T_(req); const id = (req.params as { id: string }).id;
        const c = impl.load(t, id);
        const links = impl.links(t, id);
        const rules = impl.ruleSummaries(links);
        let nudge: string | null = null;
        if (c.outcome === "true_positive") {
          const shadow = rules.filter((r) => r.exists && r.ring === "shadow");
          if (shadow.length) nudge = `This case taught a rule that is not enforced yet: ${shadow.map((r) => r.title ?? r.id).join(", ")}.`;
        }
        return { case: impl.caseView(c), links: impl.linkViews(links), rules, tasks: impl.tasks(t, id), comments: impl.comments(t, id), timeline: impl.timeline(t, c, links), activity: impl.activity(t, id), nudge };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/cases/:id/timeline", role: "viewer",
      schema: { summary: "The case's merged, time-ordered timeline (viewer)", params: idParams, querystring: { type: "object", additionalProperties: false, properties: { source: { type: "string", enum: [...SOURCES] } } }, response: { 200: obj({ timeline: { type: "array", items: anyObj } }) } },
      handler(req) {
        const t = T_(req); const id = (req.params as { id: string }).id;
        const src = (req.query as { source?: string }).source;
        const rows = impl.timeline(t, impl.load(t, id), impl.links(t, id));
        return { timeline: src ? rows.filter((r) => r.source === src) : rows };
      },
    });

    // ---- update ---------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "PATCH", url: "/v1/cases/:id", role: "analyst",
      schema: {
        summary: "Change status, priority, title, due date or owner; close with an outcome (analyst; reassigning someone else's case is an admin's)", params: idParams,
        body: {
          type: "object", additionalProperties: false, minProperties: 1,
          properties: {
            status: { type: "string", enum: [...STATUSES] }, priority: { type: "string", enum: [...PRIORITIES] }, title: { type: "string", minLength: 3, maxLength: 200 },
            owner: { type: ["string", "null"], maxLength: 64 }, due_at: { type: ["string", "null"], maxLength: 40 },
            outcome: { type: "string", enum: [...OUTCOMES] }, lessons: { type: "string", maxLength: 4000 }, rule_to_improve: { type: ["string", "null"], maxLength: 80 },
            waive_tasks: { type: "boolean" }, waive_reason: { type: "string", maxLength: 500 },
          },
        },
        response: { 200: obj({ case: caseFull }) },
      },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
        return { case: impl.caseView(impl.update(t, p, id, req.body as Record<string, unknown>)) };
      },
    });

    // ---- links ----------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/cases/:id/links", role: "analyst",
      schema: {
        summary: "Link an alert, response, rule, entity (host:name or user:name), event, hunt finding or response action (analyst)", params: idParams,
        body: obj({ kind: { type: "string", enum: [...LINK_KINDS] }, ref: { type: "string", minLength: 1, maxLength: 200 } }),
        response: { 201: obj({ id: { type: "string" }, kind: { type: "string" }, ref: { type: "string" } }) },
      },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
        const b = req.body as { kind: string; ref: string };
        const out = impl.addLink(t, p, id, b.kind, b.ref.trim());
        reply.status(201);
        return out;
      },
    });
    ctx.route({
      method: "DELETE", url: "/v1/cases/:id/links/:sub", role: "analyst",
      schema: { summary: "Remove a link (analyst)", params: subParams, response: { 200: obj({ removed: { type: "string" } }) } },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req); const { id, sub } = req.params as { id: string; sub: string };
        return impl.removeLink(t, p, id, sub);
      },
    });

    // ---- tasks ----------------------------------------------------------------------------------------------------------
    const taskItem = obj({ id: { type: "string" }, title: { type: "string" }, assignee: nstr, due_at: nstr, status: { type: "string" }, created_by: { type: "string" }, created_at: { type: "string" }, done_at: nstr });
    ctx.route({
      method: "POST", url: "/v1/cases/:id/tasks", role: "analyst",
      schema: { summary: "Add a task (analyst)", params: idParams, body: { type: "object", additionalProperties: false, required: ["title"], properties: { title: { type: "string", minLength: 3, maxLength: 300 }, assignee: { type: ["string", "null"], maxLength: 64 }, due_at: { type: ["string", "null"], maxLength: 40 } } }, response: { 201: taskItem } },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
        const out = impl.addTask(t, p, id, req.body as { title: string; assignee?: string | null; due_at?: string | null });
        reply.status(201);
        return out;
      },
    });
    ctx.route({
      method: "PATCH", url: "/v1/cases/:id/tasks/:sub", role: "analyst",
      schema: { summary: "Change a task: title, assignee, due date, done or open (analyst)", params: subParams, body: { type: "object", additionalProperties: false, minProperties: 1, properties: { title: { type: "string", minLength: 3, maxLength: 300 }, assignee: { type: ["string", "null"], maxLength: 64 }, due_at: { type: ["string", "null"], maxLength: 40 }, status: { type: "string", enum: ["open", "done"] } } }, response: { 200: taskItem } },
      handler(req) {
        const t = T_(req); const p = ctx.principal(req); const { id, sub } = req.params as { id: string; sub: string };
        return impl.updateTask(t, p, id, sub, req.body as Record<string, unknown>);
      },
    });

    // ---- comments -------------------------------------------------------------------------------------------------------
    ctx.route({
      method: "POST", url: "/v1/cases/:id/comments", role: "analyst",
      schema: {
        summary: "Add a comment. Comments are never edited: `supersedes` adds a new entry that replaces an earlier one in view (analyst)", params: idParams,
        body: { type: "object", additionalProperties: false, required: ["body"], properties: { body: { type: "string", minLength: 1, maxLength: 4000 }, supersedes: { type: "string", pattern: "^[a-z]{2,6}_[0-9a-f]{12}$" } } },
        response: { 201: obj({ id: { type: "string" }, author: { type: "string" }, body: { type: "string" }, supersedes: nstr, created_at: { type: "string" } }) },
      },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
        const b = req.body as { body: string; supersedes?: string };
        const out = impl.addComment(t, p, id, b.body.trim(), b.supersedes ?? null);
        reply.status(201);
        return out;
      },
    });

    // ---- hand-off -------------------------------------------------------------------------------------------------------
    const handoffOut = obj({ case: caseFull });
    ctx.route({
      method: "POST", url: "/v1/cases/:id/handoff", role: "analyst",
      schema: { summary: "Hand the case to another person with a note; the owner changes only when they accept (the owner, or an admin)", params: idParams, body: obj({ to: { type: "string", minLength: 1, maxLength: 64 }, note: { type: "string", minLength: 3, maxLength: 1000 } }), response: { 202: handoffOut } },
      handler(req, reply) {
        const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
        const b = req.body as { to: string; note: string };
        const c = impl.handoff(t, p, id, b.to.trim(), b.note.trim());
        reply.status(202);
        return { case: impl.caseView(c) };
      },
    });
    for (const verb of ["accept", "decline"] as const) {
      ctx.route({
        method: "POST", url: `/v1/cases/:id/handoff/${verb}`, role: "analyst",
        schema: { summary: `${verb === "accept" ? "Accept" : "Decline"} a hand-off (only the person it was offered to)`, params: idParams, body: { type: "object", additionalProperties: false, properties: { note: { type: "string", maxLength: 1000 } } }, response: { 200: handoffOut } },
        handler(req) {
          const t = T_(req); const p = ctx.principal(req); const id = (req.params as { id: string }).id;
          return { case: impl.caseView(impl.answerHandoff(t, p, id, verb, ((req.body ?? {}) as { note?: string }).note?.trim() ?? "")) };
        },
      });
    }

    // ---- people the console can offer ----------------------------------------------------------------------------------
    ctx.route({
      method: "GET", url: "/v1/cases/people", role: "viewer",
      schema: { summary: "People a case or task can be given to (from identity)", response: { 200: obj({ people: { type: "array", items: obj({ person: { type: "string" }, display: { type: "string" }, role: { type: "string" } }) }, source: { type: "string" } }) } },
      handler(req) { const l = impl.assignable(T_(req)); return { people: l ?? [], source: l ? "identity" : "none" }; },
    });
  },
  api(ctx) { return impls.get(ctx) ?? {}; },
});

const impls = new WeakMap<object, ReturnType<typeof make>>();

function make(ctx: FeatureContext) {
  const db = ctx.db;
  const sel = <R,>(sql: string, ...a: any[]) => db.prepare(sql).all(...a) as unknown as R[];
  const one = <R,>(sql: string, ...a: any[]) => db.prepare(sql).get(...a) as unknown as R | undefined;
  const safe = <R,>(f: () => R, d: R): R => { try { return f(); } catch { return d; } };

  const encodeCursor = (n: number) => Buffer.from(String(n)).toString("base64url");
  const decodeCursor = (c: string) => { const n = /^[A-Za-z0-9_-]{1,12}$/.test(c) ? Number(Buffer.from(c, "base64url").toString()) : NaN; if (!Number.isInteger(n) || n < 0 || n > 1_000_000) throw refuse(400, "bad_cursor", "Rejected. That cursor is not one this service issued."); return n; };
  const isOverdue = (c: { status: string; due_at: string | null }, now: string) => c.status !== "closed" && !!c.due_at && c.due_at < now;

  function assignable(tenant: string): { person: string; display: string; role: string }[] | null {
    try { return db.prepare("SELECT person, display, role FROM identity_people WHERE tenant_id=? AND status='active' AND automation=0 AND role IN ('analyst','approver','admin') ORDER BY person").all(tenant) as { person: string; display: string; role: string }[]; } catch { return null; }
  }
  /** A person a case, task or hand-off may name: an active analyst or above when identity is present; any well-formed name when it is not. */
  function checkPerson(tenant: string, name: string, what: string): void {
    if (!NAME.test(name)) throw refuse(400, "rejected", `Rejected. "${name.slice(0, 40)}" is not a valid person name, so ${what} was not set.`);
    const l = assignable(tenant);
    if (l && !l.some((x) => x.person === name)) throw refuse(400, "rejected", `Rejected. ${name} is not an active analyst, approver or admin, so ${what} was not set. Ask an admin to add them.`);
  }
  const checkDate = (v: string | null | undefined, what: string) => {
    if (v === null || v === undefined) return null;
    if (!/^\d{4}-\d{2}-\d{2}(T[\d:.]+(Z|[+-]\d{2}:\d{2})?)?$/.test(v) || Number.isNaN(Date.parse(v))) throw refuse(400, "rejected", `Rejected. ${what} must be a date such as 2026-12-01 or an ISO time.`);
    return new Date(v).toISOString();
  };

  function load(tenant: string, id: string): CaseRow {
    const r = one<CaseRow>("SELECT * FROM cases_case WHERE tenant_id=? AND id=?", tenant, id);
    if (!r) throw refuse(404, "not_found", `Not found. There is no case ${id}.`);
    return r;
  }
  const caseView = (c: CaseRow) => ({ id: c.id, number: c.number, title: c.title, status: c.status, priority: c.priority, owner: c.owner, created_by: c.created_by, outcome: c.outcome, lessons: c.lessons, rule_to_improve: c.rule_to_improve, waived_tasks: c.waived_tasks, due_at: c.due_at, created_at: c.created_at, updated_at: c.updated_at, closed_at: c.closed_at, handoff_to: c.handoff_to, handoff_from: c.handoff_from, handoff_note: c.handoff_note, handoff_at: c.handoff_at, overdue: isOverdue(c, nowIso()) });
  const links = (tenant: string, id: string) => sel<LinkRow>("SELECT id, kind, ref, added_by, added_at FROM cases_link WHERE tenant_id=? AND case_id=? ORDER BY added_at, rowid", tenant, id);
  const tasks = (tenant: string, id: string) => sel<TaskRow>("SELECT id, title, assignee, due_at, status, created_by, created_at, done_at FROM cases_task WHERE tenant_id=? AND case_id=? ORDER BY created_at, rowid", tenant, id);
  function comments(tenant: string, id: string) {
    const rows = sel<{ id: string; author: string; body: string; supersedes: string | null; created_at: string }>("SELECT id, author, body, supersedes, created_at FROM cases_comment WHERE tenant_id=? AND case_id=? ORDER BY created_at, rowid", tenant, id);
    const replaced = new Set(rows.filter((r) => r.supersedes).map((r) => r.supersedes!));
    return rows.map((r) => ({ ...r, superseded: replaced.has(r.id) }));
  }
  function mustBeOpen(c: CaseRow, what: string) {
    if (c.status === "closed") throw refuse(409, "case_closed", `Not done. Case #${c.number} is closed, so ${what}. Reopen it first (set its status to open or investigating).`);
  }
  const touch = (tenant: string, id: string, at: string) => db.prepare("UPDATE cases_case SET updated_at=? WHERE tenant_id=? AND id=?").run(at, tenant, id);

  // ---- link resolution (read other features by id) --------------------------------------------------------------------
  const eventEntities = (events: { event: unknown }[]) => {
    const out = new Set<string>();
    for (const e of events) {
      const ev = e.event as Record<string, unknown>;
      if (typeof ev.Computer === "string" && ev.Computer.trim()) out.add(`host:${ev.Computer.trim().slice(0, 150)}`);
      if (typeof ev.User === "string" && ev.User.trim()) out.add(`user:${ev.User.trim().slice(0, 150)}`);
    }
    return [...out];
  };
  const eventTs = (ev: Record<string, unknown>, fallback: string) => {
    const u = typeof ev.UtcTime === "string" ? ev.UtcTime.trim() : "";
    const d = new Date(/[zZ]|[+-]\d\d:?\d\d$/.test(u) ? u.replace(" ", "T") : `${u.replace(" ", "T")}Z`);
    return Number.isNaN(d.getTime()) ? fallback : d.toISOString();
  };
  const ruleExists = (id: string) => !!safe(() => one("SELECT 1 x FROM rules WHERE id=?", id), undefined);

  interface Pending { kind: string; ref: string }
  function resolveSource(tenant: string, source: { alert_ids?: string[]; response_id?: string; hunt_finding_id?: string; event_ids?: string[] }): { links: Pending[]; urgency: string | null; label: string } {
    const out: Pending[] = [];
    let urgency: string | null = null; let label = "";
    const add = (kind: string, ref: string) => { if (!out.some((x) => x.kind === kind && x.ref === ref)) out.push({ kind, ref }); };
    const events = (ids: string[]) => {
      const found = ctx.facade.eventsByIds(ids);
      for (const e of found.slice(0, 20)) add("event", e.id);
      for (const r of eventEntities(found)) add("entity", r);
      return found;
    };
    if (source.alert_ids) {
      const rank = ["low", "medium", "high", "critical"];
      for (const aid of source.alert_ids) {
        const a = safe(() => one<{ id: string; rule_id: string; host: string; response_id: string | null; urgency: string }>("SELECT id, rule_id, host, response_id, urgency FROM alerts_alert WHERE tenant_id=? AND id=?", tenant, aid), undefined);
        if (!a) throw refuse(404, "not_found", `Not created. There is no alert ${aid}.`);
        add("alert", a.id); add("rule", a.rule_id);
        if (a.host) add("entity", `host:${a.host}`);
        if (a.response_id) add("response", a.response_id);
        if (!urgency || rank.indexOf(a.urgency) > rank.indexOf(urgency)) urgency = a.urgency;
        const ids = sel<{ event_id: string }>("SELECT event_id FROM alerts_hit WHERE tenant_id=? AND alert_id=? ORDER BY ts LIMIT 20", tenant, aid).map((r) => r.event_id);
        if (ids.length) events(ids);
      }
      label = source.alert_ids.length === 1 ? `alert ${source.alert_ids[0]}` : `${source.alert_ids.length} alerts`;
    } else if (source.response_id) {
      const r = safe(() => one<{ id: string; rule_id: string | null; event_ids: string }>("SELECT id, rule_id, event_ids FROM responses WHERE id=?", source.response_id), undefined);
      if (!r) throw refuse(404, "not_found", `Not created. There is no immune response ${source.response_id}.`);
      add("response", r.id);
      if (r.rule_id && ruleExists(r.rule_id)) add("rule", r.rule_id);
      for (const x of safe(() => sel<{ id: string }>("SELECT id FROM rules WHERE response_id=?", r.id), [])) add("rule", x.id);
      events(safe(() => JSON.parse(r.event_ids) as string[], []).slice(0, 200));
      label = `response ${r.id}`;
    } else if (source.hunt_finding_id) {
      const f = safe(() => one<{ id: string; event_ids: string; response_id: string | null }>("SELECT id, event_ids, response_id FROM hunts_finding WHERE tenant_id=? AND id=?", tenant, source.hunt_finding_id), undefined);
      if (!f) throw refuse(404, "not_found", `Not created. There is no hunt finding ${source.hunt_finding_id}.`);
      add("hunt_finding", f.id);
      if (f.response_id) add("response", f.response_id);
      events(safe(() => JSON.parse(f.event_ids) as string[], []).slice(0, 200));
      label = `hunt finding ${f.id}`;
    } else if (source.event_ids) {
      const found = events(source.event_ids);
      if (found.length !== source.event_ids.length) throw refuse(404, "not_found", `Not created. ${source.event_ids.length - found.length} of the events are not stored here.`);
      label = `${found.length} events`;
    } else throw refuse(400, "rejected", "Rejected. Name one source: alert_ids, response_id, hunt_finding_id or event_ids.");
    return { links: out, urgency, label };
  }

  function insertLink(tenant: string, caseId: string, l: Pending, by: string, at: string): boolean {
    const r = db.prepare("INSERT OR IGNORE INTO cases_link (tenant_id, id, case_id, kind, ref, added_by, added_at) VALUES (?,?,?,?,?,?,?)").run(tenant, newId("cl"), caseId, l.kind, l.ref, by, at);
    return r.changes > 0;
  }

  function create(tenant: string, p: Principal, a: { title: string; priority?: string | undefined; source: { alert_ids?: string[]; response_id?: string; hunt_finding_id?: string; event_ids?: string[] }; note: string | null }): { id: string; number: number; links: number } {
    const src = resolveSource(tenant, a.source);
    const priority = a.priority ?? (src.urgency ? URGENCY_PRIORITY[src.urgency] ?? "medium" : "medium");
    const id = newId("case"); const at = nowIso(); const by = who(p);
    const number = ctx.store.tx(() => {
      const n = (one<{ n: number }>("SELECT COALESCE(MAX(number),0)+1 n FROM cases_case WHERE tenant_id=?", tenant))!.n;
      db.prepare("INSERT INTO cases_case (tenant_id, id, number, title, status, priority, owner, created_by, created_at, updated_at) VALUES (?,?,?,?,'open',?,?,?,?,?)").run(tenant, id, n, a.title, priority, by, by, at, at);
      for (const l of src.links) insertLink(tenant, id, l, by, at);
      if (a.note) db.prepare("INSERT INTO cases_comment (tenant_id, id, case_id, author, body, supersedes, created_at) VALUES (?,?,?,?,?,NULL,?)").run(tenant, newId("cm"), id, by, `Opened from ${src.label}: ${a.note}`, at);
      ctx.record(p, "cases.created", id, { number: n, title: a.title, priority, owner: by, source: a.source, links: src.links.length, reason: a.note });
      return n;
    });
    return { id, number, links: src.links.length };
  }

  // ---- update ---------------------------------------------------------------------------------------------------------
  function update(tenant: string, p: Principal, id: string, b: Record<string, unknown>): CaseRow {
    const c = load(tenant, id);
    const by = who(p); const at = nowIso();
    const changes: { field: string; from: unknown; to: unknown }[] = [];
    const set: Record<string, unknown> = {};
    const change = (field: string, to: unknown) => { const from = (c as unknown as Record<string, unknown>)[field] ?? null; if (from !== to) { changes.push({ field, from, to }); set[field] = to; } };

    const wantStatus = b.status as string | undefined;
    const reopening = c.status === "closed" && !!wantStatus && wantStatus !== "closed";
    if (c.status === "closed" && !reopening) throw refuse(409, "case_closed", `Not changed. Case #${c.number} is closed. Reopen it by setting its status to open or investigating.`);
    if (b.owner !== undefined) {
      const to = b.owner as string | null;
      if (to !== c.owner) {
        const admin = p.role === "admin";
        const claim = to === by && !c.owner;
        if (!admin && !claim) throw refuse(403, "forbidden", `Not reassigned. Only an admin can give or take a case from someone else, and you can claim only an unowned one. Ask an admin, or use a hand-off to ${to ?? "someone"}.`);
        if (to !== null) checkPerson(tenant, to, "the owner");
        change("owner", to);
        if (c.handoff_to) { change("handoff_to", null); change("handoff_note", null); change("handoff_from", null); change("handoff_at", null); }
      }
    }
    if (b.title !== undefined) change("title", (b.title as string).trim());
    if (b.priority !== undefined) change("priority", b.priority);
    if (b.due_at !== undefined) change("due_at", checkDate(b.due_at as string | null, "The due date"));

    let closing = false;
    if (wantStatus && wantStatus !== c.status) {
      if (wantStatus === "closed") {
        closing = true;
        const outcome = (b.outcome as string | undefined) ?? c.outcome;
        const lessons = ((b.lessons as string | undefined) ?? c.lessons ?? "").trim();
        if (!outcome) throw refuse(400, "outcome_required", "Not closed. A case closes with an outcome: true_positive, benign, false_positive or undetermined.");
        if (lessons.length < 20) throw refuse(400, "lessons_required", "Not closed. Say what the case taught in at least 20 characters, so the next analyst learns from it.");
        if (c.handoff_to) throw refuse(409, "handoff_pending", `Not closed. A hand-off to ${c.handoff_to} is waiting. Have them accept or decline it first.`);
        const open = tasks(tenant, id).filter((t) => t.status === "open");
        let waived: string | null = null;
        if (open.length) {
          const reason = ((b.waive_reason as string | undefined) ?? "").trim();
          if (b.waive_tasks !== true || reason.length < 3) throw refuse(409, "open_tasks", `Not closed. ${open.length} ${open.length === 1 ? "task is" : "tasks are"} still open. Finish them, or close with waive_tasks and a reason.`);
          waived = `${open.length} open: ${reason}`;
        }
        const rule = b.rule_to_improve === undefined ? c.rule_to_improve : (b.rule_to_improve as string | null);
        if (rule && !ruleExists(rule)) throw refuse(400, "rejected", `Not closed. The rule to improve, ${rule.slice(0, 40)}, does not exist.`);
        change("outcome", outcome); change("lessons", lessons); change("rule_to_improve", rule); change("waived_tasks", waived); change("closed_at", at);
      } else if (reopening) {
        change("closed_at", null);
      }
      change("status", wantStatus);
    } else if (b.outcome !== undefined || b.lessons !== undefined || b.rule_to_improve !== undefined || b.waive_tasks !== undefined) {
      throw refuse(400, "rejected", "Rejected. Outcome, lessons and the rule to improve are set when the case is closed, in the same change that sets its status to closed.");
    }
    if (!changes.length) throw refuse(400, "rejected", "Nothing changed. Those values are already set.");
    ctx.store.tx(() => {
      const cols = Object.keys(set);
      db.prepare(`UPDATE cases_case SET ${cols.map((k) => `${k}=?`).join(", ")}, updated_at=? WHERE tenant_id=? AND id=?`).run(...cols.map((k) => set[k] as never), at, tenant, id);
      const kind = closing ? "cases.closed" : reopening ? "cases.reopened" : "cases.updated";
      ctx.record(p, kind, id, { number: c.number, changes });
    });
    return load(tenant, id);
  }

  // ---- links ----------------------------------------------------------------------------------------------------------
  function addLink(tenant: string, p: Principal, id: string, kind: string, ref: string) {
    const c = load(tenant, id); mustBeOpen(c, "nothing can be linked to it");
    const bad = (m: string) => refuse(404, "not_found", `Not linked. ${m}`);
    if (kind === "alert" && !safe(() => one("SELECT 1 x FROM alerts_alert WHERE tenant_id=? AND id=?", tenant, ref), undefined)) throw bad(`There is no alert ${ref.slice(0, 40)}.`);
    if (kind === "response" && !safe(() => one("SELECT 1 x FROM responses WHERE id=?", ref), undefined)) throw bad(`There is no immune response ${ref.slice(0, 40)}.`);
    if (kind === "rule" && !ruleExists(ref)) throw bad(`There is no rule ${ref.slice(0, 40)}.`);
    if (kind === "hunt_finding" && !safe(() => one("SELECT 1 x FROM hunts_finding WHERE tenant_id=? AND id=?", tenant, ref), undefined)) throw bad(`There is no hunt finding ${ref.slice(0, 40)}.`);
    if (kind === "event" && ctx.facade.eventsByIds([ref]).length === 0) throw bad(`There is no stored event ${ref.slice(0, 40)}.`);
    if (kind === "entity" && !/^(host|user):.{1,190}$/.test(ref)) throw refuse(400, "rejected", "Rejected. An entity link is host:<name> or user:<name>.");
    if (kind === "response_action" && !/^[A-Za-z0-9_.:\-]{1,120}$/.test(ref)) throw refuse(400, "rejected", "Rejected. A response action link is the response id and step, such as resp_1:2.");
    const lid = newId("cl"); const at = nowIso();
    ctx.store.tx(() => {
      const r = db.prepare("INSERT OR IGNORE INTO cases_link (tenant_id, id, case_id, kind, ref, added_by, added_at) VALUES (?,?,?,?,?,?,?)").run(tenant, lid, id, kind, ref, who(p), at);
      if (!r.changes) throw refuse(409, "already_linked", `Not linked. Case #${c.number} already has that ${kind.replace("_", " ")}.`);
      touch(tenant, id, at);
      ctx.record(p, "cases.link_added", id, { number: c.number, link_id: lid, kind, ref });
    });
    return { id: lid, kind, ref };
  }
  function removeLink(tenant: string, p: Principal, id: string, lid: string) {
    const c = load(tenant, id); mustBeOpen(c, "its links cannot change");
    const l = one<LinkRow>("SELECT id, kind, ref, added_by, added_at FROM cases_link WHERE tenant_id=? AND case_id=? AND id=?", tenant, id, lid);
    if (!l) throw refuse(404, "not_found", `Not found. Case #${c.number} has no link ${lid}.`);
    ctx.store.tx(() => {
      db.prepare("DELETE FROM cases_link WHERE tenant_id=? AND id=?").run(tenant, lid);
      touch(tenant, id, nowIso());
      ctx.record(p, "cases.link_removed", id, { number: c.number, link_id: lid, kind: l.kind, ref: l.ref });
    });
    return { removed: lid };
  }

  // ---- tasks ----------------------------------------------------------------------------------------------------------
  function addTask(tenant: string, p: Principal, id: string, b: { title: string; assignee?: string | null; due_at?: string | null }): TaskRow {
    const c = load(tenant, id); mustBeOpen(c, "tasks cannot be added");
    if (b.assignee) checkPerson(tenant, b.assignee, "the assignee");
    const due = checkDate(b.due_at, "The due date");
    const row: TaskRow = { id: newId("ct"), title: b.title.trim(), assignee: b.assignee ?? null, due_at: due, status: "open", created_by: who(p), created_at: nowIso(), done_at: null };
    ctx.store.tx(() => {
      db.prepare("INSERT INTO cases_task (tenant_id, id, case_id, title, assignee, due_at, status, created_by, created_at) VALUES (?,?,?,?,?,?,'open',?,?)").run(tenant, row.id, id, row.title, row.assignee, row.due_at, row.created_by, row.created_at);
      touch(tenant, id, row.created_at);
      ctx.record(p, "cases.task_created", id, { number: c.number, task_id: row.id, title: row.title, assignee: row.assignee, due_at: row.due_at });
    });
    return row;
  }
  function updateTask(tenant: string, p: Principal, id: string, tid: string, b: Record<string, unknown>): TaskRow {
    const c = load(tenant, id); mustBeOpen(c, "its tasks cannot change");
    const t = one<TaskRow>("SELECT id, title, assignee, due_at, status, created_by, created_at, done_at FROM cases_task WHERE tenant_id=? AND case_id=? AND id=?", tenant, id, tid);
    if (!t) throw refuse(404, "not_found", `Not found. Case #${c.number} has no task ${tid}.`);
    const changes: { field: string; from: unknown; to: unknown }[] = []; const next = { ...t }; const at = nowIso();
    const ch = (f: keyof TaskRow, to: unknown) => { if (next[f] !== to) { changes.push({ field: f, from: next[f], to }); (next as Record<string, unknown>)[f] = to; } };
    if (b.title !== undefined) ch("title", (b.title as string).trim());
    if (b.assignee !== undefined) { if (b.assignee) checkPerson(tenant, b.assignee as string, "the assignee"); ch("assignee", b.assignee); }
    if (b.due_at !== undefined) ch("due_at", checkDate(b.due_at as string | null, "The due date"));
    if (b.status !== undefined && b.status !== t.status) { ch("status", b.status); ch("done_at", b.status === "done" ? at : null); }
    if (!changes.length) throw refuse(400, "rejected", "Nothing changed. Those values are already set.");
    ctx.store.tx(() => {
      db.prepare("UPDATE cases_task SET title=?, assignee=?, due_at=?, status=?, done_at=? WHERE tenant_id=? AND id=?").run(next.title, next.assignee, next.due_at, next.status, next.done_at, tenant, tid);
      touch(tenant, id, at);
      ctx.record(p, "cases.task_updated", id, { number: c.number, task_id: tid, title: next.title, changes });
    });
    return next;
  }

  // ---- comments -------------------------------------------------------------------------------------------------------
  function addComment(tenant: string, p: Principal, id: string, body: string, supersedes: string | null) {
    const c = load(tenant, id);
    if (supersedes) {
      const o = one<{ author: string }>("SELECT author FROM cases_comment WHERE tenant_id=? AND case_id=? AND id=?", tenant, id, supersedes);
      if (!o) throw refuse(404, "not_found", `Not found. Case #${c.number} has no comment ${supersedes}.`);
      if (o.author !== who(p) && p.role !== "admin") throw refuse(403, "forbidden", "Not added. Only the author, or an admin, can replace a comment. The original stays in the history either way.");
    }
    const row = { id: newId("cm"), author: who(p), body, supersedes, created_at: nowIso() };
    ctx.store.tx(() => {
      db.prepare("INSERT INTO cases_comment (tenant_id, id, case_id, author, body, supersedes, created_at) VALUES (?,?,?,?,?,?,?)").run(tenant, row.id, id, row.author, row.body, row.supersedes, row.created_at);
      touch(tenant, id, row.created_at);
      ctx.record(p, "cases.comment", id, { number: c.number, comment_id: row.id, supersedes, length: body.length });
    });
    return row;
  }

  // ---- hand-off -------------------------------------------------------------------------------------------------------
  function handoff(tenant: string, p: Principal, id: string, to: string, note: string): CaseRow {
    const c = load(tenant, id); mustBeOpen(c, "it cannot be handed off");
    const by = who(p);
    if (c.owner !== by && p.role !== "admin") throw refuse(403, "forbidden", `Not handed off. Only the owner (${c.owner ?? "nobody"}) or an admin can hand a case over.`);
    if (to === c.owner) throw refuse(400, "rejected", `Rejected. ${to} already owns case #${c.number}.`);
    if (c.handoff_to) throw refuse(409, "handoff_pending", `Not handed off. A hand-off to ${c.handoff_to} is already waiting for an answer.`);
    checkPerson(tenant, to, "the hand-off");
    const at = nowIso();
    ctx.store.tx(() => {
      db.prepare("UPDATE cases_case SET handoff_to=?, handoff_from=?, handoff_note=?, handoff_at=?, updated_at=? WHERE tenant_id=? AND id=?").run(to, c.owner ?? by, note, at, at, tenant, id);
      ctx.record(p, "cases.handoff_requested", id, { number: c.number, from: c.owner, to, note });
    });
    return load(tenant, id);
  }
  function answerHandoff(tenant: string, p: Principal, id: string, verb: "accept" | "decline", note: string): CaseRow {
    const c = load(tenant, id);
    if (!c.handoff_to) throw refuse(409, "no_handoff", `Nothing to answer. Case #${c.number} has no hand-off waiting.`);
    if (c.handoff_to !== who(p)) throw refuse(403, "forbidden", `Not ${verb}ed. The hand-off is to ${c.handoff_to}; only they can answer it. An admin who wants to move the case can reassign it.`);
    const at = nowIso();
    ctx.store.tx(() => {
      if (verb === "accept") {
        db.prepare("UPDATE cases_case SET owner=?, handoff_to=NULL, handoff_from=NULL, handoff_note=NULL, handoff_at=NULL, updated_at=? WHERE tenant_id=? AND id=?").run(c.handoff_to, at, tenant, id);
        ctx.record(p, "cases.handoff_accepted", id, { number: c.number, from: c.handoff_from, to: c.handoff_to, owner: { from: c.owner, to: c.handoff_to }, request_note: c.handoff_note, note });
      } else {
        db.prepare("UPDATE cases_case SET handoff_to=NULL, handoff_from=NULL, handoff_note=NULL, handoff_at=NULL, updated_at=? WHERE tenant_id=? AND id=?").run(at, tenant, id);
        ctx.record(p, "cases.handoff_declined", id, { number: c.number, from: c.handoff_from, to: c.handoff_to, request_note: c.handoff_note, note });
      }
    });
    return load(tenant, id);
  }

  // ---- views ----------------------------------------------------------------------------------------------------------
  function ruleSummaries(ls: LinkRow[]) {
    return ls.filter((l) => l.kind === "rule").map((l) => {
      try {
        const v = ctx.facade.ruleView(l.ref) as { title?: string | null; ring?: string; certificate_verified?: boolean; certificate_check?: string };
        return { id: l.ref, exists: true, title: v.title ?? null, ring: v.ring ?? null, certificate_verified: v.certificate_verified === true, certificate_check: v.certificate_check ?? null };
      } catch { return { id: l.ref, exists: false, title: null, ring: null, certificate_verified: false, certificate_check: null }; }
    });
  }
  /** Each link with a label and the console route (or API path) it opens. Entities point at the entity timeline owned by the entities feature. */
  function linkViews(ls: LinkRow[]) {
    return ls.map((l) => {
      let label = l.ref; let href: string | null = null; let api: string | null = null;
      if (l.kind === "alert") { const a = safe(() => one<{ rule_id: string; host: string; status: string; urgency: string; severity: string }>("SELECT rule_id, host, status, urgency, severity FROM alerts_alert WHERE id=?", l.ref), undefined); label = a ? `${a.rule_id} on ${a.host || "no host"} (${a.status}, urgency ${a.urgency}, severity ${a.severity})` : l.ref; href = `#/alerts/${l.ref}`; }
      else if (l.kind === "response") href = `#/incidents/${l.ref}`;
      else if (l.kind === "rule") { href = `#/detections/${l.ref}`; label = safe(() => one<{ title: string | null }>("SELECT title FROM rules WHERE id=?", l.ref)?.title ?? l.ref, l.ref); }
      else if (l.kind === "entity") { const [k, ...n] = l.ref.split(":"); const name = n.join(":"); href = `#/entities/${k}/${encodeURIComponent(name)}`; api = `/v1/entities/${k}/${encodeURIComponent(name)}/timeline`; label = name; }
      else if (l.kind === "hunt_finding") href = "#/hunts";
      else if (l.kind === "response_action") { href = `#/incidents/${l.ref.split(":")[0]}`; }
      return { id: l.id, kind: l.kind, ref: l.ref, label, href, api, added_by: l.added_by, added_at: l.added_at };
    });
  }

  function timeline(tenant: string, c: CaseRow, ls: LinkRow[]) {
    type Row = { ts: string; source: string; kind: string; title: string; detail: string | null; href: string | null; ref: string | null };
    const out: Row[] = [];
    const add = (r: Row) => { if (r.ts) out.push(r); };
    add({ ts: c.created_at, source: "case", kind: "created", title: `Case #${c.number} opened by ${c.created_by}`, detail: c.title, href: null, ref: c.id });
    if (c.closed_at) add({ ts: c.closed_at, source: "case", kind: "closed", title: `Case closed as ${(c.outcome ?? "").replace("_", " ")}`, detail: c.lessons, href: null, ref: c.id });
    for (const l of ls) {
      if (l.kind === "alert") {
        const a = safe(() => one<{ rule_id: string; host: string; first_seen: string; last_seen: string; hit_count: number; status: string; resolved_at: string | null; urgency: string; severity: string }>("SELECT rule_id, host, first_seen, last_seen, hit_count, status, resolved_at, urgency, severity FROM alerts_alert WHERE tenant_id=? AND id=?", tenant, l.ref), undefined);
        if (!a) continue;
        add({ ts: a.first_seen, source: "alert", kind: "first_hit", title: `Alert opened: ${a.rule_id} on ${a.host || "no host"}`, detail: `Urgency ${a.urgency}, severity ${a.severity}. ${a.hit_count} hits so far`, href: `#/alerts/${l.ref}`, ref: l.ref });
        if (a.last_seen !== a.first_seen) add({ ts: a.last_seen, source: "alert", kind: "last_hit", title: `Latest hit on ${a.rule_id}`, detail: null, href: `#/alerts/${l.ref}`, ref: l.ref });
        for (const h of safe(() => sel<{ ts: string; actor: string; field: string; from_value: string | null; to_value: string | null }>("SELECT ts, actor, field, from_value, to_value FROM alerts_history WHERE tenant_id=? AND alert_id=? ORDER BY ts LIMIT 100", tenant, l.ref), [])) add({ ts: h.ts, source: "alert", kind: "change", title: `Alert ${h.field}: ${h.from_value ?? "none"} to ${h.to_value ?? "none"}`, detail: `by ${h.actor}`, href: `#/alerts/${l.ref}`, ref: l.ref });
        for (const h of safe(() => sel<{ event_id: string; ts: string }>("SELECT event_id, ts FROM alerts_hit WHERE tenant_id=? AND alert_id=? ORDER BY ts LIMIT 20", tenant, l.ref), [])) add({ ts: h.ts, source: "event", kind: "seen", title: `Event ${h.event_id} matched ${a.rule_id}`, detail: null, href: null, ref: h.event_id });
      } else if (l.kind === "response") {
        const r = safe(() => one<{ created_at: string; finished_at: string | null; status: string; verdict: string | null }>("SELECT created_at, finished_at, status, verdict FROM responses WHERE id=?", l.ref), undefined);
        if (!r) continue;
        add({ ts: r.created_at, source: "response", kind: "opened", title: `Immune response ${l.ref} opened`, detail: null, href: `#/incidents/${l.ref}`, ref: l.ref });
        for (const f of safe(() => sel<{ seq: number; type: string; json: string }>("SELECT seq, type, json FROM response_events WHERE response_id=? ORDER BY seq LIMIT 200", l.ref), [])) {
          const d = safe(() => JSON.parse(f.json) as Record<string, unknown>, {});
          const t = typeof d.t === "number" && d.t > 1e11 ? new Date(d.t).toISOString() : null;
          if (t && ["ring_change", "promoted", "rule_certified", "certificate", "action", "verdict"].some((k) => f.type.includes(k))) add({ ts: t, source: "response", kind: f.type, title: `Response ${l.ref}: ${f.type.replace(/_/g, " ")}`, detail: null, href: `#/incidents/${l.ref}`, ref: l.ref });
        }
        if (r.finished_at) add({ ts: r.finished_at, source: "response", kind: "finished", title: `Immune response ${l.ref} ${r.status}`, detail: r.verdict, href: `#/incidents/${l.ref}`, ref: l.ref });
      } else if (l.kind === "rule") {
        for (const h of safe(() => sel<{ ts: string; action: string; from_ring: string | null; to_ring: string | null; actor: string; reason: string | null }>("SELECT ts, action, from_ring, to_ring, actor, reason FROM ring_history WHERE rule_id=? ORDER BY seq LIMIT 100", l.ref), [])) add({ ts: h.ts, source: "rule", kind: "ring_change", title: `Rule ${l.ref}: ${h.action} (${h.from_ring ?? "none"} to ${h.to_ring ?? "none"})`, detail: `by ${h.actor}${h.reason ? `: ${h.reason}` : ""}`, href: `#/detections/${l.ref}`, ref: l.ref });
      } else if (l.kind === "event") {
        const e = ctx.facade.eventsByIds([l.ref])[0];
        if (e) { const ev = e.event as unknown as Record<string, unknown>; add({ ts: eventTs(ev, e.received_at), source: "event", kind: "seen", title: `Event ${l.ref}: ${String(ev.Image ?? "").split(/[\\/]/).pop()}`, detail: String(ev.CommandLine ?? "").slice(0, 200), href: null, ref: l.ref }); }
      } else if (l.kind === "hunt_finding") {
        const f = safe(() => one<{ ts: string; matched: number }>("SELECT ts, matched FROM hunts_finding WHERE tenant_id=? AND id=?", tenant, l.ref), undefined);
        if (f) add({ ts: f.ts, source: "hunt", kind: "finding", title: `Hunt finding ${l.ref}`, detail: `${f.matched} matching events`, href: "#/hunts", ref: l.ref });
      } else if (l.kind === "entity") {
        add({ ts: l.added_at, source: "entity", kind: "linked", title: `${l.ref.replace(":", " ")} linked`, detail: "Full activity: open the entity timeline", href: `#/entities/${l.ref.split(":")[0]}/${encodeURIComponent(l.ref.split(":").slice(1).join(":"))}`, ref: l.ref });
      } else if (l.kind === "response_action") {
        add({ ts: l.added_at, source: "response", kind: "action_linked", title: `Response action ${l.ref} linked`, detail: `by ${l.added_by}`, href: `#/incidents/${l.ref.split(":")[0]}`, ref: l.ref });
      }
    }
    for (const t of tasks(tenant, c.id)) {
      add({ ts: t.created_at, source: "task", kind: "created", title: `Task added: ${t.title}`, detail: `${t.assignee ? `for ${t.assignee}` : "unassigned"}${t.due_at ? `, due ${t.due_at.slice(0, 10)}` : ""}`, href: null, ref: t.id });
      if (t.done_at) add({ ts: t.done_at, source: "task", kind: "done", title: `Task done: ${t.title}`, detail: null, href: null, ref: t.id });
    }
    for (const m of comments(tenant, c.id)) add({ ts: m.created_at, source: "comment", kind: m.supersedes ? "replaced" : "comment", title: `${m.author} ${m.supersedes ? "replaced a comment" : "commented"}`, detail: m.body.slice(0, 300), href: null, ref: m.id });
    out.sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : a.source.localeCompare(b.source)));
    return out;
  }

  /** The case's activity, read from the ledger entries it wrote (the ledger is the authority; nothing else is stored). */
  function activity(tenant: string, id: string) {
    const rows = sel<{ json: string }>("SELECT json FROM ledger WHERE json_extract(json,'$.kind') LIKE 'cases.%' AND json_extract(json,'$.data.target')=? ORDER BY seq DESC LIMIT 500", id);
    const out: { seq: number; time: string; kind: string; actor: string; person: string | null; detail: Record<string, unknown> }[] = [];
    for (const r of rows) {
      const e = JSON.parse(r.json) as { seq: number; time: string; kind: string; data: Record<string, unknown> };
      if ((e.data.tenant ?? "default") !== tenant) continue;
      const { tenant: _t, request_id: _r, credential: _c, actor, target: _g, person, ...detail } = e.data;
      out.push({ seq: e.seq, time: e.time, kind: e.kind, actor: String(actor ?? ""), person: (person as string | null) ?? null, detail });
    }
    return out.reverse();
  }

  async function createFromAlert(a: { alert_id: string; reason: string; principal: Principal; request_id: string }): Promise<{ case_id: string }> {
    const t = a.principal.tenant ?? "default";
    const row = safe(() => one<{ rule_id: string; host: string }>("SELECT rule_id, host FROM alerts_alert WHERE tenant_id=? AND id=?", t, a.alert_id), undefined);
    if (!row) throw refuse(404, "not_found", `Not created. There is no alert ${a.alert_id}.`);
    const title = `${row.rule_id} on ${row.host || "no host"}`;
    const out = create(t, a.principal, { title, source: { alert_ids: [a.alert_id] }, note: a.reason });
    return { case_id: out.id };
  }

  return { encodeCursor, decodeCursor, isOverdue, assignable, load, caseView, links, tasks, comments, create, update, addLink, removeLink, addTask, updateTask, addComment, handoff, answerHandoff, ruleSummaries, linkViews, timeline, activity, createFromAlert };
}
