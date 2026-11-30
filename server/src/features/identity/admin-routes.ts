/** People admin (admin role): create, change, disable, invite, recover, read every sign-in, sign people out. */
import { ServiceError } from "../runtime.ts";
import { PERSON, hashPassword, id, isRole, nowIso, normalizePerson, plus } from "./lib.ts";
import { arr, bool, nstr, num, obj, personItem, str, strs } from "./schemas.ts";
import { T, type Identity, type PersonRow } from "./state.ts";
import type { FastifyRequest, Principal } from "../runtime.ts";

const RECOVERY_TTL_S = 24 * 3600;

type Row = Record<string, unknown>;
const ticketShape = obj({ ticket: str, expires_at: str, link: str });

export function adminRoutes(I: Identity): void {
  const { ctx } = I;
  const link = (t: string) => `${I.rpOrigin ?? ""}/#/invite?ticket=${t}`;
  const target = (name: string): PersonRow => {
    const who = I.person(normalizePerson(name));
    if (!who) throw new ServiceError(404, "not_found", "Not found. No such person.");
    return who;
  };
  /**
   * Who may change people. Once any person exists a change needs a signed-in session and a fresh passkey confirmation bound to the
   * person it concerns (action admin.people): an API key alone is refused, so one leaked admin key cannot mint approvers (F1). Before
   * any person exists the key may create the first admin and nothing else (the documented first-run bootstrap); `bootstrap` in the
   * identity configuration is the other way in.
   */
  const guard = (req: FastifyRequest, targetName: string, o: { bootstrapOk?: boolean } = {}): Principal => {
    const p = ctx.principal(req);
    if (p.kind === "key") {
      if (!I.anyHuman() && o.bootstrapOk !== false) return p;
      throw new ServiceError(403, "step_up_required", "Refused. People are managed by a signed-in admin who confirms with a passkey; an API key cannot do it once anyone exists. Sign in to the console.");
    }
    const r = I.consumeStepUp(req, p, "admin.people", targetName);
    if (!r.ok) throw new ServiceError(r.status, r.code, r.message);
    return p;
  };
  const admins = () => Number((ctx.db.prepare("SELECT COUNT(*) AS n FROM identity_people WHERE tenant_id=? AND role='admin' AND status='active' AND automation=0").get(T) as { n: number }).n);

  ctx.route({
    method: "GET", url: "/v1/admin/people", role: "admin",
    schema: { summary: "Every person who signs in, with role, state, passkeys, open sessions and last sign-in (admin)", response: { 200: obj({ people: arr(personItem) }) } },
    handler() {
      const rows = ctx.db.prepare(`SELECT p.person, p.display, p.role, p.tags, p.status, p.automation, p.created_at,
          (SELECT COUNT(*) FROM identity_credentials c WHERE c.tenant_id=p.tenant_id AND c.person=p.person AND c.revoked_at IS NULL) AS passkeys,
          (SELECT COUNT(*) FROM identity_sessions s WHERE s.tenant_id=p.tenant_id AND s.person=p.person AND s.revoked_at IS NULL AND s.idle_expires_at>? AND s.abs_expires_at>?) AS sessions,
          (SELECT MAX(ts) FROM identity_signins g WHERE g.tenant_id=p.tenant_id AND g.person=p.person AND g.outcome='ok') AS last_signin
        FROM identity_people p WHERE p.tenant_id=? ORDER BY p.created_at, p.person`).all(nowIso(), nowIso(), T) as Row[];
      return { people: rows.map((r) => ({ person: String(r.person), display: String(r.display), role: String(r.role), tags: JSON.parse(String(r.tags)) as string[], status: String(r.status), automation: !!r.automation, passkeys: Number(r.passkeys), sessions: Number(r.sessions), last_signin: (r.last_signin as string | null) ?? null, created_at: String(r.created_at) })) };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/admin/people", role: "admin",
    schema: {
      summary: "Add a person (admin): answers with a single-use invite, shown once",
      description: "A person registers a passkey with the invite, which lasts 24 hours. An account flagged `automation` (a service account that cannot use a passkey) takes a password instead, may be viewer or analyst only, and can never approve. Needs a signed-in admin with a fresh passkey confirmation (x-stepup, action admin.people, target the new person). First-run bootstrap: while no person exists, an admin API key may create one admin, and nothing else.",
      body: obj({ person: { type: "string", maxLength: 128 }, display: { type: "string", maxLength: 80 }, role: { type: "string", enum: ["viewer", "analyst", "approver", "admin"] }, tags: { type: "array", maxItems: 10, items: { type: "string", maxLength: 40 } }, automation: bool, password: { type: "string", minLength: 16, maxLength: 256 } }, ["person", "role"]),
      response: { 201: obj({ person: str, invite: { anyOf: [{ type: "null" }, ticketShape] } }) },
    },
    async handler(req, reply) {
      const b = req.body as { person: string; display?: string; role: string; tags?: string[]; automation?: boolean; password?: string };
      const name = normalizePerson(b.person);
      const ctxP = ctx.principal(req);
      if (ctxP.kind === "key" && !I.anyHuman() && (b.role !== "admin" || b.automation)) throw new ServiceError(403, "step_up_required", "Refused. The first person made with an API key is an admin who signs in with a passkey; that admin adds everyone else.");
      if (!PERSON.test(name)) throw new ServiceError(400, "rejected", "Rejected. A person is 1 to 128 characters: lower-case letters, digits, dot, dash, underscore and @, starting with a letter or digit.");
      if (!isRole(b.role)) throw new ServiceError(400, "rejected", "Rejected. The role is viewer, analyst, approver or admin.");
      const automation = !!b.automation;
      if (automation && (b.role === "approver" || b.role === "admin")) throw new ServiceError(403, "automation_role", "Refused. An automation account is a viewer or an analyst at most. It cannot approve, because it cannot confirm with a passkey.");
      if (automation && !b.password) throw new ServiceError(400, "rejected", "Rejected. An automation account needs a password of at least 16 characters.");
      if (!automation && b.password) throw new ServiceError(400, "rejected", "Rejected. People sign in with passkeys and have no password.");
      if (I.person(name)) throw new ServiceError(409, "conflict", "Refused. That person already exists.");
      const p = guard(req, name);
      const hash = automation ? await hashPassword(b.password!) : null;
      const out = ctx.store.tx(() => {
        ctx.db.prepare("INSERT INTO identity_people (tenant_id, person, display, role, tags, status, automation, demo, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(T, name, (b.display ?? "").slice(0, 80), b.role, JSON.stringify(b.tags ?? []), automation ? "active" : "invited", automation ? 1 : 0, 0, p.person ?? "admin", nowIso());
        ctx.record(p, "identity.person_created", name, { role: b.role, automation, tags: b.tags ?? [] });
        if (hash) {
          ctx.db.prepare("INSERT INTO identity_passwords (tenant_id, person, scrypt, updated_at) VALUES (?,?,?,?)").run(T, name, hash, nowIso());
          ctx.record(p, "identity.password_changed", name, { by: "admin" });
          return null;
        }
        const t = I.issueTicket(name, "invite", p.person ?? "admin");
        ctx.record(p, "identity.invite_issued", name, { expires_at: t.expires_at });
        return t;
      });
      reply.status(201);
      return { person: name, invite: out ? { ticket: out.ticket, expires_at: out.expires_at, link: link(out.ticket) } : null };
    },
  });

  ctx.route({
    method: "PATCH", url: "/v1/admin/people/:person", role: "admin",
    schema: {
      summary: "Change a person's role, tags, name or state (admin)",
      description: "A change of role or a disable ends the person's sessions. You cannot change your own role or state, and the last active admin cannot be removed. Needs a fresh passkey confirmation (x-stepup, action admin.people, target this person); an API key is refused once anyone exists.",
      params: obj({ person: str }),
      body: obj({ role: { type: "string", enum: ["viewer", "analyst", "approver", "admin"] }, tags: { type: "array", maxItems: 10, items: { type: "string", maxLength: 40 } }, display: { type: "string", maxLength: 80 }, status: { type: "string", enum: ["active", "disabled"] } }, []),
      response: { 200: obj({ person: str, role: str, status: str, tags: strs, sessions_ended: num }) },
    },
    handler(req) {
      const who = target((req.params as { person: string }).person);
      const b = req.body as { role?: string; tags?: string[]; display?: string; status?: string };
      const p0 = ctx.principal(req);
      if (who.person === p0.person && (b.role !== undefined || b.status !== undefined)) throw new ServiceError(403, "forbidden", "Refused. You cannot change your own role or state. Another admin does.");
      if (b.role !== undefined && who.automation && (b.role === "approver" || b.role === "admin")) throw new ServiceError(403, "automation_role", "Refused. An automation account is a viewer or an analyst at most.");
      const role = b.role ?? who.role;
      const status = b.status === "active" ? (who.status === "disabled" ? "active" : who.status) : (b.status ?? who.status);
      const losesAdmin = who.role === "admin" && who.status === "active" && (role !== "admin" || status === "disabled");
      if (losesAdmin && admins() <= 1) throw new ServiceError(409, "last_admin", "Refused. That is the last active admin. Make another person an admin first.");
      const p = guard(req, who.person, { bootstrapOk: false });
      const ended = ctx.store.tx(() => {
        ctx.db.prepare("UPDATE identity_people SET role=?, status=?, tags=?, display=?, disabled_at=? WHERE tenant_id=? AND person=?").run(role, status, JSON.stringify(b.tags ?? who.tags), b.display ?? who.display, status === "disabled" ? nowIso() : null, T, who.person);
        const changed = role !== who.role || status !== who.status;
        // A new role or a disable takes effect now: the person's sessions end, and they sign in again.
        const n = changed ? I.revokeSessionsOf(who.person, p.person ?? "admin") : 0;
        if (status === "disabled" && who.status !== "disabled") ctx.record(p, "identity.person_disabled", who.person, { sessions_ended: n });
        else ctx.record(p, "identity.person_updated", who.person, { role: { from: who.role, to: role }, status: { from: who.status, to: status }, tags: b.tags ?? null, sessions_ended: n });
        return n;
      });
      return { person: who.person, role, status, tags: b.tags ?? who.tags, sessions_ended: ended };
    },
  });

  const checkIssuable = (who: PersonRow) => {
    if (who.automation) throw new ServiceError(409, "conflict", "Refused. An automation account has a password, not a passkey.");
    if (who.status === "disabled") throw new ServiceError(409, "conflict", "Refused. That person is disabled. Enable them first.");
  };

  ctx.route({
    method: "POST", url: "/v1/admin/people/:person/invite", role: "admin",
    schema: {
      summary: "Issue a new invite ticket (admin): single use, 24 hours, shown once",
      description: "The old open invite stops working. Needs a fresh passkey confirmation (x-stepup, action admin.people, target this person); an API key is refused once anyone exists.",
      params: obj({ person: str }), body: obj({}, []), response: { 200: ticketShape },
    },
    handler(req) {
      const who = target((req.params as { person: string }).person);
      checkIssuable(who);
      const p = guard(req, who.person);
      const t = ctx.store.tx(() => {
        const x = I.issueTicket(who.person, "invite", p.person ?? "admin");
        ctx.record(p, "identity.invite_issued", who.person, { expires_at: x.expires_at });
        return x;
      });
      return { ticket: t.ticket, expires_at: t.expires_at, link: link(t.ticket) };
    },
  });

  const pendingShape = obj({ status: str, person: str, request_id: str, requested_by: str, needs: str, expires_at: str });
  const openRecovery = (person: string): Row | undefined =>
    ctx.db.prepare("SELECT id, person, requested_by, confirmed_by, status, expires_at FROM identity_recoveries WHERE tenant_id=? AND person=? AND status IN ('pending','confirmed') AND expires_at>? ORDER BY created_at DESC LIMIT 1").get(T, person, nowIso()) as Row | undefined;

  ctx.route({
    method: "POST", url: "/v1/admin/people/:person/recovery", role: "admin",
    schema: {
      summary: "Recover a person who lost their passkeys (admin): a ticket, single use, 24 hours, shown once",
      description: "Redeeming the ticket revokes the person's earlier passkeys and signs them out everywhere. For an approver or an admin this is two people: the first call records a request (202, no ticket); a second admin or approver confirms it at POST .../recovery/confirm; the requester then calls this again and receives the ticket. The ledger records the request, the confirmation and the ticket, naming both. For a viewer or analyst one admin is enough. Needs a fresh passkey confirmation (x-stepup, action admin.people, target this person); an API key is refused once anyone exists.",
      params: obj({ person: str }), body: obj({}, []), response: { 200: ticketShape, 202: pendingShape },
    },
    handler(req, reply) {
      const who = target((req.params as { person: string }).person);
      checkIssuable(who);
      const p0 = ctx.principal(req);
      const twoPeople = who.role === "approver" || who.role === "admin";
      if (twoPeople && who.person === p0.person) throw new ServiceError(403, "forbidden", "Refused. You cannot recover your own account: you are signed in, and a recovery of an approver or admin takes two other people.");
      const p = guard(req, who.person);
      const by = p.person ?? "admin";
      if (!twoPeople) {
        const t = ctx.store.tx(() => {
          const x = I.issueTicket(who.person, "recovery", by);
          I.announceRecovery(who.person, by);
          ctx.record(p, "identity.recovery_issued", who.person, { expires_at: x.expires_at, requested_by: by, confirmed_by: null });
          return x;
        });
        return { ticket: t.ticket, expires_at: t.expires_at, link: link(t.ticket) };
      }
      const open = openRecovery(who.person);
      const needs = "A second admin or approver confirms this recovery (POST /v1/admin/people/:person/recovery/confirm).";
      if (!open) {
        const rid = id("rc");
        const exp = plus(RECOVERY_TTL_S);
        ctx.store.tx(() => {
          ctx.db.prepare("INSERT INTO identity_recoveries (tenant_id, id, person, requested_by, status, created_at, expires_at) VALUES (?,?,?,?,?,?,?)").run(T, rid, who.person, by, "pending", nowIso(), exp);
          ctx.record(p, "identity.recovery_requested", who.person, { request: rid, requested_by: by, role: who.role, expires_at: exp });
        });
        reply.status(202);
        return { status: "pending", person: who.person, request_id: rid, requested_by: by, needs, expires_at: exp };
      }
      if (String(open.requested_by) !== by) throw new ServiceError(409, "conflict", `Refused. ${String(open.requested_by)} has already asked to recover ${who.person}. A second person confirms that request, and its requester collects the ticket.`);
      if (open.status === "pending") {
        // Same requester asking again: the request stands, still waiting for the second person. Nothing is written.
        ctx.store.tx(() => { ctx.record(p, "identity.recovery_requested", who.person, { request: String(open.id), requested_by: by, role: who.role, repeated: true }); });
        reply.status(202);
        return { status: "pending", person: who.person, request_id: String(open.id), requested_by: by, needs, expires_at: String(open.expires_at) };
      }
      const t = ctx.store.tx(() => {
        const spent = Number((ctx.db.prepare("UPDATE identity_recoveries SET status='issued' WHERE tenant_id=? AND id=? AND status='confirmed'").run(T, String(open.id)) as { changes: number | bigint }).changes);
        if (spent !== 1) throw new ServiceError(409, "conflict", "Refused. That recovery was just used.");
        const x = I.issueTicket(who.person, "recovery", by);
        I.announceRecovery(who.person, by);
        ctx.record(p, "identity.recovery_issued", who.person, { expires_at: x.expires_at, request: String(open.id), requested_by: by, confirmed_by: String(open.confirmed_by) });
        return x;
      });
      return { ticket: t.ticket, expires_at: t.expires_at, link: link(t.ticket) };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/admin/people/:person/recovery/confirm", role: "approver",
    schema: {
      summary: "Confirm another admin's request to recover an approver or admin (a second admin or an approver)",
      description: "The second person of the two-person recovery. Not the requester and not the person being recovered. Needs a fresh passkey confirmation (x-stepup, action admin.people, target this person); an API key is refused. It issues no ticket: the requester collects it.",
      params: obj({ person: str }), body: obj({}, []), response: { 200: obj({ status: str, person: str, request_id: str, requested_by: str, confirmed_by: str }) },
    },
    handler(req) {
      const who = target((req.params as { person: string }).person);
      const p0 = ctx.principal(req);
      const open = openRecovery(who.person);
      if (!open || open.status !== "pending") throw new ServiceError(404, "not_found", "Not found. There is no recovery of that person waiting for confirmation.");
      if (p0.kind === "session" && String(open.requested_by) === p0.person) throw new ServiceError(403, "forbidden", "Refused. You asked for this recovery; a second person confirms it.");
      if (p0.kind === "session" && who.person === p0.person) throw new ServiceError(403, "forbidden", "Refused. You cannot confirm the recovery of your own account.");
      const p = guard(req, who.person, { bootstrapOk: false });
      const by = p.person ?? "";
      ctx.store.tx(() => {
        const n = Number((ctx.db.prepare("UPDATE identity_recoveries SET status='confirmed', confirmed_by=? WHERE tenant_id=? AND id=? AND status='pending'").run(by, T, String(open.id)) as { changes: number | bigint }).changes);
        if (n !== 1) throw new ServiceError(409, "conflict", "Refused. That request was just answered.");
        ctx.record(p, "identity.recovery_confirmed", who.person, { request: String(open.id), requested_by: String(open.requested_by), confirmed_by: by });
      });
      return { status: "confirmed", person: who.person, request_id: String(open.id), requested_by: String(open.requested_by), confirmed_by: by };
    },
  });

  const signinItem = obj({ id: str, ts: str, person: nstr, method: str, outcome: str, ip: str, ua: str, reason: str });
  ctx.route({
    method: "GET", url: "/v1/admin/signins", role: "admin",
    schema: {
      summary: "Every sign-in attempt, newest first (admin)",
      querystring: obj({ person: str, outcome: { type: "string", enum: ["ok", "failed"] }, ip: str, since: str, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, cursor: str }, []),
      response: { 200: obj({ signins: arr(signinItem), next: nstr }) },
    },
    handler(req) {
      const f = req.query as { person?: string; outcome?: string; ip?: string; since?: string; limit?: number; cursor?: string };
      const limit = Math.min(200, f.limit ?? 50);
      const where = ["tenant_id=?"];
      const args: (string | number)[] = [T];
      if (f.person) { where.push("person=?"); args.push(normalizePerson(f.person)); }
      if (f.outcome) { where.push("outcome=?"); args.push(f.outcome); }
      if (f.ip) { where.push("ip=?"); args.push(f.ip); }
      if (f.since) { where.push("ts>=?"); args.push(f.since); }
      const after = f.cursor ? Number(Buffer.from(f.cursor, "base64url").toString()) : 0;
      if (Number.isFinite(after) && after > 0) { where.push("rowid<?"); args.push(after); }
      const rows = ctx.db.prepare(`SELECT rowid AS rid, id, ts, person, method, outcome, ip, ua, reason FROM identity_signins WHERE ${where.join(" AND ")} ORDER BY rowid DESC LIMIT ?`).all(...args, limit + 1) as Row[];
      const page = rows.slice(0, limit);
      const next = rows.length > limit ? Buffer.from(String(page[page.length - 1]!.rid)).toString("base64url") : null;
      return { signins: page.map((r) => ({ id: String(r.id), ts: String(r.ts), person: (r.person as string | null) ?? null, method: String(r.method), outcome: String(r.outcome), ip: String(r.ip), ua: String(r.ua), reason: String(r.reason) })), next };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/admin/sessions/revoke-all", role: "admin",
    schema: { summary: "Sign one person, or everyone, out (admin; a fresh passkey confirmation, action admin.people, target the person or *)", body: obj({ person: str }, []), response: { 200: obj({ revoked: num }) } },
    handler(req) {
      const b = req.body as { person?: string };
      const who = b.person ? target(b.person) : null;
      const p = guard(req, who?.person ?? "*");
      const n = ctx.store.tx(() => {
        const k = who ? I.revokeSessionsOf(who.person, p.person ?? "admin") : Number((I.q.revokeAll.run(nowIso(), p.person ?? "admin", T) as { changes: number | bigint }).changes);
        ctx.record(p, "identity.session_revoked", who?.person ?? "*", { by: "admin", all: !who, sessions: k });
        return k;
      });
      return { revoked: n };
    },
  });
}
