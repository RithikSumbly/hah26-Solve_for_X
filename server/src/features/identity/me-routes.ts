/** A signed-in person's own account: who they are, their sessions, their passkeys, and step-up. */
import { ServiceError } from "../runtime.ts";
import { csrfOf, id, nowIso, plus, sha256hex, token } from "./lib.ts";
import { arr, bool, nstr, num, obj, ok, str, strs, webauthn } from "./schemas.ts";
import { STEPUP_ACTIONS, T, isRuleAction, type CredRow, type Identity, type SessionRow } from "./state.ts";
import { PERSON, normalizePerson } from "./lib.ts";
import { loginOptions, registrationOptions, verifyAssertion, verifyRegistration } from "./webauthn.ts";

type Row = Record<string, unknown>;

/** A playbook run id and its host, joined by a colon (the same run id and host rule the playbooks feature uses: host 1 to 128 printable characters). */
const RUN_HOST = /^run_[0-9a-f]{12}:[^\x00-\x1f\x7f]{1,128}$/;

export function meRoutes(I: Identity): void {
  const { ctx, q } = I;
  /** Platform mode only: the tenant this instance serves (the single-tenant answer is unchanged). */
  const tenantField = (req: Parameters<typeof ctx.tenant>[0]): { tenant?: string } => (ctx.coreConfig.tenantId ? { tenant: ctx.tenant(req) } : {});

  ctx.route({
    method: "GET", url: "/v1/me", role: "viewer",
    schema: {
      summary: "Who I am: person, role, session, CSRF token (any signed-in credential)",
      description: "For a signed-in person the answer carries the session's CSRF token, which the page keeps in memory and sends as x-csrf on every change. For an API key the person is the key's person and there is no session.",
      response: { 200: obj({ person: nstr, role: str, kind: str, display: str, tags: strs, session: { anyOf: [{ type: "null" }, obj({ id: str, method: str, created_at: str, idle_expires_at: str, abs_expires_at: str })] }, csrf: nstr, step_up_at: nstr, demo: bool, enforcing: bool, tenant: str, notice: { anyOf: [{ type: "null" }, obj({ kind: str, issued_by: str, issued_at: str })] } }, ["person", "role", "kind", "display", "tags", "session", "csrf", "step_up_at", "demo", "enforcing"]) },
    },
    handler(req) {
      const p = ctx.principal(req);
      const who = p.person ? I.person(p.person) : null;
      if (p.kind !== "session") return { person: p.person, role: p.role, kind: "key", display: who?.display ?? "", tags: who?.tags ?? [], session: null, csrf: null, step_up_at: null, demo: false, enforcing: I.enforcing(), ...tenantField(req) };
      const s = q.sessById.get(T, p.sessionId!) as unknown as SessionRow;
      const tok = I.cookieOf(req);
      const notice = p.person ? I.noticeFor(p.person, p.sessionId!) : null;
      return {
        person: p.person, role: p.role, kind: "session", display: who?.display ?? "", tags: who?.tags ?? [],
        session: { id: s.id, method: s.method, created_at: s.created_at, idle_expires_at: s.idle_expires_at, abs_expires_at: s.abs_expires_at },
        csrf: tok ? csrfOf(tok) : null, step_up_at: s.stepup_at, demo: s.method === "demo", enforcing: I.enforcing(), notice, ...tenantField(req),
      };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/auth/logout", role: "viewer",
    schema: { summary: "Sign out this session", response: { 200: ok } },
    handler(req, reply) {
      const { p, who } = I.requireSession(req);
      ctx.store.tx(() => {
        q.revokeSession.run(nowIso(), who.person, T, p.sessionId!);
        ctx.record(p, "identity.logout", p.sessionId!, {});
      });
      I.dropCookie(reply);
      return { ok: true };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/me/notice/ack", role: "viewer",
    schema: { summary: "Acknowledge the notice /v1/me shows (a recovery was issued for you); until then it is shown at every sign-in that may see it", response: { 200: obj({ ok: bool, acknowledged: { type: "integer" } }) } },
    handler(req) {
      const { p, who } = I.requireSession(req);
      let n = 0;
      ctx.store.tx(() => {
        n = I.ackNotice(who.person, p.sessionId!);
        ctx.record(p, "identity.notice_acknowledged", who.person, { acknowledged: n });
      });
      return { ok: true, acknowledged: n };
    },
  });

  const sessionItem = obj({ id: str, method: str, created_at: str, last_seen_at: str, idle_expires_at: str, abs_expires_at: str, ip: str, ua: str, current: bool });
  ctx.route({
    method: "GET", url: "/v1/me/sessions", role: "viewer",
    schema: { summary: "My open sessions, the current one marked", response: { 200: obj({ sessions: arr(sessionItem) }) } },
    handler(req) {
      const { p } = I.requireSession(req);
      const rows = ctx.db.prepare("SELECT id, method, created_at, last_seen_at, idle_expires_at, abs_expires_at, ip, ua FROM identity_sessions WHERE tenant_id=? AND person=? AND revoked_at IS NULL AND idle_expires_at>? AND abs_expires_at>? ORDER BY created_at DESC").all(T, p.person, nowIso(), nowIso()) as Row[];
      return { sessions: rows.map((r) => ({ ...(r as Record<string, string>), current: r.id === p.sessionId })) };
    },
  });

  ctx.route({
    method: "DELETE", url: "/v1/me/sessions/:id", role: "viewer",
    schema: { summary: "End one of my sessions", params: obj({ id: str }), response: { 200: ok } },
    handler(req, reply) {
      const { p, who } = I.requireSession(req);
      const sid = (req.params as { id: string }).id;
      const s = q.sessById.get(T, sid) as unknown as SessionRow | undefined;
      if (!s || s.person !== who.person) throw new ServiceError(404, "not_found", "Not found. You have no such session.");
      ctx.store.tx(() => {
        q.revokeSession.run(nowIso(), who.person, T, sid);
        ctx.record(p, "identity.session_revoked", sid, { by: "self", current: sid === p.sessionId });
      });
      if (sid === p.sessionId) I.dropCookie(reply);
      return { ok: true };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/me/sessions/revoke-all", role: "viewer",
    schema: { summary: "Sign out everywhere, this session included", response: { 200: obj({ revoked: num }) } },
    handler(req, reply) {
      const { p, who } = I.requireSession(req);
      const n = ctx.store.tx(() => {
        const n2 = I.revokeSessionsOf(who.person, who.person);
        ctx.record(p, "identity.session_revoked", who.person, { by: "self", all: true, sessions: n2 });
        return n2;
      });
      I.dropCookie(reply);
      return { revoked: n };
    },
  });

  // ---- passkeys -----------------------------------------------------------------------------------------------------------
  const passkeyItem = obj({ id: str, label: str, created_at: str, last_used_at: nstr, transports: strs });
  ctx.route({
    method: "GET", url: "/v1/me/passkeys", role: "viewer",
    schema: { summary: "My passkeys", response: { 200: obj({ passkeys: arr(passkeyItem) }) } },
    handler(req) {
      const { who } = I.requireSession(req);
      return { passkeys: I.credsOf(who.person).map((c) => ({ id: c.id, label: c.label, created_at: c.created_at, last_used_at: c.last_used_at, transports: JSON.parse(c.transports) as string[] })) };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/me/passkeys/options", role: "viewer",
    schema: { summary: "Add a passkey, step one (needs a fresh passkey confirmation: x-stepup, action passkey.add)", body: obj({}, []), response: { 200: obj({ challenge_id: str, options: webauthn }) } },
    async handler(req) {
      const { p, who, session } = I.requireSession(req);
      if (session.method !== "passkey") throw new ServiceError(403, "forbidden", "Refused. Only a session signed in with a passkey adds another passkey.");
      const rp = I.requireRp();
      const r = I.consumeStepUp(req, p, "passkey.add", who.person);
      if (!r.ok) throw new ServiceError(r.status, r.code, r.message);
      const options = await registrationOptions(rp, who.person, who.display, I.credsOf(who.person).map(I.storedOf));
      const cid = ctx.store.tx(() => {
        const c = I.putChallenge("register-add", who.person, String(options.challenge), { session: p.sessionId });
        ctx.record(p, "identity.stepup_consumed", who.person, { action: "passkey.add", nonce: r.nonce, session: p.sessionId, for_request: req.id });
        return c;
      });
      return { challenge_id: cid, options };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/me/passkeys/verify", role: "viewer",
    schema: { summary: "Add a passkey, step two", body: obj({ challenge_id: str, attestation: webauthn, label: { type: "string", maxLength: 60 } }, ["challenge_id", "attestation"]), response: { 200: passkeyItem } },
    async handler(req) {
      const { p, who } = I.requireSession(req);
      const rp = I.requireRp();
      const b = req.body as { challenge_id: string; attestation: Record<string, unknown>; label?: string };
      const ch = I.takeChallenge(b.challenge_id, "register-add");
      if (ch.person !== who.person || ch.payload.session !== p.sessionId) throw new ServiceError(400, "challenge_expired", "Refused. That registration belongs to another session. Start again.");
      const v = await verifyRegistration(rp, b.attestation, ch.challenge);
      if (!v.ok) throw new ServiceError(400, "registration_failed", "Refused. The passkey was not accepted by the service. Try again, and confirm with your fingerprint, face or device PIN.");
      const pid = id("pk");
      const label = (b.label ?? "").slice(0, 60);
      ctx.store.tx(() => {
        try {
          ctx.db.prepare("INSERT INTO identity_credentials (tenant_id, id, person, cred_id, public_key, sign_count, transports, label, created_at, backup_eligible, backup_state) VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(T, pid, who.person, v.credId, v.publicKey, v.signCount, JSON.stringify(v.transports), label, nowIso(), v.backupEligible ? 1 : 0, v.backupState ? 1 : 0);
        } catch {
          throw new ServiceError(409, "passkey_exists", "Refused. That passkey is already registered. Use another authenticator.");
        }
        ctx.record(p, "identity.passkey_added", pid, { person: who.person, label, via: "account" });
      });
      return { id: pid, label, created_at: nowIso(), last_used_at: null, transports: v.transports };
    },
  });

  ctx.route({
    method: "DELETE", url: "/v1/me/passkeys/:id", role: "viewer",
    schema: { summary: "Remove one of my passkeys (never the last one; needs a fresh passkey confirmation: x-stepup, action passkey.remove, target the passkey id)", params: obj({ id: str }), response: { 200: ok } },
    handler(req) {
      const { p, who } = I.requireSession(req);
      const pid = (req.params as { id: string }).id;
      const mine = I.credsOf(who.person);
      const c = mine.find((x: CredRow) => x.id === pid);
      if (!c) throw new ServiceError(404, "not_found", "Not found. You have no such passkey.");
      if (mine.length < 2) throw new ServiceError(409, "last_passkey", "Refused. That is your only passkey, and removing it would lock you out. Add another first.");
      // A stolen session must not be able to push the owner onto the passkey the thief holds (F19).
      const su = I.consumeStepUp(req, p, "passkey.remove", pid);
      if (!su.ok) throw new ServiceError(su.status, su.code, su.message);
      ctx.store.tx(() => {
        ctx.db.prepare("UPDATE identity_credentials SET revoked_at=? WHERE tenant_id=? AND id=? AND revoked_at IS NULL").run(nowIso(), T, pid);
        ctx.record(p, "identity.passkey_removed", pid, { person: who.person, stepup_nonce: su.nonce });
      });
      return { ok: true };
    },
  });

  // ---- step-up ----------------------------------------------------------------------------------------------------------------
  ctx.route({
    method: "POST", url: "/v1/auth/stepup/options", role: "viewer",
    schema: {
      summary: "Step-up, step one: a challenge bound to an action, a target and the rule's sha256",
      description: "A fresh passkey assertion proves the person is present at the moment of a consequential act. The challenge embeds the actions, the target and a bind the server computes: for a rule action (approval.issue, rule.enforce, rule.restore) the target must be an existing rule and the bind is its sha256 as the service holds it now; for passkey.add the target is yourself, for passkey.remove one of your passkey ids, for admin.people the person named (or *); for automation.contain and automation.release the target is a playbook run id and the host joined by a colon (run_0123456789ab:host), asked by an approver; for automation.resume the target is kill-switch, asked by an admin. `bind_sha256` is optional: when given for a rule it must equal the service's own, so a page that shows an older text is refused. The client never chooses the bind. In demo mode the answer says so and no browser prompt is used.",
      body: obj({ action: { type: "string", enum: [...STEPUP_ACTIONS] }, also: { type: "array", maxItems: 3, items: { type: "string", enum: [...STEPUP_ACTIONS] } }, target: { type: "string", minLength: 1, maxLength: 160 }, bind_sha256: { type: "string", maxLength: 64 } }, ["action", "target"]),
      response: { 200: obj({ challenge_id: str, mode: str, options: { anyOf: [{ type: "null" }, webauthn] }, expires_in: num }) },
    },
    async handler(req) {
      const { p, who, session } = I.requireSession(req);
      if (session.method === "password" || who.automation) throw new ServiceError(403, "automation_cannot_step_up", "Refused. An automation account cannot confirm with a passkey, so it cannot approve, enforce or restore.");
      const b = req.body as { action: string; also?: string[]; target: string; bind_sha256?: string };
      const actions = [...new Set([b.action, ...(b.also ?? [])])];
      const ruleActs = actions.filter(isRuleAction);
      if (ruleActs.length && ruleActs.length !== actions.length) throw new ServiceError(400, "rejected", "Rejected. A confirmation covers rule actions together, or one other action alone.");
      if (!ruleActs.length && actions.length !== 1) throw new ServiceError(400, "rejected", "Rejected. This action takes a confirmation of its own.");
      let target = b.target;
      if (ruleActs.length) {
        if (!I.ruleSha(target)) throw new ServiceError(400, "rejected", "Rejected. There is no such rule to confirm for.");
      } else if (b.action === "passkey.add") {
        if (target !== who.person) throw new ServiceError(400, "rejected", "Rejected. Adding a passkey is confirmed for yourself.");
      } else if (b.action === "passkey.remove") {
        if (!I.credsOf(who.person).some((c: CredRow) => c.id === target)) throw new ServiceError(400, "rejected", "Rejected. You have no such passkey.");
      } else if (b.action === "automation.contain" || b.action === "automation.release") {
        if (p.role !== "approver" && p.role !== "admin") throw new ServiceError(403, "forbidden", "Refused. Only an approver can confirm a containment or a release.");
        if (!RUN_HOST.test(target)) throw new ServiceError(400, "rejected", "Rejected. Confirm for a playbook run and its host: the run id, a colon, then the host (run_0123456789ab:host).");
      } else if (b.action === "automation.resume") {
        if (p.role !== "admin") throw new ServiceError(403, "forbidden", "Refused. Only an admin can turn the playbook kill switch off.");
        if (target !== "kill-switch") throw new ServiceError(400, "rejected", "Rejected. Confirm for the target kill-switch.");
      } else if (b.action === "admin.people") {
        if (p.role !== "admin" && p.role !== "approver") throw new ServiceError(403, "forbidden", "Refused. Managing people is for admins (and an approver's confirmation of a recovery).");
        target = target === "*" ? "*" : normalizePerson(target);
        if (target !== "*" && !PERSON.test(target)) throw new ServiceError(400, "rejected", "Rejected. That is not a person name.");
      }
      const bind = I.bindFor(actions[0]!, target);
      if (!bind) throw new ServiceError(400, "rejected", "Rejected. There is nothing to bind this confirmation to.");
      if (ruleActs.length && b.bind_sha256 && b.bind_sha256 !== bind) throw new ServiceError(400, "rejected", "Rejected. The rule changed since you reviewed it. Reload it and confirm again.");
      const nonce = id("su");
      const demo = session.method === "demo";
      if (demo && !I.demoOn) throw new ServiceError(403, "demo_off", "Refused. Demo mode is off. Sign in with a passkey.");
      let options: Record<string, unknown> | null = null;
      let challenge = nonce;
      if (!demo) {
        const rp = I.requireRp();
        const creds = I.credsOf(who.person);
        if (!creds.length) throw new ServiceError(409, "no_passkey", "Refused. You have no passkey to confirm with. An admin issues a recovery invite.");
        const digest = I.digestOf(nonce, actions, target, bind);
        options = await loginOptions(rp, digest, creds.map(I.storedOf));
        challenge = String(options.challenge);
      }
      const cid = ctx.store.tx(() => {
        ctx.db.prepare("INSERT INTO identity_stepups (tenant_id, nonce, session_id, person, actions, remaining, target, bind_sha256, method, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)").run(T, nonce, p.sessionId!, who.person, JSON.stringify(actions), JSON.stringify(actions), target, bind, demo ? "demo" : "passkey", nowIso());
        const c = I.putChallenge("stepup", who.person, challenge, { nonce });
        ctx.record(p, "identity.stepup_requested", target, { actions, nonce, bind_sha256: bind, mode: demo ? "demo" : "passkey" });
        return c;
      });
      return { challenge_id: cid, mode: demo ? "demo" : "passkey", options, expires_in: 300 };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/auth/stepup/verify", role: "viewer",
    schema: {
      summary: "Step-up, step two: the fresh assertion, answered with a single-use token",
      description: "The token is sent as x-stepup with the action. It is bound to this session, this person, the actions and the target, works once per action and lasts two minutes. Demo mode accepts {demo:true} instead of an assertion, for a demo session only.",
      body: obj({ challenge_id: str, assertion: webauthn, demo: bool }, ["challenge_id"]),
      response: { 200: obj({ stepup_token: str, expires_in: num, actions: strs, target: str, confirmed_until: str }) },
    },
    async handler(req) {
      const { p, who, session } = I.requireSession(req);
      const b = req.body as { challenge_id: string; assertion?: Record<string, unknown>; demo?: boolean };
      const ch = I.takeChallenge(b.challenge_id, "stepup");
      const nonce = String(ch.payload.nonce ?? "");
      const row = q.stepup.get(T, nonce) as Row | undefined;
      if (!row || row.verified_at || String(row.session_id) !== p.sessionId || ch.person !== who.person) throw new ServiceError(403, "step_up_required", "Refused. That confirmation request is not yours or was already answered. Start again.");
      let method = "passkey";
      let newCounter = -1;
      let credRowId = "";
      let credSeen: { cred: CredRow; bs: boolean } | null = null;
      if (session.method === "demo") {
        if (!I.demoOn || b.demo !== true) throw new ServiceError(403, "step_up_required", "Refused. Demo mode confirms with {demo:true}.");
        method = "demo";
      } else {
        if (b.demo) throw new ServiceError(403, "demo_off", "Refused. Only demo mode confirms without a passkey.");
        if (!b.assertion) throw new ServiceError(400, "rejected", "Rejected. A passkey assertion is required.");
        const rp = I.requireRp();
        const cred = q.credByCred.get(T, String(b.assertion.id ?? "")) as unknown as CredRow | undefined;
        if (!cred || cred.revoked_at || cred.person !== who.person) throw new ServiceError(403, "step_up_required", "Refused. That passkey is not yours. Confirm with your own passkey.");
        const v = await verifyAssertion(rp, b.assertion, ch.challenge, I.storedOf(cred));
        if (!v.ok) throw new ServiceError(403, "step_up_required", "Refused. The passkey confirmation was not accepted. Try again.");
        newCounter = v.newCounter;
        credRowId = cred.id;
        credSeen = { cred, bs: v.backupState };
        I.noteBackup(cred.id, v.backupEligible);
      }
      const tok = token(32);
      const until = plus(I.stepUpTtl);
      ctx.store.tx(() => {
        if (credRowId) ctx.db.prepare("UPDATE identity_credentials SET sign_count=?, last_used_at=? WHERE tenant_id=? AND id=?").run(newCounter, nowIso(), T, credRowId);
        if (credSeen) I.noteBackupState(credSeen.cred, credSeen.bs, req);
        ctx.db.prepare("UPDATE identity_stepups SET verified_at=?, expires_at=?, token_hash=?, method=? WHERE tenant_id=? AND nonce=? AND verified_at IS NULL").run(nowIso(), until, sha256hex(tok), method, T, nonce);
        ctx.db.prepare("UPDATE identity_sessions SET stepup_at=? WHERE tenant_id=? AND id=?").run(nowIso(), T, p.sessionId!);
        ctx.record(p, "identity.stepup_issued", String(row.target), { actions: JSON.parse(String(row.actions)) as string[], nonce, method, passkey: credRowId || null, expires_at: until, bind_sha256: String(row.bind_sha256) || null });
      });
      return { stepup_token: tok, expires_in: I.stepUpTtl, actions: JSON.parse(String(row.actions)) as string[], target: String(row.target), confirmed_until: until };
    },
  });
}
