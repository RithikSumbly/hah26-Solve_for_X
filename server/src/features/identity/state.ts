/**
 * The identity feature's working parts: who a request is (a session cookie), what a session may do, sign-in bookkeeping,
 * the WebAuthn ceremonies' single-use challenges, and step-up. The route files are thin; the rules live here.
 */
import fs from "node:fs";
import { ServiceError, type FastifyReply, type FastifyRequest, type FeatureContext, type Principal } from "../runtime.ts";
import { PERSON, checkPassword, csrfOf, expiredCookie, id, isLoopbackHost, nowIso, plus, readCookie, safeEqual, sessionCookie, sha256hex, token, type PersonRole } from "./lib.ts";
import type { Rp } from "./webauthn.ts";

export type Cfg = {
  demo: boolean; demoPeople: string[]; bootstrap: string[]; bootstrapTicketFile: string | null; requireSessions: boolean; extraOrigins: string[]; demoSensorKeyFile: string | null;
};
export type Ctx = FeatureContext<Cfg>;

export const T = "default";
export const STEPUP_ACTIONS = ["approval.issue", "rule.enforce", "rule.restore", "correlation.approve", "correlation.activate", "library.severity", "passkey.add", "passkey.remove", "admin.people", "automation.contain", "automation.release", "automation.resume"] as const;
/** The actions whose target is a rule, and whose bind is that rule's sha256. */
export const RULE_ACTIONS = ["approval.issue", "rule.enforce", "rule.restore", "correlation.approve", "correlation.activate", "library.severity"] as const;
export const isRuleAction = (a: string): boolean => (RULE_ACTIONS as readonly string[]).includes(a);
const TICKET_TTL_S = 24 * 3600;
const CHALLENGE_TTL_S = 300;
export const MAX_SESSIONS = 10;

export interface PersonRow { person: string; display: string; role: PersonRole; tags: string[]; status: string; automation: boolean; demo: boolean; created_at: string }
export interface SessionRow { id: string; person: string; method: string; created_at: string; last_seen_at: string; idle_expires_at: string; abs_expires_at: string; stepup_at: string | null; ip: string; ua: string; revoked_at: string | null }
export interface CredRow { id: string; person: string; cred_id: string; public_key: string; sign_count: number; transports: string; label: string; created_at: string; last_used_at: string | null; revoked_at: string | null; backup_eligible: number | null; backup_state: number | null }
type Row = Record<string, unknown>;

export type Identity = ReturnType<typeof makeIdentity>;

export function makeIdentity(ctx: Ctx) {
  const cc = ctx.coreConfig;
  const cfg = ctx.cfg;
  const loop = isLoopbackHost(cc.host);
  // WebAuthn rejects an IP address as a relying-party id: on a loopback bind the console is reached at localhost.
  const rpId = cc.rpId ?? (loop ? "localhost" : null);
  const rpOrigin = cc.rpOrigin ?? (loop ? `http://localhost:${cc.port}` : null);
  const origins = [...new Set([rpOrigin, ...cfg.extraOrigins].filter((x): x is string => !!x))];
  const https = !!rpOrigin?.startsWith("https://");
  const cookieName = https ? "__Host-mth_session" : "mth_session";
  const rp: Rp | null = rpId ? { id: rpId, name: "Mithridate", origins } : null;
  // The demo switch exists only on a loopback bind outside production. Anything else holds the feature: it never half-starts.
  // The public sandbox (MITHRIDATE_SANDBOX=1, no outbound network, tight limits) is the one explicit exception: it needs demo mode on, and demo mode off loopback needs it.
  if (cc.sandbox && !cfg.demo) {
    throw new Error("The public sandbox is refused without demo mode. Set MITHRIDATE_F_IDENTITY_DEMO=1 or unset MITHRIDATE_SANDBOX.");
  }
  if (cc.sandbox && !loop && !cc.rpOrigin) {
    throw new Error("The public sandbox on a public address needs MITHRIDATE_RP_ORIGIN (the https address people open): sessions and the CSRF check are bound to it.");
  }
  if (cfg.demo && !cc.sandbox && (!loop || process.env.NODE_ENV === "production")) {
    throw new Error("Demo mode is refused: it is allowed only when the service listens on loopback and NODE_ENV is not production. Unset MITHRIDATE_F_IDENTITY_DEMO.");
  }
  const demoOn = cfg.demo;
  const idleS = cc.sessionIdleS;
  const absS = cc.sessionAbsoluteS;
  const stepUpTtl = cc.stepUpTtlS;

  const db = ctx.db;
  const q = {
    person: db.prepare("SELECT person, display, role, tags, status, automation, demo, created_at FROM identity_people WHERE tenant_id=? AND person=?"),
    anyHuman: db.prepare("SELECT 1 AS x FROM identity_people WHERE tenant_id=? AND automation=0 LIMIT 1"),
    sessByToken: db.prepare("SELECT id, person, method, created_at, last_seen_at, idle_expires_at, abs_expires_at, stepup_at, ip, ua, revoked_at FROM identity_sessions WHERE token_hash=?"),
    sessById: db.prepare("SELECT id, person, method, created_at, last_seen_at, idle_expires_at, abs_expires_at, stepup_at, ip, ua, revoked_at FROM identity_sessions WHERE tenant_id=? AND id=?"),
    touch: db.prepare("UPDATE identity_sessions SET last_seen_at=?, idle_expires_at=? WHERE tenant_id=? AND id=? AND revoked_at IS NULL"),
    credByCred: db.prepare("SELECT id, person, cred_id, public_key, sign_count, transports, label, created_at, last_used_at, revoked_at, backup_eligible, backup_state FROM identity_credentials WHERE tenant_id=? AND cred_id=?"),
    credsOf: db.prepare("SELECT id, person, cred_id, public_key, sign_count, transports, label, created_at, last_used_at, revoked_at, backup_eligible, backup_state FROM identity_credentials WHERE tenant_id=? AND person=? AND revoked_at IS NULL ORDER BY created_at"),
    takeChallenge: db.prepare("UPDATE identity_challenges SET used_at=? WHERE tenant_id=? AND id=? AND kind=? AND used_at IS NULL AND expires_at>?"),
    challenge: db.prepare("SELECT id, kind, person, challenge, payload FROM identity_challenges WHERE tenant_id=? AND id=?"),
    putChallenge: db.prepare("INSERT INTO identity_challenges (tenant_id, id, kind, person, challenge, payload, expires_at) VALUES (?,?,?,?,?,?,?)"),
    putSession: db.prepare("INSERT INTO identity_sessions (tenant_id, id, token_hash, person, method, created_at, last_seen_at, idle_expires_at, abs_expires_at, ip, ua) VALUES (?,?,?,?,?,?,?,?,?,?,?)"),
    revokeSession: db.prepare("UPDATE identity_sessions SET revoked_at=?, revoked_by=? WHERE tenant_id=? AND id=? AND revoked_at IS NULL"),
    revokePerson: db.prepare("UPDATE identity_sessions SET revoked_at=?, revoked_by=? WHERE tenant_id=? AND person=? AND revoked_at IS NULL"),
    revokeAll: db.prepare("UPDATE identity_sessions SET revoked_at=?, revoked_by=? WHERE tenant_id=? AND revoked_at IS NULL"),
    signin: db.prepare("INSERT INTO identity_signins (tenant_id, id, ts, person, method, outcome, ip, ua, reason) VALUES (?,?,?,?,?,?,?,?,?)"),
    stepup: db.prepare("SELECT nonce, session_id, person, actions, remaining, target, bind_sha256, method, verified_at, expires_at FROM identity_stepups WHERE tenant_id=? AND nonce=?"),
    stepupByToken: db.prepare("SELECT nonce, session_id, person, actions, remaining, target, bind_sha256, method, verified_at, expires_at FROM identity_stepups WHERE token_hash=?"),
    ruleYaml: db.prepare("SELECT yaml FROM rules WHERE id=?"),
  };

  const toPerson = (r: Row | undefined): PersonRow | null =>
    r ? { person: String(r.person), display: String(r.display), role: r.role as PersonRole, tags: JSON.parse(String(r.tags)) as string[], status: String(r.status), automation: !!r.automation, demo: !!r.demo, created_at: String(r.created_at) } : null;
  const person = (name: string): PersonRow | null => toPerson(q.person.get(T, name) as Row | undefined);
  // A demo session is only a session while demo mode is on: a restart without it ends them all (F13).
  const activeSession = (s: SessionRow | undefined, now = Date.now()): s is SessionRow =>
    !!s && !s.revoked_at && (s.method !== "demo" || demoOn) && Date.parse(s.idle_expires_at) > now && Date.parse(s.abs_expires_at) > now;

  const principalOf = (s: SessionRow, who: PersonRow): Principal => ({
    keyId: "", ref: s.id, role: who.role, label: who.person, person: who.person, kind: "session", sessionId: s.id, ...(s.stepup_at ? { stepUpAt: s.stepup_at } : {}), tenant: T,
  });
  const cookieOf = (req: FastifyRequest): string | null => readCookie(req.headers.cookie, cookieName);
  /**
   * Whether the request authenticated by API key. The CSRF check asks this of the authentication result, not of the header's
   * spelling: a malformed Authorization header authenticates nothing, so it must not excuse a cookie request from the check (F11).
   */
  const byKey = (req: FastifyRequest): boolean => req.principal?.kind === "key";
  const anyHuman = (): boolean => !!q.anyHuman.get(T);
  /** Whether keys are refused for approvals: from the first person on, or when the operator says so. */
  const enforcing = (): boolean => cfg.requireSessions || !!q.anyHuman.get(T);

  // ---- sign-in bookkeeping ---------------------------------------------------------------------------------------
  const failSeen = new Map<string, true>();
  /** Failed password sign-ins of this name from this address in the lockout window (an unknown name counts too, so a lock names nobody). */
  const recentPasswordFails = (name: string, ip: string, windowS: number): number =>
    Number((db.prepare("SELECT COUNT(*) AS n FROM identity_signins WHERE tenant_id=? AND person=? AND ip=? AND method='password' AND outcome='failed' AND reason<>'account locked' AND ts>?").get(T, name, ip, plus(-windowS)) as { n: number }).n);
  const idOfReq = (req: FastifyRequest) => ({ ip: String(req.ip ?? ""), ua: String(req.headers["user-agent"] ?? "").slice(0, 200) });

  /** Every failed attempt is a row for the admin; the ledger gets the first one per person, address and minute, so it cannot be flooded. */
  function refuse(req: FastifyRequest, who: string | null, method: string, reason: string, message = "Refused. That sign-in was not accepted."): never {
    const { ip, ua } = idOfReq(req);
    const minute = nowIso().slice(0, 16);
    const key = `${who ?? "?"}|${ip}|${minute}`;
    const first = !failSeen.has(key);
    if (failSeen.size > 5000) failSeen.clear();
    failSeen.set(key, true);
    ctx.store.tx(() => {
      q.signin.run(T, id("si"), nowIso(), who, method, "failed", ip, ua, reason.slice(0, 200));
      if (first) ctx.record("identity", "identity.signin_failed", who, { method, ip, minute, reason: reason.slice(0, 120), aggregate: "first failure in this minute for this person and address" });
    });
    throw new ServiceError(401, "signin_failed", message);
  }

  function setCookie(reply: FastifyReply, tok: string, expiresAt: string): void {
    reply.header("set-cookie", sessionCookie(cookieName, tok, (Date.parse(expiresAt) - Date.now()) / 1000, https));
  }
  function dropCookie(reply: FastifyReply): void {
    reply.header("set-cookie", expiredCookie(cookieName, https));
  }

  /** Inside a transaction: creates the session and its sign-in rows and ledger entry. The token is returned once. */
  function startSession(who: PersonRow, method: string, req: FastifyRequest, extra: Record<string, unknown> = {}): { tok: string; row: SessionRow; principal: Principal } {
    const tok = token(32);
    const now = Date.now();
    const sid = id("ses");
    const abs = plus(absS, now);
    const idle = plus(Math.min(idleS, absS), now);
    const { ip, ua } = idOfReq(req);
    // The session this request came in with ends at sign-in, and a person keeps at most MAX_SESSIONS open: sessions do not pile up (F13).
    const presented = cookieOf(req);
    const prev = presented ? (q.sessByToken.get(sha256hex(presented)) as unknown as SessionRow | undefined) : undefined;
    if (prev && !prev.revoked_at) q.revokeSession.run(nowIso(), "sign-in", T, prev.id);
    q.putSession.run(T, sid, sha256hex(tok), who.person, method, nowIso(), nowIso(), idle, abs, ip, ua);
    if (typeof extra.passkey === "string") db.prepare("UPDATE identity_sessions SET credential_id=? WHERE tenant_id=? AND id=?").run(extra.passkey, T, sid);
    db.prepare("UPDATE identity_sessions SET revoked_at=?, revoked_by='session cap' WHERE tenant_id=? AND person=? AND revoked_at IS NULL AND id NOT IN (SELECT id FROM identity_sessions WHERE tenant_id=? AND person=? AND revoked_at IS NULL ORDER BY created_at DESC, rowid DESC LIMIT ?)").run(nowIso(), T, who.person, T, who.person, MAX_SESSIONS);
    q.signin.run(T, id("si"), nowIso(), who.person, method, "ok", ip, ua, "");
    const row: SessionRow = { id: sid, person: who.person, method, created_at: nowIso(), last_seen_at: nowIso(), idle_expires_at: idle, abs_expires_at: abs, stepup_at: null, ip, ua, revoked_at: null };
    const principal = principalOf(row, who);
    ctx.record(principal, "identity.signin", who.person, { method, session: sid, ip, ...extra });
    return { tok, row, principal };
  }

  function signedIn(who: PersonRow, s: { tok: string; row: SessionRow }) {
    return { person: who.person, role: who.role, csrf: csrfOf(s.tok), method: s.row.method, expires: s.row.abs_expires_at, idle_expires: s.row.idle_expires_at, demo: s.row.method === "demo" };
  }

  // ---- challenges (one WebAuthn ceremony: single use, five minutes) --------------------------------------------------
  function putChallenge(kind: string, who: string | null, challenge: string, payload: Record<string, unknown> = {}): string {
    const cid = id("ch");
    q.putChallenge.run(T, cid, kind, who, challenge, JSON.stringify(payload), plus(CHALLENGE_TTL_S));
    return cid;
  }
  /** Marks the challenge used at once (a failed attempt burns it) and returns it, or refuses. */
  function takeChallenge(cid: string, kind: string): { person: string | null; challenge: string; payload: Record<string, unknown> } {
    const done = ctx.store.tx(() => (q.takeChallenge.run(nowIso(), T, cid, kind, nowIso()) as { changes: number | bigint }).changes);
    if (Number(done) !== 1) throw new ServiceError(400, "challenge_expired", "Refused. That confirmation request expired or was already used. Start again.");
    const r = q.challenge.get(T, cid) as Row;
    return { person: (r.person as string | null) ?? null, challenge: String(r.challenge), payload: JSON.parse(String(r.payload)) as Record<string, unknown> };
  }

  // ---- tickets -------------------------------------------------------------------------------------------------------
  function issueTicket(who: string, kind: "invite" | "recovery", by: string): { ticket: string; expires_at: string } {
    const raw = token(24);
    const expires = plus(TICKET_TTL_S);
    // The older open tickets of this kind for this person stop working: one live ticket per person and kind.
    ctx.db.prepare("UPDATE identity_tickets SET used_at=? WHERE tenant_id=? AND person=? AND kind=? AND used_at IS NULL").run(nowIso(), T, who, kind);
    ctx.db.prepare("INSERT INTO identity_tickets (tenant_id, hash, person, kind, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?)").run(T, sha256hex(raw), who, kind, by, nowIso(), expires);
    return { ticket: raw, expires_at: expires };
  }
  function ticketOf(raw: string): { hash: string; person: string; kind: string } {
    const r = ctx.db.prepare("SELECT hash, person, kind, expires_at, used_at FROM identity_tickets WHERE tenant_id=? AND hash=?").get(T, sha256hex(raw)) as Row | undefined;
    if (!r || r.used_at || Date.parse(String(r.expires_at)) <= Date.now()) throw new ServiceError(403, "ticket_invalid", "Refused. That invite is not valid: it was used, it expired, or it was replaced. An admin issues a new one.");
    return { hash: String(r.hash), person: String(r.person), kind: String(r.kind) };
  }

  // ---- people -----------------------------------------------------------------------------------------------------------
  function requireSession(req: FastifyRequest): { p: Principal; who: PersonRow; session: SessionRow } {
    const p = ctx.principal(req);
    if (p.kind !== "session" || !p.sessionId) throw new ServiceError(403, "session_required", "Refused. This needs a signed-in person. An API key has no sessions and no passkeys.");
    const who = person(p.person ?? "");
    const session = q.sessById.get(T, p.sessionId) as unknown as SessionRow | undefined;
    if (!who || !session) throw new ServiceError(401, "unauthorized", "Not signed in.");
    return { p, who, session };
  }

  /** The unacknowledged notices of a person that this session may see, newest first (see noticeFor). */
  function visibleNotices(who: string, sessionId: string): { id: string; kind: string; detail: string; created_at: string }[] {
    const rows = db.prepare("SELECT id, kind, detail, created_at FROM identity_notices WHERE tenant_id=? AND person=? AND seen_at IS NULL ORDER BY created_at DESC, rowid DESC").all(T, who) as { id: string; kind: string; detail: string; created_at: string }[];
    if (!rows.length) return [];
    const cred = db.prepare("SELECT c.created_at FROM identity_sessions s JOIN identity_credentials c ON c.tenant_id=s.tenant_id AND c.id=s.credential_id WHERE s.tenant_id=? AND s.id=?").get(T, sessionId) as { created_at: string } | undefined;
    return rows.filter((r) => {
      const earlier = db.prepare("SELECT 1 x FROM identity_credentials WHERE tenant_id=? AND person=? AND created_at<? LIMIT 1").get(T, who, r.created_at);
      return !earlier || (!!cred && cred.created_at < r.created_at);
    });
  }

  function revokeSessionsOf(who: string, by: string): number {
    return Number((q.revokePerson.run(nowIso(), by, T, who) as { changes: number | bigint }).changes);
  }

  // ---- step-up -----------------------------------------------------------------------------------------------------------
  const digestOf = (nonce: string, actions: string[], target: string, bind: string): Buffer =>
    Buffer.from(sha256hex(`mithridate.stepup/1|${nonce}|${[...actions].sort().join(",")}|${target}|${bind}`), "hex");

  type Refusal = { ok: false; status: number; code: string; message: string };
  const needStepUp = (message: string): Refusal => ({ ok: false, status: 403, code: "step_up_required", message });

  /**
   * Checks and spends one use of a step-up token for `action` on `target`. The token is bound to the session, the person, the
   * action and the target, expires, and to a bind the server computed when the confirmation was asked for (for a rule, the sha256 of
   * its text). The bind is mandatory: a stored empty bind, or one that is not what the server derives now, is a refusal. Each action
   * named at confirmation can be used once.
   */
  function consumeStepUp(req: FastifyRequest, p: Principal, action: string, target: string): { ok: true; nonce: string } | Refusal {
    const raw = req.headers["x-stepup"];
    if (typeof raw !== "string" || !raw) return needStepUp("Confirm with your passkey first. This needs a passkey confirmation from the last " + stepUpTtl + " seconds, for this rule only.");
    const row = q.stepupByToken.get(sha256hex(raw)) as Row | undefined;
    if (!row || !row.verified_at) return needStepUp("That confirmation is not valid. Confirm with your passkey again.");
    if (String(row.session_id) !== p.sessionId || String(row.person) !== p.person) return needStepUp("That confirmation belongs to another session. Confirm with your own passkey.");
    if (Date.parse(String(row.expires_at)) <= Date.now()) return needStepUp("That confirmation expired. Confirm with your passkey again.");
    if (String(row.target) !== target) return needStepUp("That confirmation was for a different rule. Confirm again for this one.");
    const remaining = JSON.parse(String(row.remaining)) as string[];
    if (!remaining.includes(action)) return needStepUp(`That confirmation was already used for ${action}, or never covered it. Confirm with your passkey again.`);
    const wantBind = String(row.bind_sha256 ?? "");
    const now = bindFor(action, target);
    if (!wantBind || !now || wantBind !== now) return needStepUp(isRuleAction(action) ? "The rule changed after you confirmed, or the confirmation carries no rule fingerprint. Review the rule and confirm with your passkey again." : "That confirmation does not match this change. Confirm with your passkey again.");
    const left = remaining.filter((a) => a !== action);
    const spent = ctx.store.tx(() => Number((ctx.db.prepare("UPDATE identity_stepups SET remaining=?, used_at=CASE WHEN ?=0 THEN ? ELSE used_at END WHERE tenant_id=? AND nonce=? AND remaining=?").run(JSON.stringify(left), left.length, nowIso(), T, String(row.nonce), String(row.remaining)) as { changes: number | bigint }).changes));
    if (spent !== 1) return needStepUp("That confirmation was just used. Confirm with your passkey again.");
    ctx.store.tx(() => {
      ctx.record(p, "identity.stepup_consumed", target, { action, nonce: String(row.nonce), method: String(row.method), session: p.sessionId, for_request: req.id });
    });
    return { ok: true, nonce: String(row.nonce) };
  }

  const ruleSha = (ruleId: string): string => {
    const r = q.ruleYaml.get(ruleId) as { yaml?: string } | undefined;
    if (r?.yaml) return sha256hex(r.yaml);
    // A correlation rule (the correlation feature's own table) is bound by its text hash the same way. Absent table: no such rule.
    try {
      const c = ctx.db.prepare("SELECT yaml FROM correlation_rule WHERE tenant_id=? AND id=?").get(T, ruleId) as { yaml?: string } | undefined;
      return c?.yaml ? sha256hex(c.yaml) : "";
    } catch { return ""; }
  };
  /** What a confirmation is bound to, from what the server sees: a rule's text hash, or a fingerprint of the action and target. Empty: no such target. */
  function bindFor(action: string, target: string): string {
    if (isRuleAction(action)) return ruleSha(target);
    return target ? sha256hex(`mithridate.bind/1|${action}|${target}`) : "";
  }

  // ---- the credential for a person, on a request ---------------------------------------------------------------------------
  const provider = {
    name: "identity",
    async authenticate(req: FastifyRequest) {
      const tok = cookieOf(req);
      if (!tok) return null;
      const s = q.sessByToken.get(sha256hex(tok)) as unknown as SessionRow | undefined;
      const now = Date.now();
      if (!activeSession(s, now)) return null;
      const who = person(s.person);
      if (!who || who.status !== "active") return null;
      // Sliding idle timeout, written at most every 30 s per session, never past the absolute limit.
      if (now - Date.parse(s.last_seen_at) > 30_000) {
        const idle = new Date(Math.min(now + idleS * 1000, Date.parse(s.abs_expires_at))).toISOString();
        try { q.touch.run(nowIso(), idle, T, s.id); } catch { /* a busy database never fails a request over a timestamp */ }
        s.idle_expires_at = idle;
      }
      return { ok: true as const, principal: principalOf(s, who) };
    },
  };

  return {
    ctx, cfg, rp, rpId, rpOrigin, origins, https, cookieName, demoOn, loop, idleS, absS, stepUpTtl, q, T,
    person, toPerson, activeSession, principalOf, cookieOf, byKey, anyHuman, enforcing, bindFor, recentPasswordFails, refuse, setCookie, dropCookie, startSession, signedIn, putChallenge, takeChallenge,
    /**
     * Inside the transaction that issues a recovery ticket (F9 residual): the webhook event (person, who issued it, when; never the ticket)
     * and a notice the person sees once at their next sign-in.
     */
    announceRecovery(who: string, by: string): void {
      const at = nowIso();
      ctx.db.prepare("INSERT INTO identity_notices (tenant_id, id, person, kind, detail, created_at) VALUES (?,?,?,?,?,?)").run(T, id("nt"), who, "recovery_issued", JSON.stringify({ issued_by: by, issued_at: at }), at);
      ctx.facade.notify("identity", "identity.recovery_issued", { person: who, issued_by: by, issued_at: at });
    },
    /**
     * The newest unacknowledged notice this session may see (security pass 9, L3). A recovery notice belongs to the person, not to whoever
     * redeems the ticket: a session sees it when its passkey existed before the recovery was issued (the real person signing in before the
     * ticket is used), or when the person had no earlier passkey at all (then whoever signs in, until it is acknowledged). A session opened
     * by the recovery's own new passkey never sees it when an earlier passkey existed. Not marked seen here: see ackNotice.
     */
    noticeFor(who: string, sessionId: string): { kind: string; issued_by: string; issued_at: string } | null {
      const r = visibleNotices(who, sessionId)[0];
      if (!r) return null;
      const d = JSON.parse(r.detail) as { issued_by: string; issued_at: string };
      return { kind: r.kind, issued_by: d.issued_by, issued_at: d.issued_at };
    },
    /** Acknowledges the notices this session may see. Returns how many. */
    ackNotice(who: string, sessionId: string): number {
      const rows = visibleNotices(who, sessionId);
      for (const r of rows) db.prepare("UPDATE identity_notices SET seen_at=? WHERE tenant_id=? AND id=?").run(nowIso(), T, r.id);
      return rows.length;
    },
    issueTicket, ticketOf, requireSession, revokeSessionsOf, digestOf, consumeStepUp, ruleSha, provider, idOfReq, checkPassword, safeEqual, PERSON,
    requireRp(): Rp {
      if (!rp) throw new ServiceError(503, "passkeys_not_configured", "Not available. Passkeys need a relying-party id: set MITHRIDATE_RP_ID and MITHRIDATE_RP_ORIGIN to the address people use to open the console (https, or http://localhost).");
      return rp;
    },
    credsOf: (who: string) => (q.credsOf.all(T, who) as unknown as CredRow[]),
    storedOf: (c: CredRow) => ({ credId: c.cred_id, publicKey: c.public_key, signCount: Number(c.sign_count), transports: JSON.parse(c.transports) as string[], backupEligible: c.backup_eligible === null || c.backup_eligible === undefined ? null : !!c.backup_eligible, backupState: c.backup_state === null || c.backup_state === undefined ? null : !!c.backup_state }),
    /**
     * Inside a transaction: remembers the backed-up (BS) bit of the assertion. BS may change legitimately (a passkey gets synced), so
     * the sign-in is accepted; a change from a known value is a sign-in audit row and a ledger entry (F20 residual).
     */
    noteBackupState(c: CredRow, now: boolean, req: FastifyRequest): void {
      const old = c.backup_state === null || c.backup_state === undefined ? null : !!c.backup_state;
      if (old === now) return;
      db.prepare("UPDATE identity_credentials SET backup_state=? WHERE tenant_id=? AND id=?").run(now ? 1 : 0, T, c.id);
      if (old === null) return;
      const { ip, ua } = idOfReq(req);
      q.signin.run(T, id("si"), nowIso(), c.person, "passkey", "backup_state_changed", ip, ua, `passkey ${c.id}: backed up ${old ? "yes" : "no"} to ${now ? "yes" : "no"}`);
      ctx.record("identity", "identity.passkey_backup_state_changed", c.person, { passkey: c.id, old, new: now });
    },
    /** Remembers a passkey's backup eligibility the first time it is seen (credentials made before the column existed). */
    noteBackup(credRowId: string, eligible: boolean): void {
      db.prepare("UPDATE identity_credentials SET backup_eligible=? WHERE tenant_id=? AND id=? AND backup_eligible IS NULL").run(eligible ? 1 : 0, T, credRowId);
    },
    exists: (path: string) => fs.existsSync(path),
  };
}
