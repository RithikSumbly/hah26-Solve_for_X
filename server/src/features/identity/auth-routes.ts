/** Sign-in: passkey (usernameless), invite and recovery redemption, the automation password, and the demo switch. All public, rate limited per address. */
import { ServiceError } from "../runtime.ts";
import { id, nowIso, sha256hex } from "./lib.ts";
import { arr, bool, nstr, num, obj, signedIn, str, webauthn } from "./schemas.ts";
import type { CredRow, Identity, SessionRow } from "./state.ts";
import { loginOptions, registrationOptions, verifyAssertion, verifyRegistration } from "./webauthn.ts";

const LOCK_AFTER = 5;
const LOCK_S = 900;

export function authRoutes(I: Identity): void {
  const { ctx, q, T } = I;

  ctx.route({
    method: "GET", url: "/v1/auth/config", role: "public",
    schema: {
      summary: "How this service signs people in (public)",
      description: "What the sign-in page needs before anyone is signed in: whether passkeys can work here, whether this is a demo (people switched, not signed in), and the session limits. Names no one unless demo mode is on.",
      response: { 200: obj({ passkeys: bool, rp_id: nstr, origin: nstr, https: bool, demo: bool, demo_people: arr(obj({ person: str, role: str, display: str })), enforcing: bool, session_idle_s: num, session_absolute_s: num, step_up_ttl_s: num }) },
    },
    handler() {
      const demo = I.demoOn
        ? (ctx.db.prepare("SELECT person, role, display FROM identity_people WHERE tenant_id=? AND demo=1 AND status='active' ORDER BY rowid").all(T) as { person: string; role: string; display: string }[])
        : [];
      return { passkeys: !!I.rp, rp_id: I.rpId, origin: I.rpOrigin, https: I.https, demo: I.demoOn, demo_people: demo, enforcing: I.enforcing(), session_idle_s: I.idleS, session_absolute_s: I.absS, step_up_ttl_s: I.stepUpTtl };
    },
  });

  ctx.route({
    method: "GET", url: "/v1/auth/options", role: "public",
    schema: { summary: "Passkey sign-in, step one: a challenge (public)", description: "Usernameless: the browser offers the passkeys it holds for this site. The challenge is single use and lasts five minutes. It is a GET because asking for a challenge changes nothing a person did and must not fill the audit ledger; the sign-in itself is ledgered.", response: { 200: obj({ challenge_id: str, options: webauthn }) } },
    async handler() {
      const rp = I.requireRp();
      const options = await loginOptions(rp);
      const cid = ctx.store.tx(() => I.putChallenge("login", null, String(options.challenge)));
      return { challenge_id: cid, options };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/auth/verify", role: "public",
    schema: {
      summary: "Passkey sign-in, step two: the signed challenge (public)",
      description: "Sets the session cookie (HttpOnly, SameSite=Strict, Secure on https) and returns the CSRF token the page must send as x-csrf on every change. A replayed or altered assertion, a counter that went backwards, a wrong origin and a missing user verification are all refused.",
      body: obj({ challenge_id: str, assertion: webauthn }),
      response: { 200: signedIn },
    },
    async handler(req, reply) {
      const rp = I.requireRp();
      const b = req.body as { challenge_id: string; assertion: Record<string, unknown> };
      const ch = I.takeChallenge(b.challenge_id, "login");
      const cred = q.credByCred.get(T, String(b.assertion.id ?? "")) as unknown as CredRow | undefined;
      if (!cred || cred.revoked_at) return I.refuse(req, null, "passkey", "unknown or revoked passkey");
      const who = I.person(cred.person);
      if (!who || who.status !== "active") return I.refuse(req, cred.person, "passkey", "person is not active");
      const v = await verifyAssertion(rp, b.assertion, ch.challenge, I.storedOf(cred));
      if (!v.ok) return I.refuse(req, cred.person, "passkey", v.why);
      I.noteBackup(cred.id, v.backupEligible);
      const s = ctx.store.tx(() => {
        ctx.db.prepare("UPDATE identity_credentials SET sign_count=?, last_used_at=? WHERE tenant_id=? AND id=?").run(v.newCounter, nowIso(), T, cred.id);
        I.noteBackupState(cred, v.backupState, req);
        return I.startSession(who, "passkey", req, { passkey: cred.id });
      });
      I.setCookie(reply, s.tok, s.row.abs_expires_at);
      return I.signedIn(who, s);
    },
  });

  ctx.route({
    method: "POST", url: "/v1/auth/password", role: "public",
    schema: {
      summary: "Automation sign-in with a password (public; accounts an admin flagged as automation only)",
      description: "For service accounts that cannot use a passkey. Such a session can read and hand in incidents but never holds approver or admin, never confirms a step-up and so never approves. Five wrong passwords lock the account for 15 minutes. People never have passwords.",
      body: obj({ person: { type: "string", maxLength: 128 }, password: { type: "string", maxLength: 256 } }),
      response: { 200: signedIn },
    },
    async handler(req, reply) {
      const b = req.body as { person: string; password: string };
      const name = b.person.normalize("NFKC").trim().toLowerCase();
      const who = I.person(name);
      const pw = ctx.db.prepare("SELECT scrypt, fail_count, locked_until FROM identity_passwords WHERE tenant_id=? AND person=?").get(T, name) as { scrypt: string; fail_count: number; locked_until: string | null } | undefined;
      const usable = !!who && who.automation && who.status === "active" && !!pw;
      // The lock is per name and address, and counts unknown names too: the answer is the generic one in every case, so it names no
      // account and says nothing about automation accounts, and a guesser from one address locks nobody else out (F12).
      if (I.recentPasswordFails(name, String(req.ip ?? ""), LOCK_S) >= LOCK_AFTER) {
        await I.checkPassword(b.password, null); // the same work as any other attempt
        return I.refuse(req, name, "password", "account locked");
      }
      const good = await I.checkPassword(b.password, usable ? pw!.scrypt : null);
      if (!usable || !good) return I.refuse(req, name, "password", usable ? "wrong password" : "not an automation account");
      const s = ctx.store.tx(() => {
        return I.startSession(who!, "password", req);
      });
      I.setCookie(reply, s.tok, s.row.abs_expires_at);
      return I.signedIn(who!, s);
    },
  });

  // ---- invite and recovery: the person registers a passkey with the single-use ticket an admin handed them -------------------
  ctx.route({
    method: "POST", url: "/v1/auth/redeem/options", role: "public",
    schema: { summary: "Invite or recovery, step one: registration options (public)", description: "The ticket comes from an admin, is single use and lasts 24 hours. The page reads it from the address fragment, so no server log holds it.", body: obj({ ticket: { type: "string", minLength: 10, maxLength: 200 } }), response: { 200: obj({ challenge_id: str, options: webauthn, person: str, kind: str }) } },
    async handler(req) {
      const rp = I.requireRp();
      const t = I.ticketOf((req.body as { ticket: string }).ticket);
      const who = I.person(t.person);
      if (!who || who.status === "disabled" || who.automation) throw new ServiceError(403, "ticket_invalid", "Refused. That invite is not valid. An admin issues a new one.");
      const options = await registrationOptions(rp, who.person, who.display, t.kind === "recovery" ? [] : I.credsOf(who.person).map(I.storedOf));
      const cid = ctx.store.tx(() => {
        const c = I.putChallenge("register", who.person, String(options.challenge), { ticket: t.hash });
        ctx.record("identity", "identity.invite_opened", who.person, { kind: t.kind });
        return c;
      });
      return { challenge_id: cid, options, person: who.person, kind: t.kind };
    },
  });

  ctx.route({
    method: "POST", url: "/v1/auth/redeem", role: "public",
    schema: {
      summary: "Invite or recovery, step two: register the passkey and sign in (public)",
      description: "Uses the ticket up. A recovery also revokes the person's earlier passkeys and signs them out everywhere, because a lost device is the reason for it. The first passkey makes the person active.",
      body: obj({ ticket: str, challenge_id: str, attestation: webauthn, label: { type: "string", maxLength: 60 } }, ["ticket", "challenge_id", "attestation"]),
      response: { 200: signedIn },
    },
    async handler(req, reply) {
      const rp = I.requireRp();
      const b = req.body as { ticket: string; challenge_id: string; attestation: Record<string, unknown>; label?: string };
      const t = I.ticketOf(b.ticket);
      const ch = I.takeChallenge(b.challenge_id, "register");
      if (ch.person !== t.person || ch.payload.ticket !== t.hash) throw new ServiceError(400, "challenge_expired", "Refused. That registration does not belong to this invite. Start again from the invite.");
      const who = I.person(t.person);
      if (!who || who.status === "disabled" || who.automation) throw new ServiceError(403, "ticket_invalid", "Refused. That invite is not valid. An admin issues a new one.");
      const v = await verifyRegistration(rp, b.attestation, ch.challenge);
      if (!v.ok) throw new ServiceError(400, "registration_failed", "Refused. The passkey was not accepted by the service. Try again, and confirm with your fingerprint, face or device PIN.");
      const out = ctx.store.tx(() => {
        const used = Number((ctx.db.prepare("UPDATE identity_tickets SET used_at=? WHERE tenant_id=? AND hash=? AND used_at IS NULL").run(nowIso(), T, t.hash) as { changes: number | bigint }).changes);
        if (used !== 1) throw new ServiceError(403, "ticket_invalid", "Refused. That invite was just used.");
        let ended = 0;
        if (t.kind === "recovery") {
          ctx.db.prepare("UPDATE identity_credentials SET revoked_at=? WHERE tenant_id=? AND person=? AND revoked_at IS NULL").run(nowIso(), T, who.person);
          ended = I.revokeSessionsOf(who.person, "recovery");
        }
        const pid = id("pk");
        try {
          ctx.db.prepare("INSERT INTO identity_credentials (tenant_id, id, person, cred_id, public_key, sign_count, transports, label, created_at, backup_eligible, backup_state) VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(T, pid, who.person, v.credId, v.publicKey, v.signCount, JSON.stringify(v.transports), (b.label ?? "").slice(0, 60), nowIso(), v.backupEligible ? 1 : 0, v.backupState ? 1 : 0);
        } catch {
          throw new ServiceError(409, "passkey_exists", "Refused. That passkey is already registered to someone. Use another authenticator.");
        }
        ctx.db.prepare("UPDATE identity_people SET status='active' WHERE tenant_id=? AND person=? AND status='invited'").run(T, who.person);
        const live = { ...who, status: "active" };
        const s = I.startSession(live, "passkey", req, { passkey: pid, via: t.kind });
        ctx.record(s.principal, "identity.invite_redeemed", who.person, { kind: t.kind, passkey: pid, sessions_ended: ended });
        ctx.record(s.principal, "identity.passkey_added", pid, { person: who.person, label: (b.label ?? "").slice(0, 60), via: t.kind });
        return { who: live, s };
      });
      I.setCookie(reply, out.s.tok, out.s.row.abs_expires_at);
      return I.signedIn(out.who, out.s);
    },
  });

  // ---- the demo switch: exists only when the operator turned demo mode on, on a loopback bind outside production ---------------
  ctx.route({
    method: "POST", url: "/v1/auth/demo", role: "public",
    schema: {
      summary: "Demo mode: switch to a seeded person (public; off unless demo mode is on)",
      description: "Not a sign-in: demo mode switches between seeded people so one laptop can show a two-person approval. It exists only when the service was started with demo mode on a loopback address outside production, and answers 403 everywhere else. The person still gets a real session, and every approval still goes through the service's two-person rule and step-up.",
      body: obj({ person: { type: "string", maxLength: 128 } }),
      response: { 200: signedIn },
    },
    handler(req, reply) {
      if (!I.demoOn) throw new ServiceError(403, "demo_off", "Refused. Demo mode is off on this service. People sign in with a passkey.");
      const name = (req.body as { person: string }).person.normalize("NFKC").trim().toLowerCase();
      const who = I.person(name);
      if (!who || !who.demo || who.status !== "active") throw new ServiceError(403, "demo_unknown", "Refused. That person is not part of this demo.");
      const old = I.cookieOf(req);
      const s = ctx.store.tx(() => {
        // Switching ends the session being left, so the demo never piles up open sessions for people nobody is signed in as.
        const prev = old ? (q.sessByToken.get(sha256hex(old)) as unknown as SessionRow | undefined) : undefined;
        if (prev && !prev.revoked_at) q.revokeSession.run(nowIso(), "demo switch", T, prev.id);
        const s2 = I.startSession(who, "demo", req, { demo: true, note: "Demo mode: switched to this person." });
        ctx.record(s2.principal, "identity.demo_switch", who.person, { from_session: prev?.id ?? null });
        return s2;
      });
      I.setCookie(reply, s.tok, s.row.abs_expires_at);
      return I.signedIn(who, s);
    },
  });
}

