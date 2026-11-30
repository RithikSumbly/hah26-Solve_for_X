/**
 * F1 Identity and access, on the FIXTURE engine: passkey registration and sign-in with a software authenticator, sessions,
 * CSRF, step-up before approval, and the two-person rule bound to authenticated people.
 */
import { createHash } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { FIXTURE_NOVEL_EVENT, nd } from "./helpers.ts";
import { makeFeatureApp } from "./features-helpers.ts";
import { SoftAuthenticator } from "./webauthn-soft.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const ORIGIN = "http://localhost:8931";
const mk = async (over: Record<string, unknown> = {}) => {
  const t = await makeFeatureApp(["identity"], { rpId: "localhost", rpOrigin: ORIGIN, port: 8931, ...over });
  open.push(t);
  return t;
};

interface Sess { person: string; auth: SoftAuthenticator; cookie: string; csrf: string }
const JSON_H = { "content-type": "application/json" };
const call = (t: T, method: "GET" | "POST" | "DELETE" | "PATCH", url: string, headers: Record<string, string> = {}, body?: unknown) =>
  t.app.inject({ method, url, headers: { ...headers, ...(body !== undefined ? JSON_H : {}) }, ...(body !== undefined ? { payload: JSON.stringify(body) } : {}) });
const cookieOf = (res: { headers: Record<string, unknown> }): string => String(res.headers["set-cookie"] ?? "").split(";")[0]!;
const asSession = (s: Sess, extra: Record<string, string> = {}) => ({ cookie: s.cookie, origin: ORIGIN, "x-csrf": s.csrf, ...extra });

async function redeemTicket(t: T, ticket: string, person: string, auth = new SoftAuthenticator(), origin = ORIGIN): Promise<Sess> {
  const opt = (await call(t, "POST", "/v1/auth/redeem/options", {}, { ticket })).json();
  const res = await call(t, "POST", "/v1/auth/redeem", {}, { ticket, challenge_id: opt.challenge_id, attestation: auth.register(opt.options, origin), label: "soft" });
  expect(res.statusCode, res.body).toBe(200);
  return { person, auth, cookie: cookieOf(res), csrf: res.json().csrf };
}
/** The first-run admin: made with the admin key (the bootstrap path, open only before any person exists), then signed in. */
const roots = new WeakMap<T, Sess>();
async function root(t: T): Promise<Sess> {
  const known = roots.get(t);
  if (known) return known;
  const made = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "root@soc.example", role: "admin" });
  expect(made.statusCode, made.body).toBe(201);
  const s = await redeemTicket(t, made.json().invite.ticket, "root@soc.example");
  roots.set(t, s);
  return s;
}
/** A change to people: a signed-in admin with a fresh step-up bound to that person (what the console does). */
async function asRoot(t: T, method: "POST" | "PATCH", url: string, target: string, body: unknown = {}) {
  const s = await root(t);
  const o = (await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action: "admin.people", target })).json();
  const v = await call(t, "POST", "/v1/auth/stepup/verify", asSession(s), { challenge_id: o.challenge_id, assertion: s.auth.assert(o.options, ORIGIN) });
  expect(v.statusCode, v.body).toBe(200);
  return call(t, method, url, asSession(s, { "x-stepup": v.json().stepup_token }), body);
}
/** The admin adds a person and the person registers a soft passkey from the invite: returns their signed-in session. */
async function enrol(t: T, person: string, role: string, auth = new SoftAuthenticator()): Promise<Sess> {
  await root(t);
  const made = await asRoot(t, "POST", "/v1/admin/people", person, { person, role });
  expect(made.statusCode, made.body).toBe(201);
  return redeemTicket(t, made.json().invite.ticket as string, person, auth);
}
async function signIn(t: T, auth: SoftAuthenticator, over: { origin?: string; rpId?: string; bump?: boolean; counterTo?: number } = {}) {
  const o = (await call(t, "GET", "/v1/auth/options")).json();
  const res = await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o.challenge_id, assertion: auth.assert(o.options, over.origin ?? ORIGIN, over.rpId, over) });
  return { res, o };
}

async function makeRule(t: T): Promise<string> {
  const res = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
  expect(res.statusCode).toBe(202);
  await t.svc.idle();
  return (await call(t, "GET", "/v1/rules", t.h("viewer"))).json().rules[0].id as string;
}
const ruleSha = async (t: T, id: string) => (await call(t, "GET", `/v1/rules/${id}`, t.h("viewer"))).json().rule_sha256 as string;

/** The console's sequence: one assertion that covers issuing the approval and presenting it, for this rule. */
async function stepUp(t: T, s: Sess, target: string, bind: string, action = "approval.issue", also: string[] = ["rule.enforce"]) {
  // The bind is the service's own (the rule's sha256 now); the page may say which text it reviewed, and a stale text is refused.
  const o = (await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action, also, target, ...(bind ? { bind_sha256: bind } : {}) })).json();
  const v = await call(t, "POST", "/v1/auth/stepup/verify", asSession(s), { challenge_id: o.challenge_id, assertion: s.auth.assert(o.options, ORIGIN) });
  return { v, o };
}
const APPROVE = { reason: "Canary clean for 72 h.", ticket: "CHG-1234" };

describe("passkeys and sessions", () => {
  it("registers from an invite, sets a session cookie with exactly the right flags, and signs in again", async () => {
    const t = await mk();
    await root(t);
    const made = await asRoot(t, "POST", "/v1/admin/people", "alice@soc.example", { person: "alice@soc.example", role: "analyst" });
    const ticket = made.json().invite.ticket as string;
    const opt = (await call(t, "POST", "/v1/auth/redeem/options", {}, { ticket })).json();
    expect(opt.options.rp.id).toBe("localhost");
    const auth = new SoftAuthenticator();
    const res = await call(t, "POST", "/v1/auth/redeem", {}, { ticket, challenge_id: opt.challenge_id, attestation: auth.register(opt.options, ORIGIN) });
    expect(res.statusCode, res.body).toBe(200);
    expect(res.json()).toMatchObject({ person: "alice@soc.example", role: "analyst", method: "passkey", demo: false });
    expect(String(res.headers["set-cookie"])).toMatch(/^mth_session=[A-Za-z0-9_-]{40,}; Path=\/; HttpOnly; SameSite=Strict; Max-Age=\d+$/);
    expect(res.json().csrf).toMatch(/^[A-Za-z0-9_-]{40,}$/);
    const me = await call(t, "GET", "/v1/me", { cookie: cookieOf(res) });
    expect(me.json()).toMatchObject({ person: "alice@soc.example", role: "analyst", kind: "session", csrf: res.json().csrf });
    // a second sign-in with the passkey (usernameless)
    const again = await signIn(t, auth);
    expect(again.res.statusCode, again.res.body).toBe(200);
    expect(again.res.json().person).toBe("alice@soc.example");
    // the invite is single use
    const reuse = await call(t, "POST", "/v1/auth/redeem/options", {}, { ticket });
    expect(reuse.statusCode).toBe(403);
  });

  it("sets Secure and the __Host- prefix on an https relying party", async () => {
    const t = await mk({ rpOrigin: "https://console.example", rpId: "console.example" });
    const made = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "a@x", role: "admin" });
    const ticket = made.json().invite.ticket as string;
    const opt = (await call(t, "POST", "/v1/auth/redeem/options", {}, { ticket })).json();
    const auth = new SoftAuthenticator();
    const res = await call(t, "POST", "/v1/auth/redeem", {}, { ticket, challenge_id: opt.challenge_id, attestation: auth.register(opt.options, "https://console.example") });
    expect(res.statusCode, res.body).toBe(200);
    expect(String(res.headers["set-cookie"])).toMatch(/^__Host-mth_session=.*; Path=\/; HttpOnly; SameSite=Strict; Secure; Max-Age=\d+$/);
  });

  it("refuses a wrong origin, a replayed challenge, a counter that goes backwards, no user verification and an unknown passkey", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    // wrong origin
    expect((await signIn(t, alice.auth, { origin: "http://evil.example" })).res.statusCode).toBe(401);
    // the same assertion twice: the challenge is single use
    const o = (await call(t, "GET", "/v1/auth/options")).json();
    const assertion = alice.auth.assert(o.options, ORIGIN);
    expect((await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o.challenge_id, assertion })).statusCode).toBe(200);
    const replay = await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o.challenge_id, assertion });
    expect(replay.statusCode).toBe(400);
    expect(replay.json().error.code).toBe("challenge_expired");
    // a counter that went backwards (a cloned authenticator)
    alice.auth.counter = 50;
    expect((await signIn(t, alice.auth)).res.statusCode).toBe(200);
    expect((await signIn(t, alice.auth, { counterTo: 10 })).res.statusCode).toBe(401);
    // user verification missing
    const lazy = new SoftAuthenticator({ userVerified: false });
    const lo = (await call(t, "GET", "/v1/auth/options")).json();
    expect((await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: lo.challenge_id, assertion: lazy.assert(lo.options, ORIGIN) })).statusCode).toBe(401);
    // a wrong relying-party id
    expect((await signIn(t, alice.auth, { rpId: "evil.example" })).res.statusCode).toBe(401);
  });

  it("lists sessions with the current one marked, ends one, and signs out everywhere", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const second = await signIn(t, alice.auth);
    const s2 = { ...alice, cookie: cookieOf(second.res), csrf: second.res.json().csrf as string };
    const list = (await call(t, "GET", "/v1/me/sessions", { cookie: alice.cookie })).json().sessions as { id: string; current: boolean }[];
    expect(list).toHaveLength(2);
    expect(list.filter((s) => s.current)).toHaveLength(1);
    const other = list.find((s) => !s.current)!;
    expect((await call(t, "DELETE", `/v1/me/sessions/${other.id}`, asSession(alice))).statusCode).toBe(200);
    expect((await call(t, "GET", "/v1/me", { cookie: s2.cookie })).statusCode).toBe(401);
    const third = await signIn(t, alice.auth);
    const s3 = { ...alice, cookie: cookieOf(third.res), csrf: third.res.json().csrf as string };
    const all = await call(t, "POST", "/v1/me/sessions/revoke-all", asSession(alice), {});
    expect(all.json().revoked).toBeGreaterThanOrEqual(2);
    expect(String(all.headers["set-cookie"])).toMatch(/Max-Age=0/);
    for (const s of [alice, s3]) expect((await call(t, "GET", "/v1/me", { cookie: s.cookie })).statusCode).toBe(401);
  });

  it("expires a session at the idle and the absolute limit", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const a = await signIn(t, alice.auth);
    const idle = { cookie: cookieOf(a.res) };
    t.db.prepare("UPDATE identity_sessions SET idle_expires_at=? WHERE token_hash=(SELECT token_hash FROM identity_sessions WHERE person='alice@soc.example' ORDER BY created_at DESC, rowid DESC LIMIT 1)").run(new Date(Date.now() - 1000).toISOString());
    expect((await call(t, "GET", "/v1/me", idle)).statusCode).toBe(401);
    const b = await signIn(t, alice.auth);
    t.db.prepare("UPDATE identity_sessions SET abs_expires_at=? WHERE token_hash=(SELECT token_hash FROM identity_sessions WHERE person='alice@soc.example' ORDER BY created_at DESC, rowid DESC LIMIT 1)").run(new Date(Date.now() - 1000).toISOString());
    expect((await call(t, "GET", "/v1/me", { cookie: cookieOf(b.res) })).statusCode).toBe(401);
  });

  it("refuses to remove the last passkey, and writes the sign-ins to the ledger", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const keys = (await call(t, "GET", "/v1/me/passkeys", { cookie: alice.cookie })).json().passkeys as { id: string }[];
    expect(keys).toHaveLength(1);
    const del = await call(t, "DELETE", `/v1/me/passkeys/${keys[0]!.id}`, asSession(alice));
    expect(del.statusCode).toBe(409);
    expect(del.json().error.code).toBe("last_passkey");
    await signIn(t, alice.auth, { origin: "http://evil.example" });
    const kinds = t.ledgerKinds().map((e) => e.kind);
    expect(kinds).toEqual(expect.arrayContaining(["identity.person_created", "identity.invite_issued", "identity.invite_redeemed", "identity.passkey_added", "identity.signin", "identity.signin_failed"]));
    const signin = t.ledgerKinds(["identity.signin"]).at(-1)!;
    expect(signin.data).toMatchObject({ credential: "session", method: "passkey", person: "alice@soc.example" });
    const rows = (await call(t, "GET", "/v1/admin/signins?outcome=failed", t.h("admin"))).json().signins as { person: string }[];
    expect(rows.length).toBeGreaterThan(0);
  });

  it("people admin is admin only, and a role change or disable ends the person's sessions", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    expect((await call(t, "GET", "/v1/admin/people", t.h("analyst"))).statusCode).toBe(403);
    expect((await call(t, "GET", "/v1/admin/people", { cookie: alice.cookie })).statusCode).toBe(403);
    expect((await asRoot(t, "PATCH", "/v1/admin/people/alice@soc.example", "alice@soc.example", { role: "approver" })).statusCode).toBe(200);
    expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(401);
    const again = await signIn(t, alice.auth);
    expect(again.res.json().role).toBe("approver");
    expect((await asRoot(t, "PATCH", "/v1/admin/people/alice@soc.example", "alice@soc.example", { status: "disabled" })).statusCode).toBe(200);
    expect((await signIn(t, alice.auth)).res.statusCode).toBe(401);
  });
});

describe("CSRF", () => {
  it("refuses a session change without the token, from another origin, or with no origin; a bearer key is exempt", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const noToken = await call(t, "POST", "/v1/me/sessions/revoke-all", { cookie: alice.cookie, origin: ORIGIN }, {});
    expect(noToken.statusCode).toBe(403);
    expect(noToken.json().error.code).toBe("csrf");
    const wrongToken = await call(t, "POST", "/v1/me/sessions/revoke-all", { cookie: alice.cookie, origin: ORIGIN, "x-csrf": "x".repeat(43) }, {});
    expect(wrongToken.json().error.code).toBe("csrf");
    const evil = await call(t, "POST", "/v1/me/sessions/revoke-all", { cookie: alice.cookie, origin: "http://evil.example", "x-csrf": alice.csrf }, {});
    expect(evil.json().error.code).toBe("csrf");
    const noOrigin = await call(t, "POST", "/v1/me/sessions/revoke-all", { cookie: alice.cookie, "x-csrf": alice.csrf }, {});
    expect(noOrigin.json().error.code).toBe("csrf");
    // nothing above changed anything
    expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(200);
    // sign-in from another site is refused too
    const o = (await call(t, "GET", "/v1/auth/options")).json();
    const cross = await call(t, "POST", "/v1/auth/verify", { origin: "http://evil.example" }, { challenge_id: o.challenge_id, assertion: alice.auth.assert(o.options, ORIGIN) });
    expect(cross.statusCode).toBe(403);
    // a bearer key makes changes without a CSRF token: the browser never holds one
    expect((await call(t, "POST", "/v1/ledger/checkpoints", t.h("admin"), {})).statusCode).toBe(200);
  });
});

describe("step-up and the two-person rule", () => {
  async function ready(t: T) {
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const bob = await enrol(t, "bob@soc.example", "approver");
    const carol = await enrol(t, "carol@soc.example", "approver");
    const id = await makeRule(t);
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, asSession(alice), {})).statusCode).toBe(200);
    return { alice, bob, carol, id };
  }

  it("refuses an approval without a fresh step-up, and an approval by an API key", async () => {
    const t = await mk();
    const { bob, id } = await ready(t);
    const bare = await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob), APPROVE);
    expect(bare.statusCode).toBe(403);
    expect(bare.json().error.code).toBe("step_up_required");
    const key = await call(t, "POST", `/v1/rules/${id}/approvals`, t.h("approver"), APPROVE);
    expect(key.statusCode).toBe(403);
    expect(key.json().error.code).toBe("step_up_required");
    expect(key.json().error.message).toMatch(/API key cannot approve/);
    // enforce and restore are held the same way
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, asSession(bob), { target: "enforce" })).json().error.code).toBe("step_up_required");
    expect((await call(t, "POST", `/v1/rules/${id}/restore`, t.h("approver"), { reason: "Because the rule was retired by mistake." })).json().error.code).toBe("step_up_required");
  });

  it("a second person approves with one passkey confirmation, and the rule reaches enforce; the ledger links the step-up", async () => {
    const t = await mk();
    const { bob, id } = await ready(t);
    const sha = await ruleSha(t, id);
    const su = await stepUp(t, bob, id, sha);
    expect(su.v.statusCode, su.v.body).toBe(200);
    expect(su.v.json().expires_in).toBe(120);
    const h = asSession(bob, { "x-stepup": su.v.json().stepup_token });
    const issued = await call(t, "POST", `/v1/rules/${id}/approvals`, h, APPROVE);
    expect(issued.statusCode, issued.body).toBe(200);
    expect(issued.json().approval.approver).toBe("bob@soc.example");
    const enforce = await call(t, "POST", `/v1/rules/${id}/promote`, h, { approval: issued.json().approval });
    expect(enforce.statusCode, enforce.body).toBe(200);
    expect(enforce.json().ring).toBe("enforce");
    const consumed = t.ledgerKinds(["identity.stepup_consumed"]).filter((e) => e.data.action !== "admin.people");
    expect(consumed.map((e) => e.data.action)).toEqual(["approval.issue", "rule.enforce"]);
    const issuedEntry = t.ledgerKinds(["approval.issued"])[0]!;
    expect(consumed[0]!.data.for_request).toBe(issuedEntry.data.request_id);
    expect(issuedEntry.data).toMatchObject({ approver_person: "bob@soc.example" });
    // the token is spent: the same header again is refused
    expect((await call(t, "POST", `/v1/rules/${id}/approvals`, h, APPROVE)).statusCode).toBe(403);
  });

  it("a confirmation cannot be replayed on another rule, after the rule changed, once spent, or after it expired", async () => {
    const t = await mk();
    const { bob, id } = await ready(t);
    const sha = await ruleSha(t, id);
    // a confirmation is only asked for an existing rule, and a page showing an older text is refused
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "approval.issue", target: "r_000000000000" })).statusCode).toBe(400);
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "approval.issue", target: id, bind_sha256: "0".repeat(64) })).json().error.message).toMatch(/rule changed/);
    // bound to the rule text it was confirmed against: an edit after the confirmation voids it
    const edited = await stepUp(t, bob, id, sha);
    const before = (t.db.prepare("SELECT yaml FROM rules WHERE id=?").get(id) as { yaml: string }).yaml;
    t.db.prepare("UPDATE rules SET yaml=? WHERE id=?").run(before + " ", id);
    expect((await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob, { "x-stepup": edited.v.json().stepup_token }), APPROVE)).json().error.message).toMatch(/rule changed/);
    t.db.prepare("UPDATE rules SET yaml=? WHERE id=?").run(before, id);
    // expired
    const old = await stepUp(t, bob, id, sha);
    t.db.prepare("UPDATE identity_stepups SET expires_at=? WHERE token_hash IS NOT NULL").run(new Date(Date.now() - 1000).toISOString());
    expect((await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob, { "x-stepup": old.v.json().stepup_token }), APPROVE)).json().error.message).toMatch(/expired/);
    // enforce was never covered by a confirmation made for the issue only
    const only = await stepUp(t, bob, id, sha, "approval.issue", []);
    const h = asSession(bob, { "x-stepup": only.v.json().stepup_token });
    const issued = await call(t, "POST", `/v1/rules/${id}/approvals`, h, APPROVE);
    expect(issued.statusCode, issued.body).toBe(200);
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, h, { approval: issued.json().approval })).json().error.code).toBe("step_up_required");
  });

  it("another person's session cannot use someone else's confirmation", async () => {
    const t = await mk();
    const { bob, carol, id } = await ready(t);
    const su = await stepUp(t, bob, id, await ruleSha(t, id));
    const r = await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(carol, { "x-stepup": su.v.json().stepup_token }), APPROVE);
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("step_up_required");
  });

  it("two sessions of one person do not make two people: the promoter cannot approve", async () => {
    const t = await mk();
    const { alice, id } = await ready(t);
    // alice promoted to canary; she is only an analyst, so make her an approver and try with a second session
    expect((await asRoot(t, "PATCH", "/v1/admin/people/alice@soc.example", "alice@soc.example", { role: "approver" })).statusCode).toBe(200);
    const again = await signIn(t, alice.auth);
    const a2: Sess = { ...alice, cookie: cookieOf(again.res), csrf: again.res.json().csrf as string };
    const su = await stepUp(t, a2, id, await ruleSha(t, id));
    expect(su.v.statusCode, su.v.body).toBe(200);
    const r = await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(a2, { "x-stepup": su.v.json().stepup_token }), APPROVE);
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("separation_of_duties");
  });

  it("an approval stops standing when the person who issued it is disabled", async () => {
    const t = await mk();
    const { alice, bob, id } = await ready(t);
    const su = await stepUp(t, bob, id, await ruleSha(t, id), "approval.issue", []);
    const h = asSession(bob, { "x-stepup": su.v.json().stepup_token });
    const issued = await call(t, "POST", `/v1/rules/${id}/approvals`, h, APPROVE);
    expect(issued.statusCode).toBe(200);
    expect((await asRoot(t, "PATCH", "/v1/admin/people/bob@soc.example", "bob@soc.example", { status: "disabled" })).statusCode).toBe(200);
    const as = await stepUp(t, alice, id, await ruleSha(t, id), "rule.enforce", []);
    const present = await call(t, "POST", `/v1/rules/${id}/promote`, asSession(alice, { "x-stepup": as.v.json().stepup_token }), { approval: issued.json().approval });
    expect(present.statusCode).toBe(403);
    expect(present.json().error.code).toBe("approver_inactive");
  });

  it("an automation account signs in with a password but can never confirm, approve or hold approver", async () => {
    const t = await mk();
    await root(t);
    const made = await asRoot(t, "POST", "/v1/admin/people", "ci-bot", { person: "ci-bot", role: "analyst", automation: true, password: "correct horse battery staple" });
    expect(made.statusCode, made.body).toBe(201);
    expect((await asRoot(t, "POST", "/v1/admin/people", "ci-boss", { person: "ci-boss", role: "approver", automation: true, password: "correct horse battery staple" })).statusCode).toBe(403);
    expect((await asRoot(t, "PATCH", "/v1/admin/people/ci-bot", "ci-bot", { role: "admin" })).statusCode).toBe(403);
    expect((await call(t, "POST", "/v1/auth/password", {}, { person: "ci-bot", password: "wrong wrong wrong wrong" })).statusCode).toBe(401);
    const ok = await call(t, "POST", "/v1/auth/password", {}, { person: "ci-bot", password: "correct horse battery staple" });
    expect(ok.statusCode, ok.body).toBe(200);
    const s: Sess = { person: "ci-bot", auth: new SoftAuthenticator(), cookie: cookieOf(ok), csrf: ok.json().csrf };
    const su = await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action: "approval.issue", target: "r_x" });
    expect(su.statusCode).toBe(403);
    expect(su.json().error.code).toBe("automation_cannot_step_up");
    // a human has no password
    await enrol(t, "dana@soc.example", "analyst");
    expect((await call(t, "POST", "/v1/auth/password", {}, { person: "dana@soc.example", password: "correct horse battery staple" })).statusCode).toBe(401);
    // lockout after five wrong passwords
    for (let i = 0; i < 5; i++) await call(t, "POST", "/v1/auth/password", {}, { person: "ci-bot", password: "wrong wrong wrong wrong" });
    expect((await call(t, "POST", "/v1/auth/password", {}, { person: "ci-bot", password: "correct horse battery staple" })).statusCode).toBe(401);
  });

  it("keys keep working for machines before any person exists (nothing is locked on a fresh service)", async () => {
    const t = await mk();
    const id = await makeRule(t);
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, t.h("analyst"), {})).statusCode).toBe(200);
    const issued = await call(t, "POST", `/v1/rules/${id}/approvals`, t.h("approver"), APPROVE);
    expect(issued.statusCode, issued.body).toBe(200);
  });

  it("requireSessions locks key approvals even before the first person", async () => {
    process.env.MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS = "1";
    try {
      const t = await mk();
      const id = await makeRule(t);
      await call(t, "POST", `/v1/rules/${id}/promote`, t.h("analyst"), {});
      expect((await call(t, "POST", `/v1/rules/${id}/approvals`, t.h("approver"), APPROVE)).json().error.code).toBe("step_up_required");
    } finally { delete process.env.MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS; }
  });
});

describe("demo mode", () => {
  const demoEnv = { MITHRIDATE_F_IDENTITY_DEMO: "1", MITHRIDATE_F_IDENTITY_DEMO_PEOPLE: "alice@soc.example:analyst,bob@soc.example:approver,carol@soc.example:approver,dana@soc.example:admin" };
  const withEnv = async (env: Record<string, string>, fn: () => Promise<void>) => {
    Object.assign(process.env, env);
    try { await fn(); } finally { for (const k of Object.keys(env)) delete process.env[k]; }
  };

  it("is off by default: the switch answers 403 and the config says so", async () => {
    const t = await mk();
    const r = await call(t, "POST", "/v1/auth/demo", {}, { person: "alice@soc.example" });
    expect(r.statusCode).toBe(403);
    expect(r.json().error.code).toBe("demo_off");
    expect((await call(t, "GET", "/v1/auth/config")).json()).toMatchObject({ demo: false, demo_people: [] });
  });

  it("switches between seeded people, who still need the two-person rule and a step-up", async () => {
    await withEnv(demoEnv, async () => {
      const t = await mk();
      const cfg = (await call(t, "GET", "/v1/auth/config")).json();
      expect(cfg.demo).toBe(true);
      expect(cfg.demo_people.map((p: { person: string }) => p.person)).toEqual(["alice@soc.example", "bob@soc.example", "carol@soc.example", "dana@soc.example"]);
      const into = async (person: string): Promise<Sess> => {
        const r = await call(t, "POST", "/v1/auth/demo", {}, { person });
        expect(r.statusCode, r.body).toBe(200);
        expect(r.json()).toMatchObject({ person, demo: true, method: "demo" });
        return { person, auth: new SoftAuthenticator(), cookie: cookieOf(r), csrf: r.json().csrf };
      };
      const alice = await into("alice@soc.example");
      const id = await makeRule(t);
      expect((await call(t, "POST", `/v1/rules/${id}/promote`, asSession(alice), {})).statusCode).toBe(200);
      // an unseeded person cannot be switched to
      expect((await call(t, "POST", "/v1/auth/demo", {}, { person: "mallory@soc.example" })).statusCode).toBe(403);
      const bob = await into("bob@soc.example");
      expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(200); // other cookie jars keep theirs
      // no step-up: refused, in demo mode too
      expect((await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob), APPROVE)).json().error.code).toBe("step_up_required");
      const o = (await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "approval.issue", also: ["rule.enforce"], target: id, bind_sha256: await ruleSha(t, id) })).json();
      expect(o.mode).toBe("demo");
      const v = await call(t, "POST", "/v1/auth/stepup/verify", asSession(bob), { challenge_id: o.challenge_id, demo: true });
      expect(v.statusCode, v.body).toBe(200);
      const h = asSession(bob, { "x-stepup": v.json().stepup_token });
      expect((await call(t, "POST", `/v1/rules/${id}/approvals`, h, APPROVE)).statusCode).toBe(200);
      // the person who promoted it still cannot approve, switched or not
      // a demo admin (switched to, confirmed in demo mode) makes alice an approver
      const dana = await into("dana@soc.example");
      const so = (await call(t, "POST", "/v1/auth/stepup/options", asSession(dana), { action: "admin.people", target: "alice@soc.example" })).json();
      const sv = await call(t, "POST", "/v1/auth/stepup/verify", asSession(dana), { challenge_id: so.challenge_id, demo: true });
      expect((await call(t, "PATCH", "/v1/admin/people/alice@soc.example", asSession(dana, { "x-stepup": sv.json().stepup_token }), { role: "approver" })).statusCode).toBe(200);
      const again = await into("alice@soc.example");
      const o2 = (await call(t, "POST", "/v1/auth/stepup/options", asSession(again), { action: "approval.issue", target: id })).json();
      const v2 = await call(t, "POST", "/v1/auth/stepup/verify", asSession(again), { challenge_id: o2.challenge_id, demo: true });
      expect((await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(again, { "x-stepup": v2.json().stepup_token }), APPROVE)).json().error.code).toBe("separation_of_duties");
      expect(t.ledgerKinds(["identity.demo_switch"]).length).toBeGreaterThanOrEqual(3);
    });
  });

  it("is refused outside loopback and in production: the feature is held, never half-started", async () => {
    await withEnv(demoEnv, async () => {
      const t = await mk({ host: "0.0.0.0" });
      const f = (await call(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((x: { name: string }) => x.name === "identity");
      expect(f.state).toBe("held");
      expect(f.reason).toMatch(/Demo mode is refused/);
      expect((await call(t, "POST", "/v1/auth/demo", {}, { person: "alice@soc.example" })).statusCode).toBe(503);
    });
    await withEnv({ ...demoEnv, NODE_ENV: "production" }, async () => {
      const t = await mk();
      const f = (await call(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((x: { name: string }) => x.name === "identity");
      expect(f.state).toBe("held");
    });
  });
});

describe("step-up for automation", () => {
  const RUN = "run_0123456789ab";
  /** Asks for and passes a confirmation; returns the x-stepup token. */
  async function confirm(t: T, s: Sess, action: string, target: string) {
    const o = await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action, target });
    expect(o.statusCode, o.body).toBe(200);
    const v = await call(t, "POST", "/v1/auth/stepup/verify", asSession(s), { challenge_id: o.json().challenge_id, assertion: s.auth.assert(o.json().options, ORIGIN) });
    expect(v.statusCode, v.body).toBe(200);
    return v.json().stepup_token as string;
  }
  /** What a feature does: ctx.auth.stepUp with the caller's principal and the request carrying x-stepup. */
  async function feature(t: T, s: Sess, action: string, target: string, token: string) {
    const row = t.db.prepare("SELECT id FROM identity_sessions WHERE person=? AND revoked_at IS NULL").get(s.person) as { id: string };
    const p = { keyId: "", ref: row.id, role: "approver", label: s.person, person: s.person, kind: "session", sessionId: row.id, tenant: "default" };
    const auth = (t.features as unknown as { o: { auth: { stepUp(a: string, p: unknown, i: unknown): Promise<{ ok: boolean; code?: string }> } } }).o.auth;
    return auth.stepUp(action, p, { ruleId: target, req: { headers: { "x-stepup": token }, id: "req_test" } });
  }

  it("an approver confirms for one run and host; the confirmation covers that action and target, once", async () => {
    const t = await mk();
    const bob = await enrol(t, "bob@soc.example", "approver");
    const target = `${RUN}:wks-017`;
    // the bind is the service's own fingerprint of the action and target
    const o = (await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "automation.contain", target })).json();
    const bind = t.db.prepare("SELECT bind_sha256 b FROM identity_stepups WHERE nonce=(SELECT nonce FROM identity_stepups ORDER BY created_at DESC LIMIT 1)").get() as { b: string };
    expect(bind.b).toBe(createHash("sha256").update(`mithridate.bind/1|automation.contain|${target}`).digest("hex"));
    expect(o.challenge_id).toBeTruthy();
    const ok = await confirm(t, bob, "automation.contain", target);
    // another host, another run and the other action are refused (and do not spend it)
    expect(await feature(t, bob, "automation.contain", `${RUN}:wks-018`, ok)).toMatchObject({ ok: false, code: "step_up_required" });
    expect(await feature(t, bob, "automation.contain", `run_ffffffffffff:wks-017`, ok)).toMatchObject({ ok: false, code: "step_up_required" });
    expect(await feature(t, bob, "automation.release", target, ok)).toMatchObject({ ok: false, code: "step_up_required" });
    expect(await feature(t, bob, "automation.contain", target, ok)).toMatchObject({ ok: true });
    // single use
    expect(await feature(t, bob, "automation.contain", target, ok)).toMatchObject({ ok: false, code: "step_up_required" });
    // release works the same way
    const rel = await confirm(t, bob, "automation.release", target);
    expect(await feature(t, bob, "automation.release", target, rel)).toMatchObject({ ok: true });
  });

  it("refuses the options to an analyst and a viewer, and a malformed target", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const vera = await enrol(t, "vera@soc.example", "viewer");
    const bob = await enrol(t, "bob@soc.example", "approver");
    for (const s of [alice, vera]) for (const action of ["automation.contain", "automation.release"]) {
      const r = await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action, target: `${RUN}:wks-017` });
      expect(r.statusCode, `${s.person} ${action}`).toBe(403);
    }
    for (const target of ["wks-017", `${RUN}`, `${RUN}:`, `run_xyz:wks-017`, `${RUN}:host\nname`, `${RUN}:${"h".repeat(129)}`]) {
      const r = await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "automation.contain", target });
      expect(r.statusCode, target.slice(0, 40)).toBe(400);
      expect(r.json().error.message).toMatch(/^Rejected\./);
    }
    // the longest host a playbook accepts still fits
    const longest = await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "automation.contain", target: `${RUN}:${"h".repeat(128)}` });
    expect(longest.statusCode, longest.body).toBe(200);
    // automation takes a confirmation of its own, not together with a rule action
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "automation.contain", also: ["rule.enforce"], target: `${RUN}:wks-017` })).statusCode).toBe(400);
  });

  it("the kill switch confirmation is for admins and the target kill-switch only", async () => {
    const t = await mk();
    const bob = await enrol(t, "bob@soc.example", "approver");
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "automation.resume", target: "kill-switch" })).statusCode).toBe(403);
    const admin = await root(t);
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(admin), { action: "automation.resume", target: "other" })).statusCode).toBe(400);
    expect((await call(t, "POST", "/v1/auth/stepup/options", asSession(admin), { action: "automation.resume", target: "kill-switch" })).statusCode).toBe(200);
  });
});

describe("configuration", () => {
  it("answers passkey routes 503 with the reason when no relying party can be derived", async () => {
    const t = await mk({ host: "10.0.0.5", rpId: null, rpOrigin: null });
    const r = await call(t, "GET", "/v1/auth/options");
    expect(r.statusCode).toBe(503);
    expect(r.json().error.code).toBe("passkeys_not_configured");
  });
});
