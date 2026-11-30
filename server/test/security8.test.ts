/**
 * Security pass 7 (batch 1 features): one probe per finding, written before the fixes. Each F-number matches
 * notes/private/reviews/security-pass-7.md. Probes use throwaway apps, in-memory databases, random keys and a stub witness on an
 * ephemeral port. No key is printed.
 */
import { createHash, generateKeyPairSync, randomBytes, sign } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { FIXTURE_NOVEL_EVENT, nd } from "./helpers.ts";
import { makeFeatureApp } from "./features-helpers.ts";
import { SoftAuthenticator } from "./webauthn-soft.ts";
import { signCertificate } from "./fixtures/fixture-engine.ts";
import { TransparencyLog, canonicalJson, cosignCheckpoint, cosignerSigner } from "mithridate-transparency";
import { loadServiceKeys } from "../src/features/transparency/keys.ts";
import { addLog, initWitness, serveWitness } from "../src/features/transparency/witness-server.ts";
import { ServiceError } from "../src/service.ts";
import { yamlField } from "../src/features/exports/index.ts";
import { JobError as ExportsJobError, runJob as exportsRun } from "../src/features/exports/run.ts";
import { JobError as AlgebraJobError, runJob as algebraRun } from "../src/features/algebra/run.ts";
import { JobError as IntelJobError, runJob as intelRun } from "../src/features/intelimport/run.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const cleanups: (() => void | Promise<void>)[] = [];
afterEach(async () => {
  while (open.length) await open.pop()!.app.close();
  while (cleanups.length) await cleanups.pop()!();
  for (const k of Object.keys(process.env)) if (k.startsWith("MITHRIDATE_F_")) delete process.env[k];
});
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---- identity helpers -----------------------------------------------------------------------------------------------------
const ORIGIN = "http://localhost:8931";
const JSON_H = { "content-type": "application/json" };
const mk = async (over: Record<string, unknown> = {}, names = ["identity"]) => {
  const t = await makeFeatureApp(names, { rpId: "localhost", rpOrigin: ORIGIN, port: 8931, ...over });
  open.push(t);
  return t;
};
const call = (t: T, method: "GET" | "POST" | "DELETE" | "PATCH", url: string, headers: Record<string, string> = {}, body?: unknown) =>
  t.app.inject({ method, url, headers: { ...headers, ...(body !== undefined ? JSON_H : {}) }, ...(body !== undefined ? { payload: JSON.stringify(body) } : {}) });
const cookieOf = (res: { headers: Record<string, unknown> }): string => String(res.headers["set-cookie"] ?? "").split(";")[0]!;
interface Sess { person: string; auth: SoftAuthenticator; cookie: string; csrf: string }
const asSession = (s: Sess, extra: Record<string, string> = {}) => ({ cookie: s.cookie, origin: ORIGIN, "x-csrf": s.csrf, ...extra });

async function redeem(t: T, ticket: string, person: string, auth = new SoftAuthenticator()): Promise<Sess> {
  const opt = (await call(t, "POST", "/v1/auth/redeem/options", {}, { ticket })).json();
  const res = await call(t, "POST", "/v1/auth/redeem", {}, { ticket, challenge_id: opt.challenge_id, attestation: auth.register(opt.options, ORIGIN), label: "soft" });
  expect(res.statusCode, res.body).toBe(200);
  return { person, auth, cookie: cookieOf(res), csrf: res.json().csrf };
}
const roots = new WeakMap<T, Sess>();
/** The first-run admin, made with the bootstrap key path (the only thing a key may do, and only before anyone exists). */
async function root(t: T): Promise<Sess> {
  const known = roots.get(t);
  if (known) return known;
  const made = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "root@soc.example", role: "admin" });
  expect(made.statusCode, made.body).toBe(201);
  const s = await redeem(t, made.json().invite.ticket, "root@soc.example");
  roots.set(t, s);
  return s;
}
async function stepToken(t: T, s: Sess, action: string, target: string, also: string[] = []): Promise<string> {
  const o = await call(t, "POST", "/v1/auth/stepup/options", asSession(s), { action, ...(also.length ? { also } : {}), target });
  expect(o.statusCode, o.body).toBe(200);
  const v = await call(t, "POST", "/v1/auth/stepup/verify", asSession(s), { challenge_id: o.json().challenge_id, assertion: s.auth.assert(o.json().options, ORIGIN) });
  expect(v.statusCode, v.body).toBe(200);
  return v.json().stepup_token as string;
}
/** A change by the root admin: a fresh step-up bound to the person, then the call. */
async function asRoot(t: T, method: "POST" | "PATCH", url: string, target: string, body: unknown = {}, who?: Sess) {
  const s = who ?? (await root(t));
  return call(t, method, url, asSession(s, { "x-stepup": await stepToken(t, s, "admin.people", target) }), body);
}
async function enrol(t: T, person: string, role: string, auth = new SoftAuthenticator()): Promise<Sess> {
  await root(t);
  const made = await asRoot(t, "POST", "/v1/admin/people", person, { person, role });
  expect(made.statusCode, made.body).toBe(201);
  return redeem(t, made.json().invite.ticket, person, auth);
}
async function makeRule(t: T): Promise<string> {
  const res = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
  expect(res.statusCode).toBe(202);
  await t.svc.idle();
  return (await call(t, "GET", "/v1/rules", t.h("viewer"))).json().rules[0].id as string;
}
const ruleSha = async (t: T, id: string) => (await call(t, "GET", `/v1/rules/${id}`, t.h("viewer"))).json().rule_sha256 as string;
const APPROVE = { reason: "Canary clean for 72 h.", ticket: "CHG-1234" };

// ---- F1 ---------------------------------------------------------------------------------------------------------------------
describe("F1: an admin API key mints no approver once a person exists", () => {
  it("create, change, invite, recovery and sign-out-everyone are refused to a key, with every person already enrolled", async () => {
    const t = await mk();
    const r = await root(t);
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const before = t.ledgerKinds(["identity.person_created", "identity.invite_issued", "identity.recovery_issued"]).length;
    const key = t.h("admin");
    const attempts = [
      await call(t, "POST", "/v1/admin/people", key, { person: "mallory@soc.example", role: "approver" }),
      await call(t, "PATCH", "/v1/admin/people/alice@soc.example", key, { role: "approver" }),
      await call(t, "POST", "/v1/admin/people/alice@soc.example/invite", key, {}),
      await call(t, "POST", "/v1/admin/people/alice@soc.example/recovery", key, {}),
      await call(t, "POST", "/v1/admin/sessions/revoke-all", key, {}),
    ];
    expect(attempts.map((x) => x.statusCode), attempts.map((x) => x.body).join("\n")).toEqual([403, 403, 403, 403, 403]);
    expect(attempts.map((x) => x.json().error.code)).toEqual(Array(5).fill("step_up_required"));
    expect(t.ledgerKinds(["identity.person_created", "identity.invite_issued", "identity.recovery_issued"]).length).toBe(before);
    expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(200);
    expect((await call(t, "GET", "/v1/admin/people", key)).statusCode).toBe(200); // reading stays open to keys
    void r;
  });

  it("the first-run bootstrap: before anyone exists a key makes one admin and nothing else", async () => {
    const t = await mk();
    const approver = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "boss@soc.example", role: "approver" });
    expect(approver.statusCode, approver.body).toBe(403);
    const first = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "root@soc.example", role: "admin" });
    expect(first.statusCode, first.body).toBe(201);
    const second = await call(t, "POST", "/v1/admin/people", t.h("admin"), { person: "root2@soc.example", role: "admin" });
    expect(second.statusCode, second.body).toBe(403);
  });

  it("an admin session needs a fresh step-up bound to that person: none, or another person's, is refused", async () => {
    const t = await mk();
    const r = await root(t);
    const bare = await call(t, "POST", "/v1/admin/people", asSession(r), { person: "bob@soc.example", role: "approver" });
    expect(bare.statusCode, bare.body).toBe(403);
    expect(bare.json().error.code).toBe("step_up_required");
    const other = await stepToken(t, r, "admin.people", "someone-else@soc.example");
    const wrong = await call(t, "POST", "/v1/admin/people", asSession(r, { "x-stepup": other }), { person: "bob@soc.example", role: "approver" });
    expect(wrong.statusCode, wrong.body).toBe(403);
    const ok = await asRoot(t, "POST", "/v1/admin/people", "bob@soc.example", { person: "bob@soc.example", role: "approver" });
    expect(ok.statusCode, ok.body).toBe(201);
    // spent: the same token does not make a second person
    const tok = await stepToken(t, r, "admin.people", "carol@soc.example");
    expect((await call(t, "POST", "/v1/admin/people", asSession(r, { "x-stepup": tok }), { person: "carol@soc.example", role: "approver" })).statusCode).toBe(201);
    expect((await call(t, "POST", "/v1/admin/people", asSession(r, { "x-stepup": tok }), { person: "dave@soc.example", role: "approver" })).statusCode).toBe(403);
  });
});

// ---- F4 ---------------------------------------------------------------------------------------------------------------------
describe("F4: the step-up bind is mandatory and comes from the server", () => {
  async function ready() {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const bob = await enrol(t, "bob@soc.example", "approver");
    const id = await makeRule(t);
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, asSession(alice), {})).statusCode).toBe(200);
    return { t, bob, id };
  }
  it("options for an unknown rule, a rule action without a target and a wrong client bind are refused", async () => {
    const { t, bob, id } = await ready();
    const o = (b: unknown) => call(t, "POST", "/v1/auth/stepup/options", asSession(bob), b);
    expect((await o({ action: "approval.issue", target: "mth-doesnotexist" })).statusCode).toBe(400);
    expect((await o({ action: "approval.issue", target: "" })).statusCode).toBe(400);
    expect((await o({ action: "approval.issue", target: id, bind_sha256: "0".repeat(64) })).statusCode).toBe(400);
    expect((await o({ action: "approval.issue", target: id, bind_sha256: "" })).statusCode).toBe(200); // the server's own bind is used
  });
  it("the stored bind is the rule's sha256 as the server sees it, whatever the client sent", async () => {
    const { t, bob, id } = await ready();
    const o = await call(t, "POST", "/v1/auth/stepup/options", asSession(bob), { action: "approval.issue", also: ["rule.enforce"], target: id });
    expect(o.statusCode, o.body).toBe(200);
    const row = t.db.prepare("SELECT bind_sha256 FROM identity_stepups ORDER BY rowid DESC LIMIT 1").get() as { bind_sha256: string };
    expect(row.bind_sha256).toBe(await ruleSha(t, id));
  });
  it("a confirmation with an empty bind (a row written by hand) is refused, and so is a rule edited after the confirmation", async () => {
    const { t, bob, id } = await ready();
    const tok = await stepToken(t, bob, "approval.issue", id, ["rule.enforce"]);
    t.db.prepare("UPDATE identity_stepups SET bind_sha256='' WHERE token_hash=?").run(sha(tok));
    const r = await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob, { "x-stepup": tok }), APPROVE);
    expect(r.statusCode, r.body).toBe(403);
    expect(r.json().error.code).toBe("step_up_required");
    const tok2 = await stepToken(t, bob, "approval.issue", id, ["rule.enforce"]);
    t.db.prepare("UPDATE rules SET yaml = yaml || ' ' WHERE id=?").run(id);
    expect((await call(t, "POST", `/v1/rules/${id}/approvals`, asSession(bob, { "x-stepup": tok2 }), APPROVE)).statusCode).toBe(403);
  });
});

// ---- F5 ---------------------------------------------------------------------------------------------------------------------
describe("F5: step-up fails closed when the identity feature is held", () => {
  it("with a person in the database and identity off, approval, enforce and restore answer 503; shadow and canary still work", async () => {
    const first = await mk();
    const alice = await enrol(first, "alice@soc.example", "analyst");
    await enrol(first, "bob@soc.example", "approver");
    const id = await makeRule(first);
    expect((await call(first, "POST", `/v1/rules/${id}/promote`, asSession(alice), {})).statusCode).toBe(200); // canary
    const held = await makeFeatureApp([], {}, { db: first.db, signingKey: first.signingKey, keys: false });
    held.h = first.h;
    open.push(held);
    const approve = await call(held, "POST", `/v1/rules/${id}/approvals`, held.h("approver"), APPROVE);
    expect(approve.statusCode, approve.body).toBe(503);
    expect(approve.json().error.code).toBe("identity_required");
    expect((await call(held, "POST", `/v1/rules/${id}/promote`, held.h("approver"), { target: "enforce" })).statusCode).toBe(503);
    expect((await call(held, "POST", `/v1/rules/${id}/restore`, held.h("approver"), { reason: "Because the rule was retired by mistake." })).statusCode).toBe(503);
    expect((await call(held, "GET", `/v1/rules/${id}`, held.h("viewer"))).statusCode).toBe(200);
    expect((await call(held, "POST", `/v1/rules/${id}/pause`, held.h("analyst"), { reason: "Pause while a person looks at it." })).statusCode).toBeLessThan(400);
  });
  it("a service with no person still lets a key approve (nothing is locked on a fresh service)", async () => {
    const t = await makeFeatureApp([], {});
    open.push(t);
    const id = await makeRule(t);
    expect((await call(t, "POST", `/v1/rules/${id}/promote`, t.h("analyst"), {})).statusCode).toBe(200);
    expect((await call(t, "POST", `/v1/rules/${id}/approvals`, t.h("approver"), APPROVE)).statusCode).toBe(200);
  });
});

// ---- F9 ---------------------------------------------------------------------------------------------------------------------
describe("F9: recovery for an approver or admin takes a second person", () => {
  it("one admin cannot recover another admin or an approver alone; a second person confirms, and the ledger names both", async () => {
    const t = await mk();
    const r = await root(t);
    const bob = await enrol(t, "bob@soc.example", "approver");
    const carol = await enrol(t, "carol@soc.example", "admin");
    const alice = await enrol(t, "alice@soc.example", "analyst");
    // an analyst's recovery stays one admin's call
    const plain = await asRoot(t, "POST", "/v1/admin/people/alice@soc.example/recovery", "alice@soc.example");
    expect(plain.statusCode, plain.body).toBe(200);
    expect(plain.json().ticket).toBeTruthy();
    // an approver's does not
    const req = await asRoot(t, "POST", "/v1/admin/people/bob@soc.example/recovery", "bob@soc.example");
    expect(req.statusCode, req.body).toBe(202);
    expect(req.json().ticket).toBeUndefined();
    expect(req.json().status).toBe("pending");
    const again = await asRoot(t, "POST", "/v1/admin/people/bob@soc.example/recovery", "bob@soc.example");
    expect(again.statusCode, again.body).toBe(202);
    // the requester cannot confirm their own request, and the person cannot confirm theirs
    const self = await call(t, "POST", "/v1/admin/people/bob@soc.example/recovery/confirm", asSession(r, { "x-stepup": await stepToken(t, r, "admin.people", "bob@soc.example") }), {});
    expect(self.statusCode, self.body).toBe(403);
    const own = await call(t, "POST", "/v1/admin/people/bob@soc.example/recovery/confirm", asSession(bob, { "x-stepup": await stepToken(t, bob, "admin.people", "bob@soc.example") }), {});
    expect(own.statusCode, own.body).toBe(403);
    // a key cannot confirm
    expect((await call(t, "POST", "/v1/admin/people/bob@soc.example/recovery/confirm", t.h("admin"), {})).statusCode).toBe(403);
    // the second admin confirms; only then does the requester get the ticket
    const ok = await call(t, "POST", "/v1/admin/people/bob@soc.example/recovery/confirm", asSession(carol, { "x-stepup": await stepToken(t, carol, "admin.people", "bob@soc.example") }), {});
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json().ticket).toBeUndefined();
    const ticket = await asRoot(t, "POST", "/v1/admin/people/bob@soc.example/recovery", "bob@soc.example");
    expect(ticket.statusCode, ticket.body).toBe(200);
    expect(ticket.json().ticket).toBeTruthy();
    const issued = t.ledgerKinds(["identity.recovery_issued"]).at(-1)!;
    expect(issued.data).toMatchObject({ requested_by: "root@soc.example", confirmed_by: "carol@soc.example" });
    expect(t.ledgerKinds(["identity.recovery_requested", "identity.recovery_confirmed"]).length).toBeGreaterThanOrEqual(2);
    // the ticket is single use and the request is spent: a new recovery starts again
    const next = await asRoot(t, "POST", "/v1/admin/people/bob@soc.example/recovery", "bob@soc.example");
    expect(next.statusCode).toBe(202);
    void alice;
  });
});

// ---- F11 to F13, F19, F20 (identity) ------------------------------------------------------------------------------------
describe("F11: the CSRF check and authentication agree on what a bearer header is", () => {
  it("a cookie with a malformed Authorization header, no Origin and no token is refused as csrf", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    for (const bad of ["Bearer " + "x".repeat(250), "Bearer", "Bearer  two spaces", "Bearer a b"]) {
      const r = await call(t, "POST", "/v1/me/sessions/revoke-all", { cookie: alice.cookie, authorization: bad }, {});
      expect(r.statusCode, `${bad.slice(0, 12)}: ${r.body}`).toBe(403);
      expect(r.json().error.code).toBe("csrf");
    }
    expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(200);
  });
});

describe("F12: the lockout answer is the same for an unknown name, a wrong password and a locked account", () => {
  it("bodies are identical apart from the request id, and the lock is per account and address", async () => {
    const t = await mk();
    await root(t);
    const pw = "correct horse battery staple 1";
    const made = await asRoot(t, "POST", "/v1/admin/people", "ci-bot", { person: "ci-bot", role: "analyst", automation: true, password: pw });
    expect(made.statusCode, made.body).toBe(201);
    const strip = (b: string) => JSON.stringify({ ...JSON.parse(b), error: { ...JSON.parse(b).error, request_id: "-" } });
    const tryPw = (person: string, password: string, ip = "10.0.0.1") => t.app.inject({ method: "POST", url: "/v1/auth/password", remoteAddress: ip, headers: JSON_H, payload: JSON.stringify({ person, password }) });
    const unknown = await tryPw("nobody", "wrong wrong wrong wrong");
    const wrong = await tryPw("ci-bot", "wrong wrong wrong wrong");
    for (let i = 0; i < 6; i++) await tryPw("ci-bot", "wrong wrong wrong wrong");
    const locked = await tryPw("ci-bot", "wrong wrong wrong wrong");
    expect(new Set([strip(unknown.body), strip(wrong.body), strip(locked.body)]).size).toBe(1);
    expect(locked.statusCode).toBe(401);
    // another address is not locked out by the first one's guesses
    expect((await tryPw("ci-bot", pw, "10.0.0.2")).statusCode).toBe(200);
  });
});

describe("F13: sign-in does not pile up sessions, and demo sessions end with demo mode", () => {
  it("signing in with a cookie revokes that session, and open sessions per person are capped at 10", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const o = (await call(t, "GET", "/v1/auth/options")).json();
    const again = await call(t, "POST", "/v1/auth/verify", { cookie: alice.cookie }, { challenge_id: o.challenge_id, assertion: alice.auth.assert(o.options, ORIGIN) });
    expect(again.statusCode, again.body).toBe(200);
    expect((await call(t, "GET", "/v1/me", { cookie: alice.cookie })).statusCode).toBe(401);
    for (let i = 0; i < 14; i++) {
      const oo = (await call(t, "GET", "/v1/auth/options")).json();
      expect((await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: oo.challenge_id, assertion: alice.auth.assert(oo.options, ORIGIN) })).statusCode).toBe(200);
    }
    const open_ = t.db.prepare("SELECT COUNT(*) c FROM identity_sessions WHERE person='alice@soc.example' AND revoked_at IS NULL").get() as { c: number };
    expect(open_.c).toBeLessThanOrEqual(10);
  });
  it("a demo session stops working when the service restarts with demo mode off", async () => {
    process.env.MITHRIDATE_F_IDENTITY_DEMO = "1";
    process.env.MITHRIDATE_F_IDENTITY_DEMO_PEOPLE = "alice@soc.example:analyst,bob@soc.example:approver";
    const t = await mk();
    const sw = await call(t, "POST", "/v1/auth/demo", {}, { person: "bob@soc.example" });
    expect(sw.statusCode, sw.body).toBe(200);
    const cookie = cookieOf(sw);
    expect((await call(t, "GET", "/v1/me", { cookie })).statusCode).toBe(200);
    delete process.env.MITHRIDATE_F_IDENTITY_DEMO;
    delete process.env.MITHRIDATE_F_IDENTITY_DEMO_PEOPLE;
    const off = await makeFeatureApp(["identity"], { rpId: "localhost", rpOrigin: ORIGIN, port: 8931 }, { db: t.db, signingKey: t.signingKey, keys: false });
    open.push(off);
    expect((await call(off, "GET", "/v1/me", { cookie })).statusCode).toBe(401);
  });
});

describe("F19: removing a passkey needs a fresh confirmation bound to that passkey", () => {
  it("removal without the token is refused; with it, it works; another passkey's token does not", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    // a second passkey, through the account route
    const second = new SoftAuthenticator();
    const tok = await stepToken(t, alice, "passkey.add", "alice@soc.example");
    const po = await call(t, "POST", "/v1/me/passkeys/options", asSession(alice, { "x-stepup": tok }), {});
    expect(po.statusCode, po.body).toBe(200);
    const pv = await call(t, "POST", "/v1/me/passkeys/verify", asSession(alice), { challenge_id: po.json().challenge_id, attestation: second.register(po.json().options, ORIGIN), label: "second" });
    expect(pv.statusCode, pv.body).toBe(200);
    const keys = (await call(t, "GET", "/v1/me/passkeys", { cookie: alice.cookie })).json().passkeys as { id: string }[];
    expect(keys).toHaveLength(2);
    const bare = await call(t, "DELETE", `/v1/me/passkeys/${keys[0]!.id}`, asSession(alice));
    expect(bare.statusCode, bare.body).toBe(403);
    expect(bare.json().error.code).toBe("step_up_required");
    const wrong = await stepToken(t, alice, "passkey.remove", keys[1]!.id);
    expect((await call(t, "DELETE", `/v1/me/passkeys/${keys[0]!.id}`, asSession(alice, { "x-stepup": wrong }))).statusCode).toBe(403);
    const right = await stepToken(t, alice, "passkey.remove", keys[0]!.id);
    expect((await call(t, "DELETE", `/v1/me/passkeys/${keys[0]!.id}`, asSession(alice, { "x-stepup": right }))).statusCode).toBe(200);
  });
});

describe("F20: a passkey that changes its backup eligibility is refused at sign-in", () => {
  it("an assertion with the backup-eligible flag flipped on is a failed sign-in", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const o = (await call(t, "GET", "/v1/auth/options")).json();
    const good = await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o.challenge_id, assertion: alice.auth.assert(o.options, ORIGIN) });
    expect(good.statusCode, good.body).toBe(200);
    alice.auth.backupEligible = true;
    const o2 = (await call(t, "GET", "/v1/auth/options")).json();
    const flipped = await call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o2.challenge_id, assertion: alice.auth.assert(o2.options, ORIGIN) });
    expect(flipped.statusCode, flipped.body).toBe(401);
    expect(t.db.prepare("SELECT reason FROM identity_signins WHERE outcome='failed' ORDER BY rowid DESC LIMIT 1").get()).toMatchObject({ reason: expect.stringMatching(/backup/i) });
  });
});

describe("F20 residual: a change in the backed-up bit is accepted and recorded", () => {
  it("signs in, records the old and new values in the ledger and in the sign-in audit, and records nothing when it stays the same", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst", Object.assign(new SoftAuthenticator(), { backupEligible: true }));
    const go = async () => { const o = (await call(t, "GET", "/v1/auth/options")).json(); return call(t, "POST", "/v1/auth/verify", {}, { challenge_id: o.challenge_id, assertion: alice.auth.assert(o.options, ORIGIN) }); };
    expect((await go()).statusCode).toBe(200);
    expect(t.ledgerKinds(["identity.passkey_backup_state_changed"])).toHaveLength(0);
    alice.auth.backedUp = true;
    const synced = await go();
    expect(synced.statusCode, synced.body).toBe(200);
    const cred = t.db.prepare("SELECT id, backup_state FROM identity_credentials WHERE person='alice@soc.example'").get() as { id: string; backup_state: number };
    expect(cred.backup_state).toBe(1);
    const led = t.ledgerKinds(["identity.passkey_backup_state_changed"]);
    expect(led).toHaveLength(1);
    expect(led[0]!.data).toMatchObject({ passkey: cred.id, old: false, new: true });
    const audit = (await call(t, "GET", "/v1/admin/signins?person=alice@soc.example", asSession(await root(t)))).json().signins as { outcome: string; reason: string }[];
    expect(audit.some((r) => r.outcome === "backup_state_changed" && r.reason.includes(cred.id))).toBe(true);
    expect((await go()).statusCode).toBe(200);
    expect(t.ledgerKinds(["identity.passkey_backup_state_changed"])).toHaveLength(1);
  });
});

describe("F9 residual and pass 9 L3: the person being recovered is told, and the redeemer is not the one who is", () => {
  it("queues a webhook without the ticket; the notice goes to a session of a passkey that predates the recovery, until acknowledged, never to the redeemer", async () => {
    const t = await mk({ webhookUrl: "http://127.0.0.1:9/hook", webhookSecret: "x".repeat(32) });
    const alice = await enrol(t, "alice@soc.example", "analyst");
    const rec = await asRoot(t, "POST", "/v1/admin/people/alice@soc.example/recovery", "alice@soc.example");
    expect(rec.statusCode, rec.body).toBe(200);
    const ticket = rec.json().ticket as string;
    const rows = t.db.prepare("SELECT body FROM webhook_outbox WHERE kind='identity.recovery_issued'").all() as { body: string }[];
    expect(rows).toHaveLength(1);
    expect(JSON.parse(rows[0]!.body)).toMatchObject({ kind: "identity.recovery_issued", data: { person: "alice@soc.example", issued_by: "root@soc.example" } });
    expect(rows[0]!.body).not.toContain(ticket);
    expect(rows[0]!.body).not.toMatch(/ticket/i);
    // alice's own session (her passkey is older than the recovery) sees it, again and again, until she acknowledges it
    const first = (await call(t, "GET", "/v1/me", asSession(alice))).json();
    expect(first.notice).toMatchObject({ kind: "recovery_issued", issued_by: "root@soc.example" });
    expect(typeof first.notice.issued_at).toBe("string");
    expect((await call(t, "GET", "/v1/me", asSession(alice))).json().notice).toMatchObject({ kind: "recovery_issued" });
    // whoever redeems the ticket is not told: the passkey they register is newer than the recovery
    const redeemer = await redeem(t, ticket, "alice@soc.example");
    expect((await call(t, "GET", "/v1/me", asSession(redeemer))).json().notice).toBeNull();
    expect((await call(t, "GET", "/v1/me", asSession(redeemer))).json().notice).toBeNull();
    expect((await call(t, "GET", "/v1/me", asSession(await root(t)))).json().notice).toBeNull();
    // the notice was not spent by the redeemer: acknowledging as alice (before the ticket was used) is what ends it
  });
  it("acknowledging ends the notice", async () => {
    const t = await mk();
    const alice = await enrol(t, "alice@soc.example", "analyst");
    expect((await asRoot(t, "POST", "/v1/admin/people/alice@soc.example/recovery", "alice@soc.example")).statusCode).toBe(200);
    expect((await call(t, "GET", "/v1/me", asSession(alice))).json().notice).not.toBeNull();
    const ack = await call(t, "POST", "/v1/me/notice/ack", asSession(alice), {});
    expect(ack.statusCode, ack.body).toBe(200);
    expect(ack.json().acknowledged).toBe(1);
    expect((await call(t, "GET", "/v1/me", asSession(alice))).json().notice).toBeNull();
    expect(t.ledgerKinds(["identity.notice_acknowledged"])).toHaveLength(1);
  });
  it("a person with no earlier passkey: the notice is shown at every sign-in until acknowledged", async () => {
    const t = await mk();
    await root(t);
    const made = await asRoot(t, "POST", "/v1/admin/people", "dave@soc.example", { person: "dave@soc.example", role: "analyst" });
    expect(made.statusCode, made.body).toBe(201);
    const rec = await asRoot(t, "POST", "/v1/admin/people/dave@soc.example/recovery", "dave@soc.example");
    expect(rec.statusCode, rec.body).toBe(200);
    const dave = await redeem(t, rec.json().ticket as string, "dave@soc.example");
    expect((await call(t, "GET", "/v1/me", asSession(dave))).json().notice).toMatchObject({ kind: "recovery_issued" });
    expect((await call(t, "GET", "/v1/me", asSession(dave))).json().notice).toMatchObject({ kind: "recovery_issued" });
    expect((await call(t, "POST", "/v1/me/notice/ack", asSession(dave), {})).statusCode).toBe(200);
    expect((await call(t, "GET", "/v1/me", asSession(dave))).json().notice).toBeNull();
  });
});

describe("pass 9 L4: the severity override needs a person's passkey confirmation bound to the rule once people exist", () => {
  const sev = (t: T, id: string, headers: Record<string, string>, level: string | null = "low") => call(t, "POST", `/v1/library/rules/${id}/severity`, headers, { level, reason: "Reviewed with the owner." });
  it("refuses an approver API key and a session without a confirmation, takes one bound to the rule, once", async () => {
    const t = await mk({}, ["identity", "library"]);
    const bob = await enrol(t, "bob@soc.example", "approver");
    const id = await makeRule(t);
    const key = await sev(t, id, t.asPerson("bob-key", "approver"));
    expect(key.statusCode, key.body).toBe(403);
    expect(key.json().error.code).toBe("step_up_required");
    expect((await sev(t, id, t.h("admin"))).statusCode).toBe(403);
    const bare = await sev(t, id, asSession(bob));
    expect(bare.statusCode, bare.body).toBe(403);
    expect(bare.json().error.code).toBe("step_up_required");
    const wrong = await stepToken(t, bob, "rule.enforce", id);
    expect((await sev(t, id, asSession(bob, { "x-stepup": wrong }))).statusCode).toBe(403);
    const tok = await stepToken(t, bob, "library.severity", id);
    const ok = await sev(t, id, asSession(bob, { "x-stepup": tok }));
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json()).toMatchObject({ level: "low", set_by: "bob@soc.example" });
    expect((await sev(t, id, asSession(bob, { "x-stepup": tok }), null)).statusCode).toBe(403);
  });
});

// ---- transparency (F2, F3, F10, F16, F17) -----------------------------------------------------------------------------------
const ORIGIN_LOG = "mithridate.test/log/v1";
const WNAME = "mithridate.test/witness-1";
interface Rig { keyDir: string; witnessDir: string; pinned: string; logVkey: string; attestation: string; real: http.Server; realUrl: string }
async function rig(): Promise<Rig> {
  const keyDir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-s8-keys-"));
  const witnessDir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-s8-witness-"));
  const k = loadServiceKeys(keyDir);
  const log = new TransparencyLog({ origin: ORIGIN_LOG, secretKey: k.log });
  const att = new TransparencyLog({ origin: "x", secretKey: k.attestation });
  const w = initWitness(witnessDir, WNAME);
  addLog(witnessDir, ORIGIN_LOG, log.vkey);
  const real = serveWitness(witnessDir, "127.0.0.1", 0);
  await new Promise<void>((r) => real.on("listening", () => r()));
  cleanups.push(() => { real.close(); fs.rmSync(keyDir, { recursive: true, force: true }); fs.rmSync(witnessDir, { recursive: true, force: true }); });
  return { keyDir, witnessDir, pinned: w.vkey, logVkey: log.vkey, attestation: Buffer.from(att.publicKey).toString("hex"), real, realUrl: `http://127.0.0.1:${(real.address() as AddressInfo).port}` };
}
function useWitness(r: Rig, url: string, key = r.pinned) {
  process.env.MITHRIDATE_F_TRANSPARENCY_KEY_DIR = r.keyDir;
  process.env.MITHRIDATE_F_TRANSPARENCY_ORIGIN = ORIGIN_LOG;
  process.env.MITHRIDATE_F_TRANSPARENCY_VERIFY_TTL_MS = "0";
  process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_URL = url;
  process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY = key;
}
type Mode = "pass" | "garbage" | "otherkey" | "stale";
/** A witness that lies in the way the mode says. `otherkey` signs with a different key under the pinned name. */
async function stub(r: Rig) {
  let mode: Mode = "pass";
  let first: string | null = null;
  const otherSigner = cosignerSigner(WNAME, Uint8Array.from(randomBytes(32)));
  const srv = http.createServer((req, res) => {
    const parts: Buffer[] = [];
    req.on("data", (c: Buffer) => parts.push(c));
    req.on("end", async () => {
      const body = Buffer.concat(parts).toString("utf8");
      const send = (code: number, b: unknown) => { res.statusCode = code; res.setHeader("content-type", "application/json"); res.end(JSON.stringify(b)); };
      if (mode === "garbage") return send(200, { note: "forged note, not signed by anyone" });
      if (mode === "otherkey") return send(200, { note: cosignCheckpoint((JSON.parse(body) as { checkpoint: string }).checkpoint, otherSigner) });
      const up = await fetch(`${r.realUrl}/cosign`, { method: "POST", headers: JSON_H, body });
      const j = (await up.json()) as { note?: string };
      if (mode === "stale" && first) return send(200, { note: first });
      if (j.note && !first) first = j.note;
      return send(up.status, j);
    });
  });
  await new Promise<void>((ok) => srv.listen(0, "127.0.0.1", () => ok()));
  cleanups.push(() => { srv.close(); });
  return { url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`, set: (m: Mode) => { mode = m; } };
}
function engineCert(ruleId: string, yaml: string, over: { ruleSha?: string } = {}) {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const pub = (publicKey.export({ format: "der", type: "spki" }) as Buffer).subarray(-32);
  const body = {
    schema: "mithridate.certificate/1", engine: { name: "mithridate-engine", version: "0.4.2" },
    rule: { id: ruleId, title: "t", sha256: over.ruleSha ?? sha(yaml), yaml },
    incident: { sha256: "a".repeat(64), events: 1, seedEventIds: ["e1"], technique: "T1105", source: "x", policy: "reported" },
    corpus: { files: [{ name: "data/corpus/benign.train.jsonl", sha256: "b".repeat(64) }], rulesetSha256: "c".repeat(64), rulesetRules: 1, baselineDigest: "d".repeat(64) },
    seeds: { response: 1, trainingSeeds: [1], certificateSeeds: [2], heldOutFamily: null, trainingFamilies: [] },
    selection: { generations: 1, populationSize: 1, candidatesBorn: 1, destroyedSelf: 0, destroyedInvalid: 0 },
    model: { id: "none", promptSha256: null }, metrics: { holdout: { hits: 0, events: 10 } },
    gate: { verdict: "shadow", reasons: ["ok"], configSha256: "e".repeat(64) }, time: "2026-11-30T00:00:00.000Z",
  };
  const canon = canonicalJson(body);
  return { body, bodySha256: sha(canon), alg: "Ed25519", publicKey: pub.toString("hex"), keyId: sha(pub.toString("binary")).slice(0, 16), signature: sign(null, Buffer.from(canon), privateKey).toString("hex") };
}
const mkLog = async () => { const t = await makeFeatureApp(["transparency"]); open.push(t); return t; };
const getLog = (t: T, url: string) => t.app.inject({ method: "GET", url, headers: t.h("viewer") });
const tlogApi = (t: T) => (t.features as unknown as { entries: Map<string, { api: { sync(): Promise<{ appended: number }>; stats(): { rebuilds: number } } }> }).entries.get("transparency")!.api;
async function issueRule(t: T, over: { cert?: (id: string, yaml: string) => unknown } = {}): Promise<string> {
  const r = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd(FIXTURE_NOVEL_EVENT) });
  expect(r.statusCode).toBe(202);
  await t.svc.idle();
  const rule = t.db.prepare("SELECT id, yaml, certificate_id FROM rules LIMIT 1").get() as { id: string; yaml: string; certificate_id: string };
  const cert = over.cert ? over.cert(rule.id, rule.yaml) : engineCert("rule-" + rule.id, rule.yaml);
  t.db.prepare("UPDATE certificates SET json = ? WHERE id = ?").run(JSON.stringify(cert), rule.certificate_id);
  return rule.id;
}
const retrohuntEntry = (t: T, ruleId: string, n: number) => t.svc.ledger!.append("service", "retrohunt.complete", ruleId, { retrohunt_id: `rh_${n}`, result_sha256: sha(String(n)), rule_sha256: sha(ruleId) });

describe("F2: the witness's answer is verified against the pinned key", () => {
  async function run(mode: Mode) {
    const r = await rig();
    const w = await stub(r);
    useWitness(r, w.url);
    const t = await mkLog();
    const id = await issueRule(t);
    expect((await getLog(t, "/v1/log/checkpoint")).statusCode).toBe(200); // an honest witness works
    const cosignedBefore = (t.db.prepare("SELECT MAX(size) s FROM transparency_checkpoints WHERE cosigned=1").get() as { s: number }).s;
    w.set(mode);
    retrohuntEntry(t, id, 1);
    const res = await getLog(t, "/v1/log/checkpoint");
    const cosignedAfter = (t.db.prepare("SELECT MAX(size) s FROM transparency_checkpoints WHERE cosigned=1").get() as { s: number }).s;
    return { res, cosignedBefore, cosignedAfter, t };
  }
  for (const mode of ["garbage", "otherkey", "stale"] as const) {
    it(`a witness that answers ${mode} is a 503 and nothing new is cosigned`, async () => {
      const { res, cosignedBefore, cosignedAfter } = await run(mode);
      expect(res.statusCode, res.body).toBe(503);
      expect(res.json().error.code).toBe("witness_unreachable");
      expect(res.json().note).toBeUndefined();
      expect(cosignedAfter).toBe(cosignedBefore); // nothing was recorded as cosigned on the strength of a forged answer
    });
  }
  it("refuses plain http except to loopback, and accepts https", async () => {
    const r = await rig();
    useWitness(r, "http://203.0.113.9:8902");
    const t = await mkLog();
    const res = await getLog(t, "/v1/log/checkpoint");
    expect(res.statusCode).toBe(503);
    expect(res.json().error.code).toBe("feature_held");
    useWitness(r, "https://witness.example.org");
    const t2 = await mkLog();
    expect((await getLog(t2, "/v1/log/checkpoint")).json().error.code).toBe("witness_unreachable");
  });
});

describe("F3: the service never opens the witness key", () => {
  it("the in-process witness directory is gone: setting it holds the feature", async () => {
    const r = await rig();
    process.env.MITHRIDATE_F_TRANSPARENCY_KEY_DIR = r.keyDir;
    process.env.MITHRIDATE_F_TRANSPARENCY_WITNESS_DIR = r.witnessDir;
    const t = await mkLog();
    const f = (await call(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((x: { name: string }) => x.name === "transparency");
    expect(f.state).toBe("held");
    expect(f.reason).toMatch(/witness serve/i);
  });
  it("the service-side modules cannot read a witness key or state file (source scan)", () => {
    const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src", "features", "transparency");
    for (const f of ["index.ts", "manager.ts", "witness-store.ts"]) {
      const src = fs.readFileSync(path.join(dir, f), "utf8");
      expect(src, f).not.toMatch(/FileWitness|witness\.key|witness-state|loadKeyFile\(/);
      expect(src, f).not.toMatch(/from "\.\/witness-server/);
    }
  });
});

describe("F10: without a witness the service says so, and reads do not rebuild the tree", () => {
  it("/v1/status and the checkpoint carry the warning; with a witness they do not", async () => {
    const r = await rig();
    process.env.MITHRIDATE_F_TRANSPARENCY_KEY_DIR = r.keyDir;
    process.env.MITHRIDATE_F_TRANSPARENCY_ORIGIN = ORIGIN_LOG;
    const t = await mkLog();
    const f = (await call(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((x: { name: string }) => x.name === "transparency");
    expect(f.detail).toMatchObject({ witness_configured: false });
    expect(String(f.detail.warning)).toMatch(/no witness: truncation is not detected/);
    const cp = (await getLog(t, "/v1/log/checkpoint")).json();
    expect(cp.witness_configured).toBe(false);
    expect(String(cp.warning)).toMatch(/no witness: truncation is not detected/);
  });
  it("many reads on an unchanged log rebuild the tree at most once", async () => {
    const r = await rig();
    useWitness(r, r.realUrl);
    delete process.env.MITHRIDATE_F_TRANSPARENCY_VERIFY_TTL_MS;
    const t = await mkLog();
    const id = await issueRule(t);
    retrohuntEntry(t, id, 1);
    await getLog(t, "/v1/log/checkpoint");
    const base = tlogApi(t).stats().rebuilds;
    for (let i = 0; i < 40; i++) expect((await getLog(t, "/v1/log/checkpoint")).statusCode).toBe(200);
    expect(tlogApi(t).stats().rebuilds - base).toBeLessThanOrEqual(1);
  });
});

describe("F16: a ledger row the log cannot trust is skipped and recorded, not published and not a wedge", () => {
  it("a rule.created row naming another rule's certificate is refused and later entries still publish", async () => {
    const r = await rig();
    useWitness(r, r.realUrl);
    const t = await mkLog();
    const id = await issueRule(t);
    // a forged row: rule mth-other with the certificate of the first rule, then a row whose certificate is missing
    const certId = (t.db.prepare("SELECT certificate_id c FROM rules WHERE id=?").get(id) as { c: string }).c;
    t.svc.ledger!.append("service", "rule.created", "mth-aaaaaaaaaaaa", { certificate_id: certId, ring: "shadow" });
    t.svc.ledger!.append("service", "rule.created", "mth-bbbbbbbbbbbb", { certificate_id: "doesnotexist", ring: "shadow" });
    retrohuntEntry(t, id, 7);
    const res = await getLog(t, "/v1/log/checkpoint");
    expect(res.statusCode, res.body).toBe(200);
    const rules = (t.db.prepare("SELECT rule_id FROM transparency_entries WHERE kind='rule-attestation'").all() as { rule_id: string }[]).map((x) => x.rule_id);
    expect(rules).toEqual([id]);
    expect((t.db.prepare("SELECT data FROM transparency_entries WHERE kind='retrohunt-complete'").all() as { data: string }[]).some((x) => x.data.includes("rh_7"))).toBe(true);
    expect(t.ledgerKinds(["transparency.refused"]).filter((e) => e.data.reason === "untrusted_entry").length).toBe(2);
  });
});

describe("F17: key files must be private, and a loose mode holds the feature", () => {
  it("a 0644 key file in the key directory holds the transparency feature", async () => {
    const r = await rig();
    useWitness(r, r.realUrl);
    fs.chmodSync(path.join(r.keyDir, "log.key"), 0o644);
    const t = await mkLog();
    const f = (await call(t, "GET", "/v1/status", t.h("viewer"))).json().features.find((x: { name: string }) => x.name === "transparency");
    expect(f.state).toBe("held");
    expect(f.reason).toMatch(/readable by group or other/);
  });
  it("the bootstrap ticket file is written 0600 even when it already existed as 0644", async () => {
    const file = path.join(os.tmpdir(), `mth-s8-tickets-${process.pid}.txt`);
    fs.writeFileSync(file, "old\n", { mode: 0o644 });
    cleanups.push(() => fs.rmSync(file, { force: true }));
    process.env.MITHRIDATE_F_IDENTITY_BOOTSTRAP = "boss@soc.example:admin";
    process.env.MITHRIDATE_F_IDENTITY_BOOTSTRAP_TICKET_FILE = file;
    await mk();
    expect(fs.statSync(file).mode & 0o777).toBe(0o600);
  });
});

// ---- F6, F7, F15 (jobs) ---------------------------------------------------------------------------------------------------
const LIBS = [
  ["exports", exportsRun, ExportsJobError],
  ["algebra", algebraRun, AlgebraJobError],
  ["intelimport", intelRun, IntelJobError],
] as const;

describe("F6: a timed-out job takes its whole process group with it", () => {
  for (const [name, run, Err] of LIBS) {
    it(`${name}: a grandchild does not survive the timeout`, async () => {
      const pidFile = path.join(os.tmpdir(), `mth-s8-grandchild-${process.pid}-${name}`);
      let pid = 0;
      try {
        await expect(run("sh", ["-c", `sleep 30 & echo $! > ${pidFile}; wait`], { cwd: os.tmpdir(), timeoutMs: 600 })).rejects.toBeInstanceOf(Err);
        pid = Number(fs.readFileSync(pidFile, "utf8").trim());
        expect(pid).toBeGreaterThan(1);
        await sleep(150);
        let alive = true;
        try { process.kill(pid, 0); } catch { alive = false; }
        expect(alive, `grandchild ${pid} still alive`).toBe(false);
      } finally {
        if (pid) { try { process.kill(pid, "SIGKILL"); } catch { /* already gone */ } }
        fs.rmSync(pidFile, { force: true });
      }
    }, 20_000);
  }
});

describe("F7: the job queue is bounded, per feature and per caller", () => {
  for (const [name, run, Err] of LIBS) {
    it(`${name}: 12 callers at once start at most 1 running and 4 waiting jobs; the rest are refused as busy`, async () => {
      const res = await Promise.allSettled(Array.from({ length: 12 }, (_, i) => run("sleep", ["0.3"], { cwd: os.tmpdir(), timeoutMs: 10_000, actor: `caller-${i}` })));
      const busy = res.filter((r) => r.status === "rejected" && r.reason instanceof Err && (r.reason as { kind: string }).kind === "busy").length;
      expect(res.filter((r) => r.status === "fulfilled").length).toBeLessThanOrEqual(5);
      expect(busy).toBe(12 - res.filter((r) => r.status === "fulfilled").length);
      expect(busy).toBeGreaterThanOrEqual(7);
    }, 20_000);
    it(`${name}: one caller has one job at a time`, async () => {
      const res = await Promise.allSettled(Array.from({ length: 3 }, () => run("sleep", ["0.3"], { cwd: os.tmpdir(), timeoutMs: 10_000, actor: "same-caller" })));
      expect(res.filter((r) => r.status === "fulfilled")).toHaveLength(1);
      expect(res.filter((r) => r.status === "rejected")).toHaveLength(2);
    }, 20_000);
  }

  function installRule(t: T, yaml: string): string {
    const id = "mth-" + sha(yaml).slice(0, 12);
    const keys = (t.svc as unknown as { keys: { certificateSeed: string } }).keys;
    const cert = signCertificate!({ rule: { sha256: sha(yaml), yaml, title: "t" }, metrics: {} } as never, keys.certificateSeed) as unknown as { bodySha256: string };
    const certId = cert.bodySha256.slice(0, 16);
    t.db.prepare("INSERT INTO certificates (id, rule_id, json, created_at) VALUES (?,?,?,?)").run(certId, id, JSON.stringify(cert), new Date().toISOString());
    t.db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at, yaml_sha256, integrity) VALUES (?,?,?,?,?,?,?,?,?)").run(id, "test", yaml, "t", "shadow", certId, new Date().toISOString(), sha(yaml), "ok");
    (t.svc as unknown as { sealState(id: string): void }).sealState(id);
    return id;
  }
  it("a full queue answers 429 busy with a reason and Retry-After on the export and algebra routes", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-s8-rules-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    const t = await makeFeatureApp(["exports", "algebra"], { rulesDir: dir });
    open.push(t);
    const id = installRule(t, "title: Probe rule\nlogsource: { category: process_creation, product: windows }\ndetection:\n  selection:\n    Image|endswith: '\\probe.exe'\n  condition: selection\n");
    // fill both lanes of this instance's tenant ("default"): one running and four waiting
    const fill = [exportsRun, algebraRun].flatMap((run) => Array.from({ length: 5 }, (_, i) => run("sleep", ["2"], { cwd: os.tmpdir(), timeoutMs: 10_000, actor: `filler-${i}`, tenant: "default" }).catch(() => null)));
    await sleep(100);
    const ex = await call(t, "GET", `/v1/rules/${id}/export`, t.h("viewer"));
    expect(ex.statusCode, ex.body).toBe(429);
    expect(ex.json().error.code).toBe("busy");
    expect(ex.headers["retry-after"]).toBeTruthy();
    expect(ex.json().error.message).toMatch(/queue|busy|waiting/i);
    const al = await call(t, "GET", `/v1/rules/${id}/algebra`, t.h("viewer"));
    expect(al.statusCode, al.body).toBe(429);
    await Promise.all(fill);
  }, 30_000);
  it("a second algebra call within the TTL walks no directory", async () => {
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
    const bred = path.join(root, "engine", "out", "intel", "aa23-144a", "rules", "a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.yml");
    if (!fs.existsSync(bred) || !fs.existsSync(path.join(root, "engine", "src", "cli", "main.ts"))) return;
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-s8-alg-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.writeFileSync(path.join(dir, "net.yml"), "title: Net view\nid: 11111111-1111-4111-8111-111111111111\nstatus: test\nlogsource: { category: process_creation, product: windows }\ndetection:\n  selection:\n    Image|endswith: '\\net.exe'\n  condition: selection\nlevel: low\n");
    const t = await makeFeatureApp(["algebra"], { rulesDir: dir });
    open.push(t);
    const id = installRule(t, fs.readFileSync(bred, "utf8"));
    expect((await call(t, "GET", `/v1/rules/${id}/algebra`, t.h("viewer"))).statusCode).toBe(200);
    const spy = vi.spyOn(fs, "readdirSync");
    try {
      const again = await call(t, "GET", `/v1/rules/${id}/algebra`, t.h("viewer"));
      expect(again.statusCode, again.body).toBe(200);
      expect(again.json().cached).toBe(true);
      expect(spy).not.toHaveBeenCalled();
    } finally { spy.mockRestore(); }
  }, 90_000);
  it("the parity cache is keyed by the rule, not by the newest event: a new event is not a new job", async () => {
    const t = await makeFeatureApp(["exports"]);
    open.push(t);
    const yaml = "title: Parity probe\nlogsource: { category: process_creation, product: windows }\ndetection:\n  selection:\n    Image|endswith: '\\parity.exe'\n  condition: selection\n";
    const id = installRule(t, yaml);
    const rs = sha(yaml);
    const cells = Object.fromEntries(["splunk_spl", "kql_xdr", "kql_sentinel_asim", "es_lucene", "es_esql", "es_eql"].map((x) => [x, { status: "exported", query: `q ${x}`, sha256: sha(`q ${x}`), reason: null }]));
    t.db.prepare("INSERT INTO exports_cache (tenant_id, rule_sha256, json, created_at) VALUES ('default',?,?,?)").run(rs, JSON.stringify({ language: {}, versions: {}, cells }), new Date().toISOString());
    const planted = Object.fromEntries(Object.keys(cells).map((x) => [x, { status: "identical", source: "stored_events", engine_hits: 777, query_hits: 777, events: 3, reason: null }]));
    t.db.prepare("INSERT INTO exports_parity (tenant_id, rule_sha256, through_seq, json, created_at) VALUES ('default',?,1,?,?)").run(rs, JSON.stringify(planted), new Date().toISOString());
    for (let i = 0; i < 3; i++) t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition) VALUES (?,?,?,?,?,?)").run(`e${i}`, new Date().toISOString(), "k", "s", JSON.stringify({ id: `e${i}`, Image: "x" }), "self");
    const r = await call(t, "GET", `/v1/rules/${id}/export`, t.h("viewer"));
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().targets[0].parity.engine_hits).toBe(777);
  }, 60_000);
});

// ---- F8 ---------------------------------------------------------------------------------------------------------------------
describe("F8: ledger, events and coverage reads are not full scans", () => {
  it("200,000 ledger rows: a filtered page answers fast, an offset past the cap is refused, and the count is bounded", async () => {
    const t = await makeFeatureApp([]);
    open.push(t);
    t.db.exec(`WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<200000)
      INSERT INTO ledger(json) SELECT json_object('seq', n + 100000, 'kind', 'bulk.k' || (n % 50), 'time', '2026-11-30T00:00:00.000Z', 'data', json_object('actor', 'a' || (n % 20), 'target', 't' || n)) FROM c`);
    await call(t, "GET", "/v1/ledger?limit=1", t.h("viewer")); // warm: key check, statement cache
    let ms = Infinity;
    let r = await call(t, "GET", "/v1/ledger?kind=bulk.k7&actor=a7&limit=50", t.h("viewer"));
    for (let i = 0; i < 3; i++) {
      const t0 = performance.now();
      r = await call(t, "GET", "/v1/ledger?kind=bulk.k7&actor=a7&limit=50", t.h("viewer"));
      ms = Math.min(ms, performance.now() - t0);
    }
    expect(r.statusCode, r.body).toBe(200);
    expect(r.json().entries.length).toBeGreaterThan(0);
    expect(ms, `${ms.toFixed(0)} ms`).toBeLessThan(50);
    expect((await call(t, "GET", "/v1/ledger?kind=bulk.k7&from=10000000", t.h("viewer"))).statusCode).toBe(400);
    const wide = await call(t, "GET", "/v1/ledger?kind=bulk.k7&limit=1", t.h("viewer"));
    expect(wide.json().matched).toBeLessThanOrEqual(10_001);
  }, 60_000);

  it("coverage reads the ruleset and the rule bodies once until something changes", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-s8-cov-"));
    cleanups.push(() => fs.rmSync(dir, { recursive: true, force: true }));
    fs.writeFileSync(path.join(dir, "a.yml"), "title: a\ntags:\n  - attack.t1059.001\n");
    const t = await makeFeatureApp(["coverage"], { rulesDir: dir });
    open.push(t);
    const api = () => (t.features as unknown as { entries: Map<string, { api: { stats(): { parsed: number } } }> }).entries.get("coverage")!.api;
    expect((await call(t, "GET", "/v1/coverage", t.h("viewer"))).statusCode).toBe(200);
    const first = api().stats().parsed;
    for (let i = 0; i < 10; i++) await call(t, "GET", "/v1/coverage", t.h("viewer"));
    expect(api().stats().parsed).toBe(first);
    await makeRule(t);
    await call(t, "GET", "/v1/coverage", t.h("viewer"));
    expect(api().stats().parsed).toBeGreaterThan(first);
  });
});

// ---- F14, F18, F15 ----------------------------------------------------------------------------------------------------------
describe("F14: the core import door enforces shadow-only itself", () => {
  const secret = randomBytes(32).toString("hex");
  const signed = (yaml: string, verdict: string, extra: Record<string, unknown> = {}) => {
    const body = { rule: { sha256: sha(yaml), yaml, title: "t" }, gate: { verdict, reasons: [] }, incident: { source: "synthetic:intel:https://example.test/report" }, metrics: {} };
    return { ...(signCertificate!(body as never, secret) as unknown as Record<string, unknown>), ...extra };
  };
  const YAML = "title: Imported\ndetection:\n  contains: FIXTURE_IMPORT\n";
  const mkCore = async () => {
    const pub = (signed(YAML, "shadow").publicKey as string);
    const t = await makeFeatureApp([], {}, { trustedKeys: [{ publicKey: pub, keyId: pub.slice(0, 16), purpose: "certificate", notAfter: null }] });
    open.push(t);
    return t;
  };
  const principal = { keyId: "k", ref: "k", role: "analyst", label: "x", kind: "key" } as never;
  it("a signed certificate whose gate verdict is reject is refused at the facade", async () => {
    const t = await mkCore();
    // control: the same door takes a shadow verdict, so the refusal below is about the verdict and nothing else
    const okIt = (t.svc as unknown as { importCertified: (...a: unknown[]) => { rule_id: string } }).importCertified(signed(YAML, "shadow"), YAML, principal, "prov", "req0");
    expect(okIt.rule_id).toMatch(/^mth-/);
    const Y2 = YAML + "# two\n";
    let err: unknown;
    try { (t.svc as unknown as { importCertified: (...a: unknown[]) => unknown }).importCertified(signed(Y2, "reject"), Y2, principal, "prov", "req1"); } catch (e) { err = e; }
    expect(err).toBeInstanceOf(ServiceError);
    expect((err as ServiceError).code).toBe("verdict_not_shadow");
    expect((t.db.prepare("SELECT COUNT(*) c FROM rules").get() as { c: number }).c).toBe(1);
  });
  it("a certificate with an extra top-level key is stored without it", async () => {
    const t = await mkCore();
    const out = (t.svc as unknown as { importCertified: (...a: unknown[]) => { rule_id: string } }).importCertified(signed(YAML, "shadow", { evil: "x".repeat(1000) }), YAML, principal, "prov", "req2");
    const row = t.db.prepare("SELECT c.json j FROM certificates c JOIN rules r ON r.certificate_id=c.id WHERE r.id=?").get(out.rule_id) as { j: string };
    expect(JSON.parse(row.j).evil).toBeUndefined();
    expect(JSON.parse(row.j).bodySha256).toBeTruthy();
  });
});

describe("F15: two intel runs with one id cannot both run", () => {
  it("concurrent POST /v1/intel/run with the same id answers 201 and 409", async () => {
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
    const textFile = path.join(root, "data", "intel", "text", "aa23-144a.txt");
    if (!fs.existsSync(textFile) || !fs.existsSync(path.join(root, "engine", "src", "cli", "main.ts"))) return;
    const t = await makeFeatureApp(["intelimport"]);
    open.push(t);
    const id = `race-${process.pid}-${Date.now()}`;
    cleanups.push(() => fs.rmSync(path.join(os.tmpdir(), `mithridate-intel-runs-${process.pid}`, id), { recursive: true, force: true }));
    const text = fs.readFileSync(textFile, "utf8");
    const go = () => t.app.inject({ method: "POST", url: "/v1/intel/run", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ text, url: "https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a", id }) });
    const res = await Promise.all([go(), go()]);
    expect(res.map((r) => r.statusCode).sort(), res.map((r) => r.body).join("\n")).toEqual([201, 409]);
  }, 120_000);
});

describe("F18: yamlField does not backtrack", () => {
  it("a long id line answers in a few milliseconds", () => {
    const line = "id: a" + " ".repeat(60_000) + "b";
    const t0 = performance.now();
    const v = yamlField(line + "\ntitle: x\n", "id");
    expect(performance.now() - t0).toBeLessThan(25);
    expect(v).toBe("a" + " ".repeat(60_000) + "b");
    expect(yamlField("title: 'Quoted title'  \nid: 1\n", "title")).toBe("Quoted title");
    expect(yamlField("name: x\n", "title")).toBeNull();
  });
});
