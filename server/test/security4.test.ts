/**
 * Regression tests for the service-side findings of the fourth security pass
 * (notes/private/reviews/security-pass-4.md): P4-1 (migration anchored in the signed head), P4-2 (full
 * chain verification, promotions held on a break), P4-3 (shadow evidence: distinct events, span, hosts,
 * seed key and hosts excluded), P4-4 (priority and the re-queue bound) and P4-5 (shadow hits classified).
 * On the FIXTURE engine.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { createApiKey } from "../src/auth.ts";
import { openDb } from "../src/db.ts";
import type { Config } from "../src/config.ts";
import { deferPriority } from "../src/service.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

const post = (t: T, role: Role, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson" }, payload: body });
const postAs = (t: T, key: string, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${key}`, "content-type": "application/x-ndjson" }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const actAs = (t: T, key: string, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { authorization: `Bearer ${key}`, "content-type": "application/json" }, payload: JSON.stringify(body) });
let labelN = 0;
const freshKey = (t: T, role: Role) => createApiKey(t.db, role, `p4-${role}-${++labelN}`);
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ev = (cl: string, extra: object = {}) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: cl, Computer: "fixture-host", ...extra });

async function makeRule(t: T): Promise<string> {
  expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
  await t.svc.idle();
  return (await get(t, "viewer", "/v1/rules")).json().rules[0].id as string;
}

function stateDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-p4-"));
  return { dir, file: path.join(dir, "m.db"), headFile: path.join(dir, "keys", "ledger-head.json"), seed: randomBytes(32).toString("hex") };
}
async function boot(s: ReturnType<typeof stateDir>, over: Partial<Config> = {}, keys = true) {
  const db = openDb(s.file);
  const t = await makeApp({ ledgerHeadFile: s.headFile, ...over }, { db, signingKey: s.seed, keys });
  open.push(t);
  return { t, db };
}
async function stop(x: { t: T; db: ReturnType<typeof openDb> }) {
  open.splice(open.indexOf(x.t), 1);
  await x.t.app.close();
  x.db.close();
}
const tamper = (file: string, f: (db: ReturnType<typeof openDb>) => void) => {
  const db = openDb(file);
  f(db);
  db.close();
};
const migrationRow = (db: ReturnType<typeof openDb>) =>
  db.prepare("SELECT seq FROM ledger WHERE json_extract(json,'$.kind')='service.migration' ORDER BY seq LIMIT 1").get() as { seq: number };

describe("P4-1: the one-time migration is recorded in the signed head on the keys volume", () => {
  it("the signed head names the migration entry", async () => {
    const s = stateDir();
    const x = await boot(s);
    await makeRule(x.t);
    const head = JSON.parse(fs.readFileSync(s.headFile, "utf8"));
    expect(head.v).toBe(2);
    expect(head.migration).toMatchObject({ seq: 0, kind: "service.migration" });
    await stop(x);
  }, 60_000);

  it("stripping the migration entry's signature is an integrity failure: not ready, never re-migrated, never re-signed", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    await stop(x);
    tamper(s.file, (db) => {
      db.prepare("UPDATE ledger SET sig=NULL WHERE seq=?").run(migrationRow(db).seq);
      db.prepare("UPDATE rules SET ring='enforce', paused=0, state_sig=NULL WHERE id=?").run(id);
    });
    x = await boot(s, {}, false);
    expect(x.t.svc.ready).toBe(false);
    expect(x.t.svc.notReadyReason).toMatch(/migration at entry 0.*no valid signature/);
    expect(x.t.svc.notReadyReason).toMatch(/MITHRIDATE_MIGRATION_OVERRIDE/);
    expect((await x.t.app.inject({ method: "GET", url: "/readyz" })).statusCode).toBe(503);
    // Nothing re-signed, nothing re-migrated, nothing sealed.
    expect((x.db.prepare("SELECT sig FROM ledger WHERE seq=?").get(migrationRow(x.db).seq) as { sig: string | null }).sig).toBeNull();
    expect((x.db.prepare("SELECT COUNT(*) c FROM ledger WHERE json_extract(json,'$.kind')='service.migration'").get() as { c: number }).c).toBe(1);
    expect((x.db.prepare("SELECT state_sig FROM rules WHERE id=?").get(id) as { state_sig: string | null }).state_sig).toBeNull();
    expect((x.db.prepare("SELECT COUNT(*) c FROM findings WHERE kind='integrity' AND pattern='migration-missing'").get() as { c: number }).c).toBe(1);
    await stop(x);
  }, 60_000);

  it("deleting the migration row is an integrity failure too", async () => {
    const s = stateDir();
    let x = await boot(s);
    await makeRule(x.t);
    await stop(x);
    tamper(s.file, (db) => db.prepare("DELETE FROM ledger WHERE seq=?").run(migrationRow(db).seq));
    x = await boot(s, {}, false);
    expect(x.t.svc.ready).toBe(false);
    expect(x.t.svc.notReadyReason).toMatch(/has no entry 0: the migration record was deleted/);
    await stop(x);
  }, 60_000);

  it("a head written before format 2 (round-3 database): an unsigned migration row still forbids migrating again", async () => {
    const s = stateDir();
    let x = await boot(s);
    await makeRule(x.t);
    await stop(x);
    // No format-2 head to compare with (this simulates the first round-4 boot of a round-3 database).
    fs.rmSync(s.headFile);
    tamper(s.file, (db) => db.prepare("UPDATE ledger SET sig=NULL WHERE seq=?").run(migrationRow(db).seq));
    x = await boot(s, {}, false);
    expect(x.t.svc.ready).toBe(false);
    expect(x.t.svc.notReadyReason).toMatch(/one-time migration entry that carries no valid signature/);
    expect((x.db.prepare("SELECT sig FROM ledger WHERE seq=?").get(migrationRow(x.db).seq) as { sig: string | null }).sig).toBeNull();
    await stop(x);
  }, 60_000);

  it("the operator override is recorded, seals nothing, and the head names it from then on", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    await stop(x);
    tamper(s.file, (db) => {
      db.prepare("UPDATE ledger SET sig=NULL WHERE seq=?").run(migrationRow(db).seq);
      db.prepare("UPDATE rules SET ring='enforce', paused=0, state_sig=NULL WHERE id=?").run(id);
    });
    x = await boot(s, { migrationOverride: true }, false);
    expect(x.t.svc.ready).toBe(true);
    const ov = x.db.prepare("SELECT json FROM ledger WHERE json_extract(json,'$.kind')='ledger.migration_override'").get() as { json: string };
    expect(JSON.parse(ov.json).data.problem).toMatch(/no valid signature/);
    const row = x.db.prepare("SELECT integrity, state_sig FROM rules WHERE id=?").get(id) as { integrity: string; state_sig: string | null };
    expect(row.state_sig).toBeNull();
    expect(row.integrity).toBe("mismatch");
    const head = JSON.parse(fs.readFileSync(s.headFile, "utf8"));
    expect(head.migration.kind).toBe("ledger.migration_override");
    await stop(x);
    // A later boot without the override stays ready: the head names an authentic override entry.
    x = await boot(s, {}, false);
    expect(x.t.svc.ready).toBe(true);
    expect((x.db.prepare("SELECT integrity FROM rules WHERE id=?").get(id) as { integrity: string }).integrity).toBe("mismatch");
    await stop(x);
  }, 60_000);
});

describe("P4-2: the full chain is verified at boot and on a timer; a break holds every promotion", () => {
  it("deleting a rule.state entry: finding at boot, promotions held, status says so; the operator's acceptance is recorded", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    const old = x.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as Record<string, unknown>;
    expect((await act(x.t, "approver", id, "pause", { paused: true, reason: "Pausing after a false positive storm." })).statusCode).toBe(200);
    await stop(x);
    let firstBad = -1;
    tamper(s.file, (db) => {
      const cols = Object.keys(old).filter((k) => k !== "id");
      db.prepare(`UPDATE rules SET ${cols.map((c) => c + "=?").join(",")} WHERE id=?`).run(...cols.map((c) => old[c] as string), id);
      const st = db.prepare("SELECT seq, json FROM ledger WHERE json_extract(json,'$.kind')='rule.state' ORDER BY seq DESC LIMIT 1").get() as { seq: number; json: string };
      firstBad = JSON.parse(st.json).seq;
      db.prepare("DELETE FROM ledger WHERE seq=?").run(st.seq);
    });
    x = await boot(s, {}, false);
    expect(x.t.svc.ready).toBe(true);
    expect(x.t.svc.chainProblem).toMatchObject({ first_bad: firstBad });
    expect((x.db.prepare("SELECT COUNT(*) c FROM findings WHERE kind='integrity' AND pattern='ledger-chain-broken'").get() as { c: number }).c).toBe(1);
    // The rule.pause entry after the break names the rule: its restored row is held, not trusted from the prefix.
    const held = x.db.prepare("SELECT integrity, integrity_reason FROM rules WHERE id=?").get(id) as { integrity: string; integrity_reason: string };
    expect(held.integrity).toBe("mismatch");
    expect(held.integrity_reason).toMatch(/chain breaks at entry \d+, and entry \d+ after the break names this rule/);
    const pr = await actAs(x.t, freshKey(x.t, "analyst"), id, "promote");
    expect(pr.statusCode).toBe(409);
    expect(pr.json().error.code).toBe("ledger_broken");
    expect((await x.t.app.inject({ method: "GET", url: "/v1/status", headers: { authorization: `Bearer ${freshKey(x.t, "viewer")}` } })).json().ledger.chain).toMatchObject({ ok: false, promotions_held: true, first_bad: firstBad });
    await stop(x);
    // The operator accepts the break: recorded in the ledger and the signed head; promotions resume.
    x = await boot(s, { ledgerBreakAccept: firstBad }, false);
    expect(x.t.svc.chainProblem).toBeNull();
    expect((x.db.prepare("SELECT COUNT(*) c FROM ledger WHERE json_extract(json,'$.kind')='ledger.break_accepted'").get() as { c: number }).c).toBe(1);
    expect(JSON.parse(fs.readFileSync(s.headFile, "utf8")).accepted_breaks).toEqual([expect.objectContaining({ at: firstBad })]);
    const v = await x.t.svc.ledger!.verify();
    expect(v.ok).toBe(true);
    expect(v.reason).toMatch(/operator-accepted break/);
    expect((await actAs(x.t, freshKey(x.t, "analyst"), id, "promote")).json().error?.code).not.toBe("ledger_broken");
    await stop(x);
    // And it stays accepted without the variable.
    x = await boot(s, {}, false);
    expect(x.t.svc.chainProblem).toBeNull();
    await stop(x);
  }, 90_000);

  it("the chain timer finds a break made while the service runs", async () => {
    const s = stateDir();
    const x = await boot(s);
    const id = await makeRule(x.t);
    expect((await x.t.svc.checkChain())!.ok).toBe(true);
    x.db.prepare("DELETE FROM ledger WHERE seq=(SELECT seq FROM ledger ORDER BY seq LIMIT 1 OFFSET 2)").run();
    const v = await x.t.svc.checkChain();
    expect(v!.ok).toBe(false);
    expect((await act(x.t, "analyst", id, "promote")).json().error.code).toBe("ledger_broken");
    await stop(x);
  }, 60_000);
});

describe("P4-3: shadow evidence counts distinct analysed events over a span and hosts, outside the seed incident", () => {
  it("duplicates and the seed key's own events do not count", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinHosts: 1, shadowMinSources: 1 });
    const id = await makeRule(t);
    await post(t, "sensor", nd(ev("notepad.exe a", { Computer: "ws-1" }), ev("notepad.exe b", { Computer: "ws-2" }), ev("notepad.exe c", { Computer: "ws-3" })));
    const other = createApiKey(t.db, "sensor", "fixture-sensor-b");
    const many = Array.from({ length: 200 }, () => ev("cmd.exe /c echo ok", { Computer: "ws-pad" }));
    expect((await postAs(t, other, nd(...many))).statusCode).toBe(202);
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.message).toMatch(/over 1 distinct analysed events/);
  }, 30_000);

  it("the span and host minimums hold; all of it goes into the signed promote entry", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 3600, shadowMinHosts: 2, shadowMinSources: 1 });
    const id = await makeRule(t);
    const other = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, other, nd(ev("notepad.exe a", { Computer: "ws-1" }), ev("notepad.exe b", { Computer: "ws-1" }), ev("notepad.exe c", { Computer: "ws-1" })));
    let r = await act(t, "analyst", id, "promote");
    expect(r.json().error.message).toMatch(/span \d+ s; canary needs at least 3600 s/);
    t.db.prepare("UPDATE events SET received_at=? WHERE json_extract(json,'$.CommandLine')='notepad.exe a'").run(new Date(Date.now() + 2 * 3600_000).toISOString());
    r = await act(t, "analyst", id, "promote");
    expect(r.json().error.message).toMatch(/1 distinct host outside the seed incident; canary needs at least 2/);
    await postAs(t, other, nd(ev("notepad.exe d", { Computer: "ws-2" })));
    r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(200);
    const p = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries.find((e: { kind: string }) => e.kind === "rule.promote");
    expect(p.data.shadow_evidence).toMatchObject({ distinct_events: 4, distinct_hosts: 2, min_span_s: 3600, min_hosts: 2, excluded: { seed_hosts: ["fixture-host"] } });
    expect(p.data.shadow_evidence.span_s).toBeGreaterThanOrEqual(3600);
    expect(p.data.shadow_evidence.excluded.seed_keys).toHaveLength(1);
  }, 30_000);

  it("MITHRIDATE_SHADOW_MIN_EVENTS=0 still turns the gate off with the default span and host minimums", async () => {
    const t = await mk({ shadowMinEvents: 0, shadowMaxHits: 1_000_000, shadowMinSpanS: 86_400, shadowMinHosts: 5 });
    const id = await makeRule(t);
    expect((await act(t, "analyst", id, "promote")).statusCode).toBe(200);
  }, 30_000);
});

describe("P4-4: priority comes only from features the sender pays for; every re-queue counts", () => {
  const ok = (over: object = {}) => ({ ok: true as const, novelty: { score: 1, novel: true, reasons: [] as string[] }, knownBy: [] as string[], injection: [] as never[], hits: [] as string[], ms: 1, ...over });
  it("an injection finding, a LOLBAS file name or a cut field does not buy priority 0; a bred or SigmaHQ hit does", () => {
    expect(deferPriority({ res: ok(), hits: [] })).toBe(1);
    expect(deferPriority({ res: ok({ injection: [{ field: "CommandLine", pattern: "U+200B", excerpt: "x" }] }), hits: [] })).toBe(1);
    expect(deferPriority({ res: ok({ novelty: { score: 1, novel: true, reasons: ["pnputil.exe is a signed binary that can run other code (LOLBAS)"] } }), hits: [] })).toBe(1);
    expect(deferPriority({ res: ok({ hits: ["mth-x"] }), hits: [] })).toBe(0);
    expect(deferPriority({ res: ok(), hits: [{ ruleId: "mth-x" }] })).toBe(0);
    expect(deferPriority({ res: ok({ knownBy: ["sigma-1"] }), hits: [] })).toBe(0);
  });
  it("a zero-width character in junk gets priority 1 at ingest", async () => {
    const t = await mk({ maxQueuedResponses: 1 });
    await post(t, "sensor", nd(ev("b.exe FIXTURE_NOVEL --x=y \u200b", { Image: "C:\\Users\\Public\\b.exe" })));
    const row = t.db.prepare("SELECT priority FROM events ORDER BY seq DESC LIMIT 1").get() as { priority: number };
    expect(row.priority).toBe(1);
    await t.svc.idle();
  }, 30_000);
});

describe("P4-5: shadow hits are classified before they count against the gate", () => {
  it("the seed incident's own behaviour replayed is attack traffic, not a false positive; an unrelated hit still refuses", async () => {
    const t = await mk({ shadowMinEvents: 1, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinHosts: 1, shadowMinSources: 1 });
    const id = await makeRule(t);
    const other = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await postAs(t, other, nd(ev("notepad.exe a", { Computer: "ws-1" })));
    // The attacker replays the payload.
    expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
    await t.svc.idle();
    const hits = (t.db.prepare("SELECT COUNT(*) c FROM rule_hits WHERE rule_id=?").get(id) as { c: number }).c;
    expect(hits).toBeGreaterThan(0);
    const ev1 = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(ev1.ok).toBe(true);
    expect(ev1.record).toMatchObject({ false_positive_hits: 0 });
    expect((ev1.record as { attack_hits: number }).attack_hits).toBe(hits);
    // A related variant, as the engine's relatedness decides it, is attack traffic too.
    const svc = t.svc as unknown as { engine: Record<string, unknown> };
    svc.engine = { ...t.svc.engine!, relatedness: (_a: unknown, b: { CommandLine?: string }) => ({ related: !!b.CommandLine?.includes("variant"), reason: "stub relatedness" }) };
    await postAs(t, other, nd(ev("cmd.exe /c FIXTURE_NOVEL variant", { Computer: "ws-2", Image: "C:\\Windows\\System32\\cmd.exe" })));
    await t.svc.idle();
    const ev2 = t.svc.shadowEvidence(t.svc.getRule(id));
    expect(ev2.record).toMatchObject({ false_positive_hits: 0 });
    // Normal work the rule fires on is a false positive.
    await postAs(t, other, nd(ev("backup.exe /job FIXTURE_NOVEL nightly", { Computer: "fs-01", Image: "C:\\x\\backup.exe" })));
    await t.svc.idle();
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.message).toMatch(/matched 1 event unrelated to its seed incident/);
  }, 60_000);
});
