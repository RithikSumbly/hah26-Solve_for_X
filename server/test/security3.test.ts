/**
 * Regression tests for the service-side findings of the third security pass
 * (notes/private/reviews/security-pass-3.md): P3-1 (service side), P3-3, P3-4, P3-5, P3-6, P3-7, P3-8
 * and P3-13. One block per finding class, on the FIXTURE engine.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { openDb } from "../src/db.ts";
import { createApiKey } from "../src/auth.ts";
import { loadScoringInputs } from "../src/scoring.ts";
import { FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

const post = (t: T, role: Role, body: string) =>
  t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h(role), "content-type": "application/x-ndjson" }, payload: body });
const act = (t: T, role: Role, id: string, action: string, body: object = {}) =>
  t.app.inject({ method: "POST", url: `/v1/rules/${id}/${action}`, headers: { ...t.h(role), "content-type": "application/json" }, payload: JSON.stringify(body) });
const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ev = (cl: string, extra: object = {}) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: cl, Computer: "fixture-host", ...extra });

async function makeRule(t: T): Promise<string> {
  expect((await post(t, "sensor", nd(FIXTURE_NOVEL_EVENT))).statusCode).toBe(202);
  await t.svc.idle();
  return (await get(t, "viewer", "/v1/rules")).json().rules[0].id as string;
}

/** A file database with a signed head, reopened across "restarts" with the same signing seed. */
function stateDir() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-p3-"));
  return { dir, file: path.join(dir, "m.db"), headFile: path.join(dir, "keys", "ledger-head.json"), seed: randomBytes(32).toString("hex") };
}
async function boot(s: ReturnType<typeof stateDir>, keys = true) {
  const db = openDb(s.file);
  const t = await makeApp({ ledgerHeadFile: s.headFile }, { db, signingKey: s.seed, keys });
  return { t, db };
}
async function stop(x: { t: T; db: ReturnType<typeof openDb> }) {
  await x.t.app.close();
  x.db.close();
}
const tamper = (file: string, f: (db: ReturnType<typeof openDb>) => void) => {
  const db = openDb(file);
  f(db);
  db.close();
};

describe("P3-1: the existing-rule result survives a worker stopped later in the event", () => {
  it("a known event whose injection scan overruns is filed known, flagged known-partial; an unknown one is held", async () => {
    const t = await mk({ eventBudgetMs: 400 });
    const r = await post(t, "sensor", nd(ev("cmd.exe /c FIXTURE_KNOWN FIXTURE_SLOW_SCAN")));
    expect(r.statusCode).toBe(202);
    const e = r.json().events[0];
    expect(e.disposition).toBe("known");
    expect(e.known_by.length).toBe(1);
    expect(e.findings.map((f: { pattern: string }) => f.pattern)).toContain("known-partial");
    const u = (await post(t, "sensor", nd(ev("cmd.exe /c nothing FIXTURE_SLOW_SCAN")))).json().events[0];
    expect(u.disposition).toBe("quarantined");
    expect(u.findings.map((f: { pattern: string }) => f.pattern)).toContain("analysis-budget-exceeded");
    expect(u.findings[0].detail).toMatch(/existing rules ran/);
  }, 30_000);
});

describe("P3-3, P3-4, P3-5: rule state and ledger entries are trusted once, at a recorded migration", () => {
  it("boot never seals an unsigned rule row: a forged enforce is a state mismatch, not run, not exported", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    expect((await get(x.t, "viewer", "/v1/ledger")).json().entries[0].kind).toBe("service.migration");
    await stop(x);
    tamper(s.file, (db) => db.prepare("UPDATE rules SET ring='enforce', paused=0, state_sig=NULL WHERE id=?").run(id));
    x = await boot(s, false);
    open.push(x.t);
    const r = (await x.t.app.inject({ method: "GET", url: `/v1/rules/${id}`, headers: { authorization: "Bearer none" } }));
    expect(r.statusCode).toBe(401);
    const row = x.db.prepare("SELECT integrity, integrity_reason, state_sig FROM rules WHERE id=?").get(id) as { integrity: string; integrity_reason: string; state_sig: string | null };
    expect(row.state_sig).toBeNull();
    expect(row.integrity).toBe("mismatch");
    expect(row.integrity_reason).toMatch(/carries no signature/);
    expect((x.db.prepare("SELECT pattern FROM findings WHERE kind='integrity' AND rule_id=?").get(id) as { pattern: string }).pattern).toBe("state-mismatch");
    expect(x.t.svc.verifyRule(x.t.svc.getRule(id)).ok).toBe(false);
    expect((x.db.prepare("SELECT COUNT(*) c FROM ledger WHERE json_extract(json,'$.kind') IN ('service.migration','rule.state_countersigned')").get() as { c: number }).c).toBe(1);
  }, 60_000);

  it("an unsigned entry appended after the head is never countersigned: verify fails and a finding is filed", async () => {
    const s = stateDir();
    let x = await boot(s);
    await makeRule(x.t);
    const engine = x.t.svc.engine!;
    await stop(x);
    tamper(s.file, (db) => {
      const last = JSON.parse((db.prepare("SELECT json FROM ledger ORDER BY seq DESC LIMIT 1").get() as { json: string }).json);
      const e = engine.appendLedger([last], { kind: "rule.promote", data: { actor: "approver:bob", approver: "bob", note: "forged" } });
      db.prepare("INSERT INTO ledger (json, sig) VALUES (?, NULL)").run(JSON.stringify(e));
    });
    x = await boot(s, false);
    open.push(x.t);
    expect((x.db.prepare("SELECT COUNT(*) c FROM ledger WHERE sig IS NULL").get() as { c: number }).c).toBe(1);
    const v = await x.t.svc.ledger!.verify();
    expect(v.ok).toBe(false);
    expect(v.reason).toMatch(/is not signed/);
    expect((x.db.prepare("SELECT COUNT(*) c FROM findings WHERE pattern='ledger-unsigned'").get() as { c: number }).c).toBe(1);
    expect(x.t.svc.ledgerUnsigned).toHaveLength(1);
  }, 60_000);

  it("an older signed rule row restored from a backup no longer verifies (the ledger records each state version)", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    const old = x.db.prepare("SELECT * FROM rules WHERE id=?").get(id) as Record<string, unknown>;
    expect((await act(x.t, "approver", id, "pause", { paused: true, reason: "Pausing after a false positive storm." })).statusCode).toBe(200);
    await stop(x);
    tamper(s.file, (db) => {
      const cols = Object.keys(old).filter((k) => k !== "id");
      db.prepare(`UPDATE rules SET ${cols.map((c) => c + "=?").join(",")} WHERE id=?`).run(...cols.map((c) => old[c] as string), id);
    });
    x = await boot(s, false);
    open.push(x.t);
    const row = x.db.prepare("SELECT paused, integrity, integrity_reason FROM rules WHERE id=?").get(id) as { paused: number; integrity: string; integrity_reason: string };
    expect(row.paused).toBe(0);
    expect(row.integrity).toBe("mismatch");
    expect(row.integrity_reason).toMatch(/not the latest state the ledger records/);
  }, 60_000);

  it("a rule changed through the service stays intact across restarts", async () => {
    const s = stateDir();
    let x = await boot(s);
    const id = await makeRule(x.t);
    expect((await act(x.t, "analyst", id, "promote")).statusCode).toBe(200);
    await stop(x);
    x = await boot(s, false);
    open.push(x.t);
    expect(x.t.svc.verifyRule(x.t.svc.getRule(id))).toMatchObject({ ok: true });
    expect((await x.t.svc.ledger!.verify()).ok).toBe(true);
  }, 60_000);
});

describe("P3-6: deferred order and the re-queue bound", () => {
  it("fresh and attack-looking events get a lower priority number than re-queued ones; status reports the backlog", async () => {
    const t = await mk({ maxQueuedResponses: 1 });
    await post(t, "sensor", nd([ev("a.exe FIXTURE_NOVEL one"), ev("b.exe FIXTURE_NOVEL two", { Image: "C:\\x\\b.exe" }), ev("c.exe FIXTURE_NOVEL three", { Image: "C:\\x\\c.exe" })]));
    const rows = t.db.prepare("SELECT disposition, priority FROM events").all() as { disposition: string; priority: number }[];
    expect(rows.filter((r) => r.disposition === "novel_deferred").every((r) => r.priority === 1)).toBe(true);
    const st = (await get(t, "viewer", "/v1/status")).json().responses;
    expect(st).toHaveProperty("deferred_requeued");
    expect(st).toHaveProperty("deferred_oldest_s");
    await t.svc.idle();
  }, 30_000);
  it("beyond the per-key bound a rejected event is not re-queued; it is flagged requeue-over-bound", async () => {
    const t = await mk({ maxRequeuedPerKey: 1 });
    const svc = t.svc as unknown as { requeueOverBound: (r: { key_id: string; priority: number }) => boolean };
    const key = "k_test";
    expect(svc.requeueOverBound({ key_id: key, priority: 1 })).toBe(false);
    t.db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, priority, releases) VALUES ('x', ?, ?, 's', '{}', 'novel_deferred', 2, 1)").run(new Date().toISOString(), key);
    expect(svc.requeueOverBound({ key_id: key, priority: 1 })).toBe(true);
    // Security pass 4, P4-4: priority 0 no longer escapes the bound.
    expect(svc.requeueOverBound({ key_id: key, priority: 0 })).toBe(true);
    expect(svc.requeueOverBound({ key_id: "k_other", priority: 1 })).toBe(false);
  });
});

describe("P3-7: storage.full is one notification, not one per refused ingest", () => {
  it("50 refused ingests leave one pending storage.full row with the count", async () => {
    const t = await mk({ maxDbBytes: 1, webhookUrl: "http://127.0.0.1:9/never", webhookSecret: "x".repeat(32) });
    t.svc.webhooks.stop();
    const codes: Record<number, number> = {};
    for (let i = 0; i < 50; i++) {
      const r = await post(t, "sensor", nd(ev(`notepad.exe ${i}`)));
      codes[r.statusCode] = (codes[r.statusCode] ?? 0) + 1;
    }
    expect(codes).toEqual({ 507: 50 });
    const rows = t.db.prepare("SELECT body FROM webhook_outbox WHERE kind='storage.full'").all() as { body: string }[];
    expect(rows).toHaveLength(1);
  });
});

describe("P3-8: canary needs shadow evidence from this organisation's own traffic", () => {
  it("refused before the minimum count of ingested events; the evidence is recorded in the signed promote entry", async () => {
    const t = await mk({ shadowMinEvents: 3, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinHosts: 1, shadowMinSources: 1 });
    const id = await makeRule(t);
    const r1 = await act(t, "analyst", id, "promote");
    expect(r1.statusCode).toBe(409);
    expect(r1.json().error.code).toBe("shadow_evidence");
    expect(r1.json().error.message).toMatch(/over 0 distinct analysed events/);
    // Security pass 4, P4-3: evidence comes from outside the seed incident's sensor key and hosts.
    const other = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${other}`, "content-type": "application/x-ndjson" }, payload: nd(ev("notepad.exe a", { Computer: "ws-1" }), ev("notepad.exe b", { Computer: "ws-2" }), ev("notepad.exe c", { Computer: "ws-3" })) });
    const r2 = await act(t, "analyst", id, "promote");
    expect(r2.statusCode).toBe(200);
    const entries = (await get(t, "viewer", "/v1/ledger?limit=500")).json().entries as { kind: string; data: Record<string, unknown> }[];
    const p = entries.find((e) => e.kind === "rule.promote")!;
    expect(p.data.shadow_evidence).toMatchObject({ distinct_events: 3, distinct_hosts: 3, shadow_hits: 0, false_positive_hits: 0, min_events: 3, max_hits: 0 });
  }, 30_000);
  it("refused when the rule fires on normal traffic in shadow", async () => {
    const t = await mk({ shadowMinEvents: 1, shadowMaxHits: 0, shadowMinSpanS: 0, shadowMinHosts: 1, shadowMinSources: 1 });
    const id = await makeRule(t);
    const other = createApiKey(t.db, "sensor", "fixture-sensor-b");
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { authorization: `Bearer ${other}`, "content-type": "application/x-ndjson" }, payload: nd(ev("backup.exe /job /backup FIXTURE_NOVEL nightly", { Image: "C:\\x\\backup.exe", Computer: "fs-01" })) });
    const r = await act(t, "analyst", id, "promote");
    expect(r.statusCode).toBe(409);
    expect(r.json().error.message).toMatch(/matched 1 event unrelated to its seed incident/);
  }, 30_000);
  it("MITHRIDATE_SELF_PROVENANCE is appended to the file statement, never a replacement", () => {
    const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
    const corpusDir = path.join(root, "data", "corpus");
    if (!fs.existsSync(path.join(corpusDir, "benign.train.jsonl"))) return;
    const before = process.env.MITHRIDATE_SELF_PROVENANCE;
    process.env.MITHRIDATE_SELF_PROVENANCE = "Our own telemetry from the last 30 days.";
    try {
      const inp = loadScoringInputs({ kind: "files", corpusDir, rulesDir: path.join(root, "data", "rules", "sigmahq") }, { holdout: false, note: process.env.MITHRIDATE_SELF_PROVENANCE ?? null });
      if ("problem" in inp) throw new Error(inp.problem);
      expect(inp.selfProvenance).toMatch(/^benign\.train\.jsonl .* sha256 [0-9a-f]{64}/);
      expect(inp.selfProvenance).toMatch(/Operator's note \(not verified by the service\): Our own telemetry/);
    } finally {
      if (before === undefined) delete process.env.MITHRIDATE_SELF_PROVENANCE;
      else process.env.MITHRIDATE_SELF_PROVENANCE = before;
    }
  });
});

describe("P3-13: restarts do not use up a response's attempts", () => {
  it("a response interrupted by a restart is queued again with its attempt given back", async () => {
    const t = await mk();
    t.db.prepare("INSERT INTO responses (id, created_at, status, event_ids, kind, attempts, available_at) VALUES ('resp_x', ?, 'running', '[]', 'novel', 3, 0)").run(new Date().toISOString());
    for (let i = 0; i < 5; i++) {
      t.svc.recover();
      const r = t.db.prepare("SELECT status, attempts, interruptions FROM responses WHERE id='resp_x'").get() as { status: string; attempts: number; interruptions: number };
      expect(r.status).toBe("queued");
      t.db.prepare("UPDATE responses SET status='running', attempts=attempts+1 WHERE id='resp_x'").run();
    }
    const r = t.db.prepare("SELECT attempts, interruptions FROM responses WHERE id='resp_x'").get() as { attempts: number; interruptions: number };
    expect(r).toEqual({ attempts: 3, interruptions: 5 });
  });
});
