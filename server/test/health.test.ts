/** Health: a silent sensor, rule errors, evaluation gaps, thresholds, alerts, roles. The clock is passed to `evaluate`, never faked globally. */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { openDb } from "../src/db.ts";
import { arrivalGaps, median, percentile, ruleState, sensorState, defaultThresholds } from "../src/features/health/logic.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const mk = async (over: Parameters<typeof makeFeatureApp>[1] = {}) => { const t = await makeFeatureApp(["health"], over); open.push(t); return t; };
const get = (t: T, url: string, role: "viewer" | "analyst" | "admin" = "viewer") => t.app.inject({ method: "GET", url, headers: t.h(role) });
const send = (t: T, method: "POST" | "PUT", url: string, role: "viewer" | "analyst" | "admin", body?: object) => t.app.inject({ method, url, headers: t.h(role), payload: body as never });
const ingest = (t: T, cmd: string) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: JSON.stringify({ UtcTime: new Date().toISOString().replace("T", " ").slice(0, 23), Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: cmd, Computer: "h1" }) });
const tick = async (t: T) => { await t.svc.idle(); await new Promise((r) => setTimeout(r, 30)); };
const health = (t: T) => ((t.features as unknown as { entries: Map<string, { api: { evaluate(n?: number): { opened: number; closed: number } } }> }).entries.get("health")!.api);
const bus = (t: T) => (t.features as unknown as { o: { bus: { emit(type: string, d: unknown): void } } }).o.bus;
const sensorRef = (t: T) => (t.db.prepare("SELECT ref FROM api_keys WHERE role='sensor' LIMIT 1").get() as { ref: string }).ref;
const ruleId = (t: T) => (t.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string }).id;
const alerts = async (t: T, q = "") => (await get(t, `/v1/health/alerts?${q}`)).json();

describe("state rules (pure)", () => {
  const th = defaultThresholds(300);
  it("median, percentile and arrival gaps", () => {
    expect(median([5, 1, 3])).toBe(3); expect(median([1, 2, 3, 4])).toBe(2.5); expect(median([])).toBeNull();
    expect(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 95)).toBe(10); expect(percentile([1, 2, 3, 4], 50)).toBe(2);
    expect(arrivalGaps(["2026-01-01T00:00:10.000Z", "2026-01-01T00:00:10.000Z", "2026-01-01T00:00:00.000Z"])).toEqual([10]);
  });
  it("sensor: healthy, late, silent by floor, silent by ten gaps, lag, rejects, failed, new", () => {
    const base = { nowMs: 1_000_000_000, createdMs: 0, lastSeenMs: 999_990_000, medianGapS: 10, lagP95S: 1, rejectPct: 0, failedStreak: 0 };
    expect(sensorState(base, th).state).toBe("healthy");
    expect(sensorState({ ...base, lastSeenMs: base.nowMs - 90_000 }, th).state).toBe("degraded");
    expect(sensorState({ ...base, lastSeenMs: base.nowMs - 601_000 }, th).state).toBe("silent");
    expect(sensorState({ ...base, medianGapS: 100, lastSeenMs: base.nowMs - 700_000 }, th).state).toBe("degraded"); // 10 x 100 s = 1000 s
    expect(sensorState({ ...base, medianGapS: 100, lastSeenMs: base.nowMs - 1_001_000 }, th).state).toBe("silent");
    expect(sensorState({ ...base, lagP95S: 301 }, th).state).toBe("degraded");
    expect(sensorState({ ...base, rejectPct: 6 }, th).state).toBe("degraded");
    expect(sensorState({ ...base, failedStreak: 3 }, th).state).toBe("failed");
    expect(sensorState({ ...base, lastSeenMs: null, createdMs: base.nowMs - 1000 }, th).state).toBe("new");
    expect(sensorState({ ...base, lastSeenMs: null, createdMs: base.nowMs - 700_000 }, th).state).toBe("silent");
  });
  it("rule: quarantined, gap, errors, healthy", () => {
    expect(ruleState({ quarantined: true, gapEvents: 0, errorsInWindow: 0 }, th).state).toBe("failed");
    expect(ruleState({ quarantined: false, gapEvents: 1, errorsInWindow: 0 }, th).kind).toBe("evaluation_gap");
    expect(ruleState({ quarantined: false, gapEvents: 0, errorsInWindow: 3 }, th).kind).toBe("rule_erroring");
    expect(ruleState({ quarantined: false, gapEvents: 0, errorsInWindow: 2 }, th).state).toBe("healthy");
  });
});

describe("silent sensor", () => {
  it("is healthy while events arrive, then silent past the floor: one alert, ledger entry, bus event; recovers and closes", async () => {
    const t = await mk();
    const seen: unknown[] = [];
    (t.features as unknown as { o: { bus: { on(t: string, h: (e: { data: unknown }) => void): void } } }).o.bus.on("health.degraded", (e) => seen.push(e.data));
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    const ref = sensorRef(t);
    let b = (await get(t, "/v1/health/sources")).json();
    const row = b.sources.find((s: { key_ref: string }) => s.key_ref === ref);
    expect(row.state).toBe("healthy");
    expect(row.events_1h).toBe(1);
    expect(row.last_seen_at).toBeTruthy();
    expect(health(t).evaluate()).toEqual({ opened: 0, closed: 0 });

    const later = Date.now() + 3_600_000;
    expect(health(t).evaluate(later)).toEqual({ opened: 1, closed: 0 });
    expect(health(t).evaluate(later + 60_000)).toEqual({ opened: 0, closed: 0 }); // one alert per episode
    const a = await alerts(t);
    expect(a.open).toBe(1);
    expect(a.alerts[0]).toMatchObject({ kind: "sensor_silent", subject: ref, status: "open" });
    const led = t.ledgerKinds(["health.degraded"]);
    expect(led).toHaveLength(1);
    expect(led[0]!.data).toMatchObject({ kind: "sensor_silent", subject: ref });
    await tick(t);
    expect(seen).toHaveLength(1);
    expect(t.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE kind='health.degraded'").get()).toMatchObject({ c: 0 }); // no webhook configured: nothing queued

    // The sensor speaks again: the alert closes.
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL two");
    await tick(t);
    expect(health(t).evaluate(Date.now())).toEqual({ opened: 0, closed: 1 });
    expect((await alerts(t)).open).toBe(0);
    expect(t.ledgerKinds(["health.recovered"])).toHaveLength(1);
    expect((await alerts(t, "status=closed")).alerts).toHaveLength(1);
  });

  it("queues the notification through the facade when a webhook is configured", async () => {
    const t = await mk({ webhookUrl: "http://127.0.0.1:9/hook", webhookSecret: "x".repeat(32) } as never);
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    health(t).evaluate(Date.now() + 3_600_000);
    expect((t.db.prepare("SELECT COUNT(*) c FROM webhook_outbox WHERE kind='health.degraded'").get() as { c: number }).c).toBe(1);
  });

  it("silent threshold is configurable: a longer floor keeps the sensor healthy", async () => {
    const t = await mk();
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    expect((await send(t, "PUT", "/v1/health/thresholds", "admin", { silent_after_s: 7200 })).statusCode).toBe(200);
    expect(health(t).evaluate(Date.now() + 3_600_000).opened).toBe(0);
    expect(health(t).evaluate(Date.now() + 7_300_000).opened).toBe(1);
  });

  it("counts rejects and parse errors from the bus and turns three rejected-only intervals into failed", async () => {
    const t = await mk();
    const ref = sensorRef(t);
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    health(t).evaluate(); // the accepted request above belongs to this interval, not to the rejected-only ones
    for (let i = 0; i < 3; i++) {
      bus(t).emit("ingest.rejected", { key_ref: ref, reason: i === 0 ? "Rejected. Unexpected token in JSON at line 2" : "Rejected. missing field Image", count: 2 });
      await tick(t);
      health(t).evaluate();
    }
    const s = (await get(t, `/v1/health/sources/${ref}`)).json();
    expect(s.source.rejects_24h).toBe(6);
    expect(s.source.parse_errors_24h).toBe(2);
    expect(s.source.state).toBe("failed");
    expect(s.source.who_acts).toBe("admin");
    expect(s.series).toHaveLength(24);
    expect(s.series.reduce((a: number, x: { rejected: number }) => a + x.rejected, 0)).toBe(6);
    expect((await alerts(t, "kind=sensor_failed")).alerts).toHaveLength(1);
    expect((await get(t, "/v1/health/sources/k_nope")).statusCode).toBe(404);
  });
});

describe("rule health", () => {
  it("a real erroring rule shows errors and a stopped one a timeout (the core's durable counters); erroring past the threshold opens an alert and recovers when the limit changes", async () => {
    const t = await mk({ eventBudgetMs: 400 });
    const seen: { rule_id: string; kind: string }[] = [];
    (t.features as unknown as { o: { bus: { on(t: string, h: (e: { data: unknown }) => void): void } } }).o.bus.on("rule_eval_error", (e) => seen.push(e.data as never));
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    const rid = ruleId(t);
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL two");
    await tick(t);
    let r = (await get(t, `/v1/health/rules/${rid}`)).json();
    expect(r.rule.evals_24h).toBe(1); // the core's counter: one event tested while the rule was live
    expect(r.rule.errors_24h).toBe(0);
    expect(r.rule.state).toBe("healthy");
    // The rule really throws on these events (the fixture engine's bred rule), twice; once a worker is stopped while it runs.
    await ingest(t, "cmd.exe /c FIXTURE_RULE_THROWS a");
    await ingest(t, "cmd.exe /c FIXTURE_RULE_THROWS b");
    await ingest(t, "cmd.exe /c FIXTURE_RULE_SLOW c");
    await tick(t);
    await new Promise((x) => setTimeout(x, 100));
    r = (await get(t, `/v1/health/rules/${rid}`)).json();
    expect(r.rule).toMatchObject({ errors_24h: 2, timeouts_24h: 1, evals_24h: 3, state: "degraded", who_acts: "detection engineer" });
    expect(seen.filter((x) => x.rule_id === rid && x.kind === "error").length).toBe(2);
    expect(seen.filter((x) => x.rule_id === rid && x.kind === "timeout").length).toBe(1);
    expect(t.db.prepare("SELECT SUM(evals) e, SUM(errors) er, SUM(timeouts) t FROM rule_eval_counters WHERE rule_id=?").get(rid)).toEqual({ e: 3, er: 2, t: 1 });
    expect(health(t).evaluate().opened).toBe(1);
    expect((await alerts(t, "kind=rule_erroring")).alerts[0]).toMatchObject({ subject: rid, status: "open" });
    expect(t.ledgerKinds(["health.degraded"])[0]!.data).toMatchObject({ kind: "rule_erroring", subject: rid });
    // A higher limit clears it.
    await send(t, "PUT", "/v1/health/thresholds", "admin", { rule_errors: 10 });
    expect(health(t).evaluate()).toEqual({ opened: 0, closed: 1 });
    const list = (await get(t, "/v1/health/rules?state=healthy")).json();
    expect(list.rules.some((x: { rule_id: string }) => x.rule_id === rid)).toBe(true);
    expect((await get(t, "/v1/health/rules/mth-nope")).statusCode).toBe(404);
  }, 30_000);

  it("a restart keeps every count: rejects, rule evaluations and errors, and gaps from events ingested while it was down", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mith-health-"));
    const file = path.join(dir, "h.db");
    const signingKey = randomBytes(32).toString("hex");
    try {
      const a = await makeFeatureApp(["health"], { dbPath: file, ledgerHeadFile: path.join(dir, "head.json") }, { db: openDb(file), signingKey });
      const first = await ingest(a, "cmd.exe /c FIXTURE_NOVEL one");
      expect(first.statusCode, first.body).toBe(202);
      await tick(a);
      const rid = ruleId(a);
      const ref = sensorRef(a);
      await ingest(a, "cmd.exe /c FIXTURE_RULE_THROWS a");
      await tick(a);
      const bus1 = (a.features as unknown as { o: { bus: { emit(type: string, d: unknown): void } } }).o.bus;
      for (let i = 0; i < 3; i++) { bus1.emit("ingest.rejected", { key_ref: ref, reason: "Rejected. missing field Image", count: 3 }); await tick(a); health(a).evaluate(); }
      const before = (await get(a, `/v1/health/rules/${rid}`)).json().rule;
      expect(before).toMatchObject({ evals_24h: 1, errors_24h: 1 });
      const rejBefore = (await get(a, "/v1/health/sources")).json().sources.find((s: { key_ref: string }) => s.key_ref === ref).rejects_24h;
      expect(rejBefore).toBe(9);
      // Pause the rule, ingest one event, and stop the service before the bus delivers it to the health feature.
      await a.app.inject({ method: "POST", url: `/v1/rules/${rid}/pause`, headers: a.h("analyst"), payload: { paused: true, reason: "restart test: a gap that the bus will not deliver" } });
      await ingest(a, "cmd.exe /c FIXTURE_BENIGN down");
      await a.app.close(); // the bus handler's setImmediate may or may not have run; either way the cursor catches up
      const b0 = await makeFeatureApp(["health"], { dbPath: file, ledgerHeadFile: path.join(dir, "head.json") }, { db: openDb(file), signingKey, keys: false });
      // The same keys as before the restart (they are in the database).
      const b = Object.assign(b0, { keys: a.keys, h: a.h });
      open.push(b);
      await tick(b);
      const after = (await get(b, `/v1/health/rules/${rid}`)).json();
      expect(after.rule).toMatchObject({ evals_24h: before.evals_24h, errors_24h: before.errors_24h });
      expect(after.gaps.reduce((n: number, g: { events: number }) => n + g.events, 0)).toBe(1);
      const row = (await get(b, "/v1/health/sources")).json().sources.find((s: { key_ref: string }) => s.key_ref === ref);
      expect(row.rejects_24h).toBe(rejBefore);
      expect(row.parse_errors_24h).toBe(0);
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }, 60_000);

  it("a restart keeps the failed-state streak: the interval after the restart is the third", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mith-health-"));
    const file = path.join(dir, "h.db");
    const signingKey = randomBytes(32).toString("hex");
    const cfg = { dbPath: file, ledgerHeadFile: path.join(dir, "head.json") };
    try {
      const a = await makeFeatureApp(["health"], cfg, { db: openDb(file), signingKey });
      const ref = sensorRef(a);
      await ingest(a, "cmd.exe /c FIXTURE_BENIGN one");
      await tick(a);
      health(a).evaluate(); // the accepted request belongs to this interval
      for (let i = 0; i < 2; i++) {
        (a.features as unknown as { o: { bus: { emit(type: string, d: unknown): void } } }).o.bus.emit("ingest.rejected", { key_ref: ref, reason: "Rejected. missing field Image", count: 2 });
        await tick(a);
        health(a).evaluate();
      }
      expect(a.db.prepare("SELECT n FROM health_streak WHERE key_ref=?").get(ref)).toEqual({ n: 2 });
      await a.app.close();
      const b0 = await makeFeatureApp(["health"], cfg, { db: openDb(file), signingKey, keys: false });
      const b = Object.assign(b0, { keys: a.keys, h: a.h });
      open.push(b);
      (b.features as unknown as { o: { bus: { emit(type: string, d: unknown): void } } }).o.bus.emit("ingest.rejected", { key_ref: ref, reason: "Rejected. missing field Image", count: 2 });
      await tick(b);
      health(b).evaluate();
      expect(b.db.prepare("SELECT n FROM health_streak WHERE key_ref=?").get(ref)).toEqual({ n: 3 });
      health(b).evaluate(); // an interval with no request at all ends the streak (the sensor is silent, not failing)
      expect(b.db.prepare("SELECT COUNT(*) c FROM health_streak WHERE key_ref=?").get(ref)).toEqual({ c: 0 });
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  }, 60_000);

  it("an evaluation gap is recorded while a live rule is paused and events arrive; it alerts, is bounded to the arriving seqs, and closes when evaluation resumes", async () => {
    const t = await mk();
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    const rid = ruleId(t);
    const hdr = t.h("analyst");
    const p = await t.app.inject({ method: "POST", url: `/v1/rules/${rid}/pause`, headers: hdr, payload: { paused: true, reason: "testing the gap detector" } });
    expect(p.statusCode, p.body).toBe(200);
    await ingest(t, "cmd.exe /c FIXTURE_BENIGN a");
    await ingest(t, "cmd.exe /c FIXTURE_BENIGN b");
    await tick(t);
    const maxSeq = (t.db.prepare("SELECT MAX(seq) m FROM events").get() as { m: number }).m;
    const d = (await get(t, `/v1/health/rules/${rid}`)).json();
    expect(d.rule.state).toBe("degraded");
    expect(d.rule.open_gaps).toBe(1);
    expect(d.gaps[0]).toMatchObject({ events: 2, to_seq: maxSeq, from_seq: maxSeq - 1, reason: "paused", closed: false });
    expect(health(t).evaluate().opened).toBe(1);
    expect((await alerts(t, "kind=evaluation_gap")).alerts).toHaveLength(1);
    // Re-run: a range outside the gap is refused; viewers cannot.
    expect((await send(t, "POST", `/v1/health/rules/${rid}/rerun-gap`, "analyst", { from_seq: 1, to_seq: maxSeq })).json().error.code).toBe("not_a_gap");
    expect((await send(t, "POST", `/v1/health/rules/${rid}/rerun-gap`, "viewer", { from_seq: maxSeq - 1, to_seq: maxSeq })).statusCode).toBe(403);
    expect((await send(t, "POST", `/v1/health/rules/${rid}/rerun-gap`, "analyst", { from_seq: 5, to_seq: 2 })).statusCode).toBe(400);
    // Resume: the next ingest is evaluated and the gap closes (the alert closes with it).
    await t.app.inject({ method: "POST", url: `/v1/rules/${rid}/pause`, headers: hdr, payload: { paused: false, reason: "resume after the test" } });
    await ingest(t, "cmd.exe /c FIXTURE_BENIGN c");
    await tick(t);
    expect((await get(t, `/v1/health/rules/${rid}`)).json().rule.open_gaps).toBe(0);
    expect(health(t).evaluate()).toEqual({ opened: 0, closed: 1 });
  });

  it("canary sensors silent: the sensors that fed a canary rule went quiet", async () => {
    const t = await mk();
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    const rid = ruleId(t);
    const at = new Date(Date.now() - 600_000).toISOString();
    t.db.prepare("UPDATE rules SET ring='canary', canary_at=? WHERE id=?").run(at, rid);
    expect(health(t).evaluate().opened).toBe(0);
    expect(health(t).evaluate(Date.now() + 600_000).opened).toBeGreaterThanOrEqual(1);
    expect((await alerts(t, "kind=canary_sensors_silent")).alerts[0]).toMatchObject({ subject: rid });
  });
});

describe("thresholds, acknowledgement and roles", () => {
  it("GET shows defaults; PUT validates, records the change in the ledger and refuses bad input", async () => {
    const t = await mk();
    const g = (await get(t, "/v1/health/thresholds")).json();
    expect(g.thresholds).toMatchObject({ silent_after_s: 600, lag_p95_s: 300, reject_pct: 5, rule_errors: 3, canary_silent_s: 300, failed_intervals: 3 });
    expect(g.limits.silent_after_s.min).toBe(30);
    const ok = await send(t, "PUT", "/v1/health/thresholds", "admin", { silent_after_s: 900, reject_pct: 10 });
    expect(ok.statusCode).toBe(200);
    expect(ok.json().thresholds).toMatchObject({ silent_after_s: 900, reject_pct: 10 });
    expect(ok.json().defaults.silent_after_s).toBe(600);
    expect(t.ledgerKinds(["health.thresholds_changed"])[0]!.data.changed).toEqual({ silent_after_s: { from: 600, to: 900 }, reject_pct: { from: 5, to: 10 } });
    for (const bad of [{ silent_after_s: 5 }, { reject_pct: 101 }, { bogus: 1 }, {}, { silent_after_s: 1.5 }, { silent_after_s: "9" }]) {
      expect((await send(t, "PUT", "/v1/health/thresholds", "admin", bad)).statusCode, JSON.stringify(bad)).toBe(400);
    }
    expect((await get(t, "/v1/health/thresholds")).json().thresholds.silent_after_s).toBe(900);
    const before = t.ledgerKinds(["health.thresholds_changed"]).length;
    await send(t, "PUT", "/v1/health/thresholds", "admin", { silent_after_s: 900 }); // no change: no entry
    expect(t.ledgerKinds(["health.thresholds_changed"]).length).toBe(before);
  });

  it("acknowledge: analyst only, once, ledgered; 404 for an unknown alert", async () => {
    const t = await mk();
    await ingest(t, "cmd.exe /c FIXTURE_NOVEL one");
    await tick(t);
    health(t).evaluate(Date.now() + 3_600_000);
    const id = (await alerts(t)).alerts[0].id as string;
    expect((await send(t, "POST", `/v1/health/alerts/${id}/ack`, "viewer")).statusCode).toBe(403);
    const ok = await send(t, "POST", `/v1/health/alerts/${id}/ack`, "analyst");
    expect(ok.statusCode, ok.body).toBe(200);
    expect(ok.json().acked_by).toBeTruthy();
    expect(t.ledgerKinds(["health.acked"])).toHaveLength(1);
    expect((await send(t, "POST", `/v1/health/alerts/${id}/ack`, "analyst")).statusCode).toBe(409);
    expect((await send(t, "POST", `/v1/health/alerts/hal_nope/ack`, "analyst")).statusCode).toBe(404);
  });

  it("role checks and authentication on every route", async () => {
    const t = await mk();
    for (const url of ["/v1/health/sources", "/v1/health/rules", "/v1/health/alerts", "/v1/health/thresholds"]) {
      expect((await t.app.inject({ method: "GET", url })).statusCode, url).toBe(401);
      expect((await t.app.inject({ method: "GET", url, headers: t.h("sensor") })).statusCode, url).toBe(403);
      expect((await get(t, url, "viewer")).statusCode, url).toBe(200);
    }
    expect((await send(t, "PUT", "/v1/health/thresholds", "viewer", { silent_after_s: 900 })).statusCode).toBe(403);
    expect((await send(t, "PUT", "/v1/health/thresholds", "analyst", { silent_after_s: 900 })).statusCode).toBe(403);
    expect((await get(t, "/v1/health/sources?state=bogus")).statusCode).toBe(400);
    expect((await get(t, "/v1/health/sources?cursor=!!")).statusCode).toBe(400);
  });
});
