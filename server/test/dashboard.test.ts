import { afterEach, describe, expect, it } from "vitest";
import { createApiKey, revokeKey } from "../src/auth.ts";
import { percentile } from "../src/dashboard.ts";
import { FIXTURE_BENIGN_EVENT, FIXTURE_KNOWN_EVENT, FIXTURE_NOVEL_EVENT, makeApp, nd } from "./helpers.ts";

type T = Awaited<ReturnType<typeof makeApp>>;
type Role = "sensor" | "viewer" | "analyst" | "approver" | "admin";
const open: T[] = [];
const mk = async (...a: Parameters<typeof makeApp>) => { const t = await makeApp(...a); open.push(t); return t; };
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });

const get = (t: T, role: Role, url: string) => t.app.inject({ method: "GET", url, headers: t.h(role) });
const ingest = (t: T, body: string) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: body });

/** Nothing secret in a response: no token, no secret half, no key id, no hash or salt. */
function expectNoKeyMaterial(t: T, body: string): void {
  for (const k of Object.values(t.keys)) {
    const [, id, secret] = /^mth_([0-9a-f]{10})_(.+)$/.exec(k)!;
    expect(body).not.toContain(secret!);
    expect(body).not.toContain(id!);
  }
  for (const r of t.db.prepare("SELECT hash, salt FROM api_keys").all() as { hash: string; salt: string }[]) {
    expect(body).not.toContain(r.hash.replace(/^h2\$/, ""));
    expect(body).not.toContain(r.salt);
  }
  expect(body).not.toMatch(/"(hash|salt|secret|token|key_id)"/);
}

describe("percentile", () => {
  it("is nearest rank and null when empty", () => {
    expect(percentile([], 50)).toBeNull();
    expect(percentile([5], 90)).toBe(5);
    expect(percentile([1, 2, 3, 4], 50)).toBe(2);
    expect(percentile([1, 2, 3, 4, 5, 6, 7, 8, 9, 10], 90)).toBe(9);
  });
});

describe("GET /v1/stats/summary", () => {
  it("needs viewer or above (sensor and no key refused)", async () => {
    const t = await mk();
    expect((await t.app.inject({ method: "GET", url: "/v1/stats/summary" })).statusCode).toBe(401);
    expect((await get(t, "sensor", "/v1/stats/summary")).statusCode).toBe(403);
    for (const r of ["viewer", "analyst", "approver", "admin"] as Role[]) expect((await get(t, r, "/v1/stats/summary")).statusCode).toBe(200);
  });

  it("is zero on an empty deployment", async () => {
    const t = await mk();
    const j = (await get(t, "viewer", "/v1/stats/summary")).json();
    expect(j.events).toEqual({ total: 0, by_disposition: {} });
    expect(j.responses.total).toBe(0);
    expect(j.rules).toMatchObject({ total: 0, live: 0, by_ring: {} });
    expect(j.approvals.pending).toBe(0);
    expect(j.incident_to_shadow_s).toMatchObject({ median: null, p90: null, n: 0 });
    expect(j.ledger.chain.ok).toBe(true);
  });

  it("counts match the database after real traffic", async () => {
    const t = await mk();
    expect((await ingest(t, nd(FIXTURE_BENIGN_EVENT, FIXTURE_NOVEL_EVENT, FIXTURE_KNOWN_EVENT))).statusCode).toBe(202);
    await t.svc.idle();
    const res = await get(t, "viewer", "/v1/stats/summary");
    expect(res.statusCode).toBe(200);
    const j = res.json();
    const c = (sql: string) => (t.db.prepare(sql).get() as { c: number }).c;
    expect(j.events.total).toBe(c("SELECT COUNT(*) c FROM events"));
    expect(j.events.by_disposition).toMatchObject({ self: 1, novel: 1, known: 1 });
    expect(j.responses.total).toBe(c("SELECT COUNT(*) c FROM responses"));
    expect(j.responses.by_status.complete).toBe(c("SELECT COUNT(*) c FROM responses WHERE status='complete'"));
    expect(j.rules.by_ring).toEqual({ shadow: 1 });
    expect(j.held.rules).toBe(c("SELECT COUNT(*) c FROM rules WHERE retired=0 AND integrity<>'ok'"));
    expect(j.findings.total).toBe(c("SELECT COUNT(*) c FROM findings"));
    expect(j.ledger.entries).toBe(t.svc.ledger!.size);
    expect(j.ledger.entries).toBeGreaterThan(0);
    expect(j.incident_to_shadow_s.n).toBe(1);
    const row = t.db.prepare("SELECT r.created_at a, s.created_at b FROM rules r JOIN responses s ON s.id=r.response_id").get() as { a: string; b: string };
    const want = (Date.parse(row.a) - Date.parse(row.b)) / 1000;
    expect(j.incident_to_shadow_s.median).toBeCloseTo(want, 3);
    expect(j.incident_to_shadow_s.p90).toBeCloseTo(want, 3);
    expectNoKeyMaterial(t, res.body);
  });

  it("counts pending approvals only while issued and unexpired", async () => {
    const t = await mk();
    const ins = t.db.prepare("INSERT INTO approvals (nonce, rule_id, rule_sha256, certificate_sha256, approver, approver_ref, ticket, reason, issued_at, expires_at, status, token) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
    const later = new Date(Date.now() + 600_000).toISOString();
    const past = new Date(Date.now() - 1000).toISOString();
    ins.run("n1", "r", "x", "y", "a", "k_1", "T-1", "why", past, later, "issued", "{}");
    ins.run("n2", "r", "x", "y", "a", "k_1", "T-1", "why", past, past, "issued", "{}");
    ins.run("n3", "r", "x", "y", "a", "k_1", "T-1", "why", past, later, "used", "{}");
    const j = (await get(t, "viewer", "/v1/stats/summary")).json();
    expect(j.approvals.pending).toBe(1);
  });
});

describe("GET /v1/people", () => {
  it("needs viewer or above", async () => {
    const t = await mk();
    expect((await get(t, "sensor", "/v1/people")).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/people" })).statusCode).toBe(401);
    expect((await get(t, "viewer", "/v1/people")).statusCode).toBe(200);
  });

  it("lists persons with role, key counts, created and last-used, without key material", async () => {
    const t = await mk();
    // carol: one revoked key, then an approver key. Sensor keys are not people.
    createApiKey(t.db, "analyst", "carol-old", { person: "Carol" });
    revokeKey(t.db, "carol-old");
    createApiKey(t.db, "approver", "carol", { person: "carol" });
    await get(t, "viewer", "/v1/status");
    const res = await get(t, "admin", "/v1/people");
    const j = res.json();
    expect(j.total).toBe(5); // four fixture people (viewer, analyst, approver, admin) plus carol
    expect(j.people.map((p: { person: string }) => p.person)).not.toContain("fixture-sensor");
    const carol = j.people.find((p: { person: string }) => p.person === "carol");
    expect(carol).toMatchObject({ role: "approver", active: true, key_count: 2, active_key_count: 1, last_used_at: null });
    expect(carol.active_key.label).toBe("carol");
    expect(carol.active_key.ref).toMatch(/^k_[0-9a-f]{12}$/);
    const viewer = j.people.find((p: { person: string }) => p.person === "fixture-viewer");
    expect(viewer.last_used_at).toMatch(/^\d{4}-/);
    expect(j.by_role).toMatchObject({ viewer: 1, analyst: 1, approver: 2, admin: 1 });
    expectNoKeyMaterial(t, res.body);
  });

  it("records last use at most once a minute per key", async () => {
    const t = await mk();
    await get(t, "viewer", "/v1/status");
    const first = (t.db.prepare("SELECT last_used_at t FROM api_keys WHERE label='fixture-viewer'").get() as { t: string }).t;
    await new Promise((r) => setTimeout(r, 15));
    await get(t, "viewer", "/v1/status");
    const second = (t.db.prepare("SELECT last_used_at t FROM api_keys WHERE label='fixture-viewer'").get() as { t: string }).t;
    expect(first).toBeTruthy();
    expect(second).toBe(first);
  });
});

describe("GET /v1/sensors", () => {
  it("needs viewer or above", async () => {
    const t = await mk();
    expect((await get(t, "sensor", "/v1/sensors")).statusCode).toBe(403);
    expect((await get(t, "viewer", "/v1/sensors")).statusCode).toBe(200);
  });

  it("lists sensor keys with events ingested, hosts seen and last seen, without key material", async () => {
    const t = await mk();
    createApiKey(t.db, "sensor", "idle-forwarder");
    const a = { ...FIXTURE_BENIGN_EVENT, Computer: "WS-01.corp.example" };
    const b = { ...FIXTURE_BENIGN_EVENT, Computer: "ws-02", CommandLine: "notepad.exe two.txt" };
    expect((await ingest(t, nd(a, b, { ...a, CommandLine: "notepad.exe three.txt" }))).statusCode).toBe(202);
    await t.svc.idle();
    const res = await get(t, "viewer", "/v1/sensors");
    const j = res.json();
    expect(j.total).toBe(2);
    const s = j.sensors.find((x: { label: string }) => x.label === "fixture-sensor");
    expect(s.events_ingested).toBe((t.db.prepare("SELECT COUNT(*) c FROM events").get() as { c: number }).c);
    expect(s.events_ingested).toBe(3);
    expect(s.hosts_seen).toBe(2);
    expect(s.hosts).toEqual([
      expect.objectContaining({ host: "ws-01.corp.example", events: 2 }),
      expect.objectContaining({ host: "ws-02", events: 1 }),
    ]);
    expect(s.last_seen_at).toMatch(/^\d{4}-/);
    expect(s.last_used_at).toMatch(/^\d{4}-/);
    expect(s.ref).toMatch(/^k_/);
    const idle = j.sensors.find((x: { label: string }) => x.label === "idle-forwarder");
    expect(idle).toMatchObject({ events_ingested: 0, hosts_seen: 0, last_seen_at: null, last_used_at: null, active: true });
    expectNoKeyMaterial(t, res.body);
  });
});

describe("GET /v1/stats/timeseries", () => {
  it("needs viewer or above and validates the bucket", async () => {
    const t = await mk();
    expect((await get(t, "sensor", "/v1/stats/timeseries")).statusCode).toBe(403);
    expect((await get(t, "viewer", "/v1/stats/timeseries?bucket=day")).statusCode).toBe(400);
    expect((await get(t, "viewer", "/v1/stats/timeseries?bucket=hour&buckets=721")).statusCode).toBe(400);
    expect((await get(t, "viewer", "/v1/stats/timeseries?bucket=minute&buckets=1441")).statusCode).toBe(400);
  });

  it("buckets events by disposition with zero-filled buckets ending now", async () => {
    const t = await mk();
    expect((await ingest(t, nd(FIXTURE_BENIGN_EVENT, FIXTURE_NOVEL_EVENT, FIXTURE_KNOWN_EVENT))).statusCode).toBe(202);
    await t.svc.idle();
    // An old event outside the window must not count.
    t.db.prepare("UPDATE events SET received_at='2020-01-01T00:00:00.000Z' WHERE disposition='self'").run();
    const m = (await get(t, "viewer", "/v1/stats/timeseries?bucket=minute&buckets=5")).json();
    expect(m.bucket).toBe("minute");
    expect(m.buckets).toHaveLength(5);
    expect(m.buckets.every((b: { start: string }) => b.start.endsWith(":00.000Z"))).toBe(true);
    expect(Date.parse(m.to) - Date.parse(m.from)).toBe(5 * 60_000);
    expect(m.totals.by_disposition).toEqual({ novel: 1, known: 1 });
    expect(m.totals.total).toBe(m.buckets.reduce((a: number, b: { total: number }) => a + b.total, 0));
    const h = (await get(t, "viewer", "/v1/stats/timeseries?bucket=hour")).json();
    expect(h.buckets).toHaveLength(24);
    expect(h.totals.by_disposition).toEqual({ novel: 1, known: 1 });
    expect(h.buckets[0].total).toBe(0); // the oldest of 24 hourly buckets is empty
    const all = (await get(t, "viewer", "/v1/stats/timeseries?bucket=hour&buckets=720")).json();
    expect(all.totals.total).toBe(2);
  });
});

describe("GET /v1/settings", () => {
  it("needs viewer or above; shows the effective configuration without secrets", async () => {
    const t = await mk({ webhookUrl: "http://127.0.0.1:9/hook?token=abc123", webhookSecret: "whsec-should-not-leak", canaryHosts: ["dc-01", "dc-02"], canaryDwellS: 120, shadowMinEvents: 42 });
    expect((await get(t, "sensor", "/v1/settings")).statusCode).toBe(403);
    const res = await get(t, "viewer", "/v1/settings");
    expect(res.statusCode).toBe(200);
    const j = res.json();
    expect(j.canary).toMatchObject({ dwell_s: 120, hosts_count: 2 });
    expect(j.canary.hosts).toBeUndefined();
    expect(j.shadow_evidence).toMatchObject({ enabled: true, min_events: 42, max_false_positive_hits: t.cfg.shadowMaxHits, min_span_s: t.cfg.shadowMinSpanS, min_hosts: t.cfg.shadowMinHosts });
    expect(j.budgets).toMatchObject({ event_ms: t.cfg.eventBudgetMs, request_ms: t.cfg.requestBudgetMs, response_ms: t.cfg.responseBudgetMs });
    expect(j.approvals.ttl_s).toBe(t.cfg.approvalTtlS);
    expect(j.webhook.enabled).toBe(true);
    for (const leak of ["abc123", "whsec-should-not-leak", "127.0.0.1:9", "signing.key", t.signingKey, ":memory:"]) expect(res.body).not.toContain(leak);
    expectNoKeyMaterial(t, res.body);
    const admin = (await get(t, "admin", "/v1/settings")).json();
    expect(admin.canary.hosts).toEqual(["dc-01", "dc-02"]);
  });
});
