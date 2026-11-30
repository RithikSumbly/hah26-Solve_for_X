/** Webhook deliveries: the first feature built through the seam (GET /v1/webhooks/deliveries, POST /v1/webhooks/test). */
import { afterEach, describe, expect, it } from "vitest";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
afterEach(async () => { while (open.length) await open.pop()!.app.close(); });
const SECRET = "whsec_test_secret_value_0123456789";
const hook = { webhookUrl: "http://receiver.test/hook", webhookSecret: SECRET };
const mk = async (over: Parameters<typeof makeFeatureApp>[1] = {}, opts: Parameters<typeof makeFeatureApp>[2] = {}) => { const t = await makeFeatureApp(["webhooks"], over, opts); open.push(t); return t; };
const list = (t: T, q = "", role: "viewer" | "analyst" | "sensor" = "viewer") => t.app.inject({ method: "GET", url: `/v1/webhooks/deliveries${q}`, headers: t.h(role) });
const test = (t: T, headers: Record<string, string>, body: object = {}) => t.app.inject({ method: "POST", url: "/v1/webhooks/test", headers: { ...headers, "content-type": "application/json" }, payload: JSON.stringify(body) });

describe("GET /v1/webhooks/deliveries", () => {
  it("lists nothing when nothing was queued, and says whether a webhook is configured", async () => {
    const off = await mk();
    expect((await list(off)).json()).toEqual({ deliveries: [], enabled: false, next_cursor: null });
    const on = await mk(hook);
    expect((await list(on)).json().enabled).toBe(true);
  });

  it("needs a key of viewer or above; a sensor key and no key are refused", async () => {
    const t = await mk(hook);
    expect((await list(t, "", "sensor")).statusCode).toBe(403);
    expect((await t.app.inject({ method: "GET", url: "/v1/webhooks/deliveries" })).statusCode).toBe(401);
  });

  it("shows id, kind, created_at, attempts, state, last_status and next_attempt_at, and never a body, the address or the secret", async () => {
    const calls: { url: string; headers: Headers; body: string }[] = [];
    const t = await mk(hook, { fetchImpl: (async (url: string, init: RequestInit) => { calls.push({ url, headers: new Headers(init.headers), body: String(init.body) }); return new Response("ok", { status: 200 }); }) as typeof fetch });
    // A real core notification: a novel event opens a response, which queues rule.created and more.
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/json" }, payload: JSON.stringify({ UtcTime: "2026-01-01 00:00:00.000", Image: "C:\\Windows\\System32\\cmd.exe", CommandLine: "cmd.exe /c FIXTURE_NOVEL one", Computer: "fixture-host" }) });
    await t.svc.idle();
    await t.svc.webhooks.idle();
    const r = await list(t);
    const body = r.json();
    expect(body.deliveries.length).toBeGreaterThan(0);
    for (const d of body.deliveries) {
      expect(Object.keys(d).sort()).toEqual(["attempts", "created_at", "id", "kind", "last_status", "next_attempt_at", "state"]);
      expect(d.state).toBe("delivered");
      expect(d.last_status).toBe(200);
      expect(d.attempts).toBe(1);
      expect(d.next_attempt_at).toBeNull();
    }
    expect(r.body).not.toContain(SECRET);
    expect(r.body).not.toContain("receiver.test");
    expect(r.body).not.toContain("FIXTURE_NOVEL");
    expect(calls.length).toBeGreaterThan(0);
  });

  it("pages newest first with an opaque cursor, filters by state, and refuses a cursor it did not issue", async () => {
    const t = await mk(hook, { fetchImpl: (async () => new Response("no", { status: 400 })) as typeof fetch });
    for (let i = 0; i < 4; i++) expect((await test(t, t.h("analyst"))).statusCode).toBe(202);
    await t.svc.webhooks.idle();
    const total = (t.db.prepare("SELECT COUNT(*) c FROM webhook_outbox").get() as { c: number }).c;
    expect(total).toBeGreaterThanOrEqual(4);
    const first = (await list(t, "?limit=3")).json();
    expect(first.deliveries).toHaveLength(3);
    expect(first.next_cursor).toBeTruthy();
    const rest: { id: string; created_at: string }[] = [];
    let cursor: string | null = first.next_cursor;
    while (cursor) {
      const page = (await list(t, `?limit=3&cursor=${cursor}`)).json();
      rest.push(...page.deliveries);
      cursor = page.next_cursor;
    }
    const all = [...first.deliveries, ...rest] as { id: string; created_at: string }[];
    expect(all).toHaveLength(total);
    expect(new Set(all.map((d) => d.id)).size).toBe(total);
    const created = all.map((d) => d.created_at);
    expect([...created].sort().reverse()).toEqual(created);
    expect((await list(t, "?state=failed")).json().deliveries).toHaveLength(total);
    expect((await list(t, "?state=delivered")).json().deliveries).toHaveLength(0);
    expect((await list(t, "?cursor=abc")).statusCode).toBe(400);
    expect((await list(t, "?state=nope")).statusCode).toBe(400);
    expect((await list(t, "?limit=500")).statusCode).toBe(400);
  });

  it("shows a delivery the receiver keeps failing as pending with its attempts, last status and next attempt", async () => {
    const t = await mk({ ...hook, webhookBackoffBaseMs: 60_000, webhookMaxAttempts: 5 }, { fetchImpl: (async () => new Response("down", { status: 503 })) as typeof fetch });
    const sent = await test(t, t.h("analyst"));
    const id = sent.json().delivery_id;
    const until = Date.now() + 3000;
    let d: { state: string; attempts: number; last_status: number | null; next_attempt_at: string | null } | undefined;
    while (Date.now() < until) {
      d = (await list(t)).json().deliveries.find((x: { id: string }) => x.id === id);
      if (d && d.attempts >= 1) break;
      await new Promise((r) => setTimeout(r, 25));
    }
    expect(d).toMatchObject({ state: "pending", attempts: 1, last_status: 503 });
    expect(Date.parse(d!.next_attempt_at!)).toBeGreaterThan(Date.now());
  });
});

describe("POST /v1/webhooks/test", () => {
  it("is an analyst action: queues one signed test delivery, returns 202, and records who sent it in the ledger", async () => {
    const calls: { headers: Headers; body: string }[] = [];
    const t = await mk(hook, { fetchImpl: (async (_u: string, init: RequestInit) => { calls.push({ headers: new Headers(init.headers), body: String(init.body) }); return new Response("ok"); }) as typeof fetch });
    const alice = t.asPerson("alice", "analyst");
    const r = await test(t, alice, { reason: "Checking the new receiver" });
    expect(r.statusCode).toBe(202);
    expect(r.json()).toEqual({ delivery_id: expect.any(String), state: "pending" });
    await t.svc.webhooks.idle();
    // The core's own checkpoint notifications may be in the same outbox: pick the test delivery.
    const mine = calls.filter((c) => (JSON.parse(c.body) as { kind: string }).kind === "webhooks.test");
    expect(mine).toHaveLength(1);
    calls.splice(0, calls.length, ...mine);
    const b = JSON.parse(calls[0]!.body) as { id: string; kind: string; data: Record<string, unknown> };
    expect(b).toMatchObject({ id: r.json().delivery_id, kind: "webhooks.test" });
    expect(b.data).toMatchObject({ requested_by: "alice", reason: "Checking the new receiver" });
    expect(calls[0]!.body).not.toContain(SECRET);
    const ts = calls[0]!.headers.get("x-mithridate-timestamp")!;
    expect(calls[0]!.headers.get("x-mithridate-signature")).toBe((await import("../src/webhook.ts")).Webhooks.sign(SECRET, ts, calls[0]!.body));
    const e = t.ledgerKinds(["webhooks.test_sent"]);
    expect(e).toHaveLength(1);
    expect(e[0]!.data).toMatchObject({ target: r.json().delivery_id, person: "alice", actor: "analyst:alice", credential: "key", reason: "Checking the new receiver", tenant: "default" });
    expect((await list(t)).json().deliveries.find((d: { id: string }) => d.id === r.json().delivery_id)).toMatchObject({ kind: "webhooks.test", state: "delivered", last_status: 200 });
    expect((await t.app.inject({ method: "GET", url: "/v1/ledger/verify", headers: t.h("viewer") })).json().ok).toBe(true);
  });

  it("a viewer or sensor key is refused and nothing is queued or recorded", async () => {
    const t = await mk(hook, { fetchImpl: (async () => new Response("ok")) as typeof fetch });
    expect((await test(t, t.h("viewer"))).statusCode).toBe(403);
    expect((await test(t, t.h("sensor"))).statusCode).toBe(403);
    expect((await t.app.inject({ method: "POST", url: "/v1/webhooks/test", payload: "{}", headers: { "content-type": "application/json" } })).statusCode).toBe(401);
    expect(t.ledgerKinds(["webhooks.test_sent"])).toHaveLength(0);
    expect((await list(t)).json().deliveries.filter((d: { kind: string }) => d.kind === "webhooks.test")).toHaveLength(0);
  });

  it("an approver or admin can send it too (analyst and above)", async () => {
    const t = await mk(hook, { fetchImpl: (async () => new Response("ok")) as typeof fetch });
    expect((await test(t, t.h("approver"))).statusCode).toBe(202);
    expect((await test(t, t.h("admin"))).statusCode).toBe(202);
  });

  it("without a configured webhook it says so (409) and records nothing", async () => {
    const t = await mk();
    const r = await test(t, t.h("analyst"));
    expect(r.statusCode).toBe(409);
    expect(r.json().error).toMatchObject({ code: "webhook_not_configured" });
    expect(r.json().error.message).toMatch(/MITHRIDATE_WEBHOOK_URL/);
    expect(t.ledgerKinds(["webhooks.test_sent"])).toHaveLength(0);
  });

  it("is limited to five a minute; the sixth is a 429 with Retry-After", async () => {
    const t = await mk(hook, { fetchImpl: (async () => new Response("ok")) as typeof fetch });
    for (let i = 0; i < 5; i++) expect((await test(t, t.h("analyst"))).statusCode).toBe(202);
    const r = await test(t, t.h("analyst"));
    expect(r.statusCode).toBe(429);
    expect(r.headers["retry-after"]).toBe("30");
    expect(t.ledgerKinds(["webhooks.test_sent"])).toHaveLength(5);
  });

  it("rejects an unknown body field and an over-long reason", async () => {
    const t = await mk(hook, { fetchImpl: (async () => new Response("ok")) as typeof fetch });
    expect((await test(t, t.h("analyst"), { nope: 1 })).statusCode).toBe(400);
    expect((await test(t, t.h("analyst"), { reason: "x".repeat(201) })).statusCode).toBe(400);
  });
});
