/**
 * The public sandbox (MITHRIDATE_SANDBOX=1): demo mode allowed on a public bind and in production, only together; a banner on every page;
 * no outbound network; tight limits that key on the real client address behind one proxy; EVTX answers plainly; a ledger entry at start.
 * Without the sandbox flag the demo-mode refusal is the one the identity tests already pin.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { loadConfig, SANDBOX_LIMITS } from "../src/config.ts";
import { sandboxBannerText } from "../src/console-static.ts";
import { makeFeatureApp } from "./features-helpers.ts";

type T = Awaited<ReturnType<typeof makeFeatureApp>>;
const open: T[] = [];
const dirs: string[] = [];
afterEach(async () => {
  while (open.length) await open.pop()!.app.close();
  while (dirs.length) fs.rmSync(dirs.pop()!, { recursive: true, force: true });
});
const ORIGIN = "https://sandbox.example.test";
const PEOPLE = "alice@soc.example:analyst,bob@soc.example:approver,carol@soc.example:approver,dana@soc.example:admin";
const demo = { MITHRIDATE_F_IDENTITY_DEMO: "1", MITHRIDATE_F_IDENTITY_DEMO_PEOPLE: PEOPLE };
const sandbox = { ...demo, MITHRIDATE_SANDBOX: "1" };
async function withEnv<R>(env: Record<string, string>, fn: () => Promise<R>): Promise<R> {
  const before = Object.fromEntries(Object.keys(env).map((k) => [k, process.env[k]]));
  Object.assign(process.env, env);
  try { return await fn(); } finally { for (const [k, v] of Object.entries(before)) { if (v === undefined) delete process.env[k]; else process.env[k] = v; } }
}
const mk = async (names: string[] | null, over: Record<string, unknown> = {}) => {
  const t = await makeFeatureApp(names, { host: "0.0.0.0", port: 7860, rpId: "sandbox.example.test", rpOrigin: ORIGIN, ...over });
  open.push(t);
  return t;
};
const identityState = async (t: T) => (await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") })).json().features.find((x: { name: string }) => x.name === "identity");

describe("sandbox mode: the guard", () => {
  it("allows demo mode on a public bind in production, and the switch works", async () => {
    await withEnv({ ...sandbox, NODE_ENV: "production", MITHRIDATE_REQUIRE_SIGNING_KEY: "0" }, async () => {
      const t = await mk(["identity"]);
      expect((await identityState(t)).state).toBe("active");
      const cfg = (await t.app.inject({ method: "GET", url: "/v1/auth/config" })).json();
      expect(cfg).toMatchObject({ demo: true, https: true, rp_id: "sandbox.example.test" });
      const r = await t.app.inject({ method: "POST", url: "/v1/auth/demo", headers: { "content-type": "application/json", origin: ORIGIN }, payload: JSON.stringify({ person: "bob@soc.example" }) });
      expect(r.statusCode, r.body).toBe(200);
      expect(r.json()).toMatchObject({ person: "bob@soc.example", demo: true });
    });
  });

  it("refuses sandbox mode without demo mode: the config does not load, and the identity feature would not start", async () => {
    await withEnv({ MITHRIDATE_SANDBOX: "1" }, async () => {
      expect(() => loadConfig()).toThrow(/without MITHRIDATE_F_IDENTITY_DEMO/);
    });
    // a configuration built around that check still leaves the identity feature held
    const t = await mk(["identity"], { sandbox: true });
    const f = await identityState(t);
    expect(f.state).toBe("held");
    expect(f.reason).toMatch(/sandbox is refused without demo mode/);
  });

  it("refuses demo mode on a public bind, and in production, without the sandbox flag", async () => {
    await withEnv(demo, async () => {
      const t = await mk(["identity"]);
      const f = await identityState(t);
      expect(f.state).toBe("held");
      expect(f.reason).toMatch(/Demo mode is refused/);
      expect((await t.app.inject({ method: "POST", url: "/v1/auth/demo", headers: { "content-type": "application/json" }, payload: JSON.stringify({ person: "alice@soc.example" }) })).statusCode).toBe(503);
    });
    await withEnv({ ...demo, NODE_ENV: "production" }, async () => {
      const t = await mk(["identity"], { host: "127.0.0.1" });
      expect((await identityState(t)).state).toBe("held");
    });
  });

  it("refuses the sandbox with platform mode, with a webhook address, or without a public origin", async () => {
    await withEnv(sandbox, async () => {
      expect(() => loadConfig({ tenantsDir: "/tmp/x" })).toThrow(/platform mode/);
      expect(() => loadConfig({ webhookUrl: "https://hooks.example.test/x", webhookSecret: "s" })).toThrow(/no outbound/);
      expect(() => loadConfig({ sandboxResetHours: 0 })).toThrow(/at least 1/);
      const t = await mk(["identity"], { rpId: null, rpOrigin: null });
      const f = await identityState(t);
      expect(f.state).toBe("held");
      expect(f.reason).toMatch(/MITHRIDATE_RP_ORIGIN/);
    });
  });

  it("sets tighter defaults for the sandbox only, and each can still be set", async () => {
    await withEnv(sandbox, async () => {
      const c = loadConfig();
      expect(c).toMatchObject({ sandbox: true, sandboxResetHours: 2, bodyLimit: SANDBOX_LIMITS.bodyLimit, maxEventsPerRequest: 500, rateLimitPerMinute: 600, publicRateLimitPerMinute: 600, addressRateLimitPerMinute: 6000, uploadMaxBytes: 5 * 1_048_576 });
      await withEnv({ MITHRIDATE_RATE_LIMIT: "30", MITHRIDATE_SANDBOX_RESET_HOURS: "3" }, async () => expect(loadConfig()).toMatchObject({ rateLimitPerMinute: 30, sandboxResetHours: 3 }));
    });
    const plain = loadConfig();
    expect(plain).toMatchObject({ sandbox: false, bodyLimit: 1_048_576, rateLimitPerMinute: 600, addressRateLimitPerMinute: 0, uploadMaxBytes: null });
  });

  it("MITHRIDATE_TRUST_PROXY=1 means one trusted hop; an address list is still a list", async () => {
    await withEnv({ MITHRIDATE_TRUST_PROXY: "1" }, async () => expect(loadConfig()).toMatchObject({ trustProxyHops: 1, trustProxy: [] }));
    await withEnv({ MITHRIDATE_TRUST_PROXY: "10.0.0.1,10.0.0.2" }, async () => expect(loadConfig()).toMatchObject({ trustProxyHops: 0, trustProxy: ["10.0.0.1", "10.0.0.2"] }));
    expect(loadConfig()).toMatchObject({ trustProxyHops: 0, trustProxy: [] });
  });
});

describe("sandbox mode: behaviour", () => {
  it("records service.sandbox_started in the ledger, as a security entry, with the reset period", async () => {
    await withEnv({ ...sandbox, MITHRIDATE_SANDBOX_RESET_HOURS: "3" }, async () => {
      const t = await mk(["identity"]);
      const e = t.ledgerKinds(["service.sandbox_started"]);
      expect(e).toHaveLength(1);
      expect(e[0]!.data).toMatchObject({ reset_hours: 3, outbound_network: false, body_limit: SANDBOX_LIMITS.bodyLimit });
      const kinds = fs.readFileSync(path.join(import.meta.dirname, "..", "ledger-kinds.txt"), "utf8");
      expect(kinds).toMatch(/^service\.sandbox_started\tcore\tsecurity$/m);
    });
    const t = await mk(["identity"], { host: "127.0.0.1" });
    expect(t.ledgerKinds(["service.sandbox_started"])).toHaveLength(0);
  });

  it("refuses a webhook test delivery with a clear reason, and never queues one", async () => {
    await withEnv(sandbox, async () => {
      const t = await mk(["identity", "webhooks"]);
      const r = await t.app.inject({ method: "POST", url: "/v1/webhooks/test", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: "{}" });
      expect(r.statusCode).toBe(403);
      expect(r.json().error).toMatchObject({ code: "sandbox_no_outbound" });
      expect(r.json().error.message).toMatch(/no outbound network/);
      expect((t.db.prepare("SELECT COUNT(*) c FROM webhook_outbox").get() as { c: number }).c).toBe(0);
    });
  });

  it("shows the banner on every page the service serves, with the reset time computed from the start", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sandbox-console-"));
    dirs.push(dir);
    fs.writeFileSync(path.join(dir, "index.html"), "<!doctype html><html><head><title>c</title></head><body class=\"x\"><main>console</main></body></html>");
    fs.writeFileSync(path.join(dir, "docs.html"), "<!doctype html><html><body><div>docs</div></body></html>");
    fs.writeFileSync(path.join(dir, "app.js"), "console.log(1)");
    const startedAt = Date.parse("2026-12-01T10:07:00Z");
    await withEnv(sandbox, async () => {
      const t = await mk(["identity"], { consoleDir: dir, sandboxStartedAt: startedAt, sandboxResetHours: 2 });
      for (const url of ["/", "/index.html", "/docs.html"]) {
        const r = await t.app.inject({ method: "GET", url });
        expect(r.statusCode).toBe(200);
        expect(r.body).toContain('id="sandbox-banner"');
        expect(r.body).toContain("Public sandbox: try anything as any of the demo people. It starts fresh every 2 hours (next at 12:07 UTC). Please use made-up data.");
        expect(r.body.indexOf("sandbox-banner")).toBeLessThan(r.body.indexOf("console") === -1 ? 1e9 : r.body.indexOf("<main>") === -1 ? 1e9 : r.body.indexOf("<main>"));
      }
      expect((await t.app.inject({ method: "GET", url: "/app.js" })).body).not.toContain("sandbox");
    });
    // outside the sandbox nothing is added
    const t = await mk(["identity"], { host: "127.0.0.1", consoleDir: dir });
    expect((await t.app.inject({ method: "GET", url: "/" })).body).not.toContain("sandbox-banner");
  });

  it("words the banner for one hour, and rolls the reset time forward when the start is old", () => {
    const base = Date.parse("2026-12-01T10:07:00Z");
    expect(sandboxBannerText({ sandboxResetHours: 1, sandboxStartedAt: base }, base)).toContain("starts fresh every hour (next at 11:07 UTC)");
    expect(sandboxBannerText({ sandboxResetHours: 2, sandboxStartedAt: base }, base + 5 * 3_600_000)).toContain("next at 16:07 UTC");
  });

  it("counts requests against the real client address: the right-most X-Forwarded-For entry, only when one hop is trusted", async () => {
    await withEnv(sandbox, async () => {
      const hit = (t: T, xff: string) => t.app.inject({ method: "GET", url: "/v1/whoami", headers: { ...t.h("viewer"), "x-forwarded-for": xff }, remoteAddress: "10.1.1.1" });
      const trusted = await mk(["identity"], { trustProxyHops: 1, addressRateLimitPerMinute: 3 });
      // a client that writes its own entries on the left gains nothing: the proxy's entry on the right is the address
      for (const left of ["a", "b", "c"]) expect((await hit(trusted, `${left}, 203.0.113.7`)).statusCode).toBe(200);
      const over = await hit(trusted, "d, 203.0.113.7");
      expect(over.statusCode).toBe(429);
      expect(over.json().error.message).toMatch(/from this address/);
      expect((await hit(trusted, "x, 203.0.113.8")).statusCode).toBe(200);
      // not trusted: the header is ignored and everyone is the socket's address
      const plain = await mk(["identity"], { addressRateLimitPerMinute: 3 });
      for (const xff of ["1.1.1.1", "2.2.2.2", "3.3.3.3"]) expect((await hit(plain, xff)).statusCode).toBe(200);
      expect((await hit(plain, "4.4.4.4")).statusCode).toBe(429);
    });
  });

  it("caps an upload at 5 MiB and answers EVTX plainly when the parser is absent; JSONL still starts", async () => {
    await withEnv(sandbox, async () => {
      const t = await mk(["identity", "onboarding"]);
      const begin = (kind: string, size: number) => t.app.inject({ method: "POST", url: "/v1/onboarding/imports", headers: { ...t.h("analyst"), "content-type": "application/json" }, payload: JSON.stringify({ source: "lab", filename: `f.${kind}`, kind, size }) });
      const big = await begin("jsonl", 6 * 1_048_576);
      expect(big.statusCode).toBe(413);
      expect(big.json().error.message).toMatch(/limit is 5242880 in the public sandbox/);
      const ok = await begin("jsonl", 1000);
      expect(ok.statusCode, ok.body).toBe(201);
      expect(ok.json().max_bytes).toBe(5 * 1_048_576);
      expect(ok.json().chunk_bytes_max).toBe(1_048_576);
      await withEnv({ PATH: "" }, async () => {
        const e = await begin("evtx", 1000);
        expect(e.statusCode).toBe(422);
        expect(e.json().error.code).toBe("not_available_in_sandbox");
        expect(e.json().error.message).toMatch(/not available in the public sandbox/);
      });
    });
  });

  it("holds the transparency feature when the witness is not on loopback", async () => {
    await withEnv({ ...sandbox, MITHRIDATE_F_TRANSPARENCY_WITNESS_URL: "https://witness.example.test", MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY: "witness+00000000+AAAA" }, async () => {
      const t = await mk(["identity", "transparency"]);
      const f = (await t.app.inject({ method: "GET", url: "/v1/status", headers: t.h("viewer") })).json().features.find((x: { name: string }) => x.name === "transparency");
      expect(f.state).toBe("held");
      expect(f.reason).toMatch(/witness must be on loopback/);
    });
  });
});
