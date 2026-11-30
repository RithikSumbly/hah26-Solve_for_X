/**
 * Platform mode hardening (security pass 9): H2 the platform plane's reach into tenants, M2 per-tenant job lanes, M3 feature jobs
 * use the instance's tenant id.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, describe, expect, it } from "vitest";
import { listKeys } from "../src/auth.ts";
import { loadConfig, type Config } from "../src/config.ts";
import { createFront } from "../src/platform/front.ts";
import { TenantHost } from "../src/platform/host.ts";
import { FIXTURE_ENGINE, FIXTURE_NOVEL_EVENT, FIXTURE_SOURCE, nd } from "./helpers.ts";

const tmp: string[] = [];
afterAll(() => { for (const d of tmp) fs.rmSync(d, { recursive: true, force: true }); });
const CFG: Partial<Config> = {
  rateLimitPerMinute: 0, publicRateLimitPerMinute: 0, canaryDwellS: 0, analysisWorkers: 1, analysisSpare: false, maxConcurrentResponses: 1, webhookBackoffBaseMs: 1,
  canaryHosts: ["fixture-host"], canaryPercent: 0, checkpointEvery: 0, shadowMinEvents: 0, shadowMaxHits: 1_000_000, canaryMinEvents: 0, featuresStrict: true,
  rpId: "localhost", rpOrigin: "http://localhost:8932", port: 8932,
};

async function boot() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-plat-hard-"));
  tmp.push(dir);
  const host = new TenantHost({ dir, max: 5, cfg: CFG, engineEntry: FIXTURE_ENGINE, source: FIXTURE_SOURCE, logger: false });
  const front = await createFront(host, loadConfig({ ...CFG, consoleDir: null }));
  const port = await front.listen("127.0.0.1", 0);
  const platformKey = host.store.createPlatformKey("ops").token;
  const call = async (method: string, p: string, o: { key?: string; body?: unknown; raw?: string } = {}) => {
    const headers: Record<string, string> = o.key ? { authorization: `Bearer ${o.key}` } : {};
    if (o.body !== undefined) headers["content-type"] = "application/json";
    if (o.raw !== undefined) headers["content-type"] = "application/x-ndjson";
    const r = await fetch(`http://127.0.0.1:${port}${p}`, { method, headers, ...(o.body !== undefined ? { body: JSON.stringify(o.body) } : o.raw !== undefined ? { body: o.raw } : {}) });
    const text = await r.text();
    let json: any = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* text */ }
    return { status: r.status, text, json };
  };
  return { host, front, platformKey, call, close: async () => { await front.close(); await host.close(); } };
}

const ledgerOf = (db: { prepare(s: string): { all(): unknown[] } }) => (db.prepare("SELECT json FROM ledger ORDER BY seq").all() as { json: string }[]).map((r) => JSON.parse(r.json));

describe("H2: the platform plane works only while a tenant is being bootstrapped", () => {
  it("makes keys and the first invite during bootstrap, records them in the tenant's own ledger, then is refused", async () => {
    const s = await boot();
    try {
      const { call, platformKey, host } = s;
      expect((await call("POST", "/v1/platform/tenants", { key: platformKey, body: { id: "acme", name: "Acme" } })).status).toBe(201);
      const run = host.get("acme")!;

      // Bootstrap: a viewer key is made; a caller-chosen person is rejected; the person is a reserved platform name.
      const k = await call("POST", "/v1/platform/tenants/acme/keys", { key: platformKey, body: { role: "viewer", label: "ops-viewer" } });
      expect(k.status, k.text).toBe(201);
      expect((await call("POST", "/v1/platform/tenants/acme/keys", { key: platformKey, body: { role: "viewer", label: "v2", person: "admin@acme.example" } })).status).toBe(400);
      const who = (await call("GET", "/v1/whoami", { key: k.json.token })).json;
      expect(who.person).toBe("platform-ops-viewer");
      // It is in the tenant's key list and the tenant's own ledger, with the platform actor named.
      expect(listKeys(run.db).some((x) => x.label === "ops-viewer")).toBe(true);
      const entries = ledgerOf(run.db);
      const made = entries.filter((e) => e.kind === "key.created" && e.data.label === "ops-viewer");
      expect(made).toHaveLength(1);
      expect(made[0].data.created_by).toBe("platform:ops");
      expect(JSON.stringify(entries)).not.toContain(String(k.json.token).split("_")[2]);

      // The first admin's invite still reaches the platform caller, and its temporary key is in the ledger too.
      const inv = await call("POST", "/v1/platform/tenants/acme/people/invite", { key: platformKey, body: { person: "admin@acme.example" } });
      expect(inv.status, inv.text).toBe(201);
      expect(typeof inv.json.invite.ticket).toBe("string");
      expect(ledgerOf(run.db).some((e) => e.kind === "key.created" && e.data.via === "platform.invite_key" && e.data.created_by === "platform:ops")).toBe(true);

      // Bootstrap is over: no more keys and no second invite, with a clear reason.
      const late = await call("POST", "/v1/platform/tenants/acme/keys", { key: platformKey, body: { role: "viewer", label: "late" } });
      expect(late.status).toBe(409);
      expect(late.json.error.code).toBe("bootstrap_over");
      expect(late.json.error.message).toContain("already has people");
      const again = await call("POST", "/v1/platform/tenants/acme/people/invite", { key: platformKey, body: { person: "eve@acme.example" } });
      expect(again.status).toBe(409);
      expect(again.json.error.code).toBe("bootstrap_over");
    } finally { await s.close(); }
  }, 60_000);
});

describe("M2: external job lanes are per tenant", () => {
  for (const feature of ["exports", "algebra", "onboarding", "intelimport"]) {
    it(`${feature}: the same caller name in two tenants runs at once, and one tenant filling its lane does not refuse another`, async () => {
      const { runJob } = await import(`../src/features/${feature}/run.ts`);
      const sleep = (tenant: string, actor: string) => runJob(process.execPath, ["-e", "setTimeout(()=>{},300)"], { cwd: os.tmpdir(), timeoutMs: 5000, actor, tenant });
      // Same caller name, two tenants: both accepted.
      const a = sleep("t-a", "pt-analyst");
      const b = sleep("t-b", "pt-analyst");
      // Within one tenant the one-job-per-caller rule still holds.
      await expect(sleep("t-a", "pt-analyst")).rejects.toMatchObject({ kind: "busy" });
      expect((await Promise.all([a, b])).map((r: { code: number }) => r.code)).toEqual([0, 0]);
      // Tenant t-a fills its five slots; t-b is still admitted.
      const fill = [1, 2, 3, 4, 5].map((i) => sleep("t-a", `fill-${i}`));
      await expect(sleep("t-a", "fill-6")).rejects.toMatchObject({ kind: "busy" });
      expect((await sleep("t-b", "fill-1")).code).toBe(0);
      await Promise.all(fill);
    }, 30_000);
  }
});

describe("M3: in platform mode a feature job writes the instance's tenant, so the route lists the alert", () => {
  it("an alert made by the alerts job under tenant 'acme' is listed by GET /v1/alerts", async () => {
    const s = await boot();
    try {
      const { call, platformKey, host } = s;
      expect((await call("POST", "/v1/platform/tenants", { key: platformKey, body: { id: "acme", name: "Acme" } })).status).toBe(201);
      const sensor = (await call("POST", "/v1/platform/tenants/acme/keys", { key: platformKey, body: { role: "sensor", label: "s1" } })).json.token as string;
      const analyst = (await call("POST", "/v1/platform/tenants/acme/keys", { key: platformKey, body: { role: "analyst", label: "ann" } })).json.token as string;
      const run = host.get("acme")!;
      const r = await call("POST", "/v1/events", { key: sensor, raw: nd({ ...FIXTURE_NOVEL_EVENT, Computer: "h1", CommandLine: "cmd.exe /c FIXTURE_NOVEL acme" }) });
      expect(r.status, r.text).toBe(202);
      await run.svc.idle();
      const rule = (run.db.prepare("SELECT id FROM rules LIMIT 1").get() as { id: string }).id;
      const ev = (run.db.prepare("SELECT id FROM events LIMIT 1").get() as { id: string }).id;
      run.db.prepare("DELETE FROM rule_hits").run();
      run.db.prepare("INSERT INTO rule_hits (rule_id, event_id, ring, ts, rule_ring) VALUES (?,?,?,?,?)").run(rule, ev, "canary", new Date().toISOString(), "canary");
      const api = (run.app as unknown as { features: { entries: Map<string, { api: { drain(): number } }> } }).features.entries.get("alerts")!.api;
      expect(api.drain()).toBeGreaterThan(0);
      const stored = run.db.prepare("SELECT tenant_id FROM alerts_alert GROUP BY tenant_id").all() as { tenant_id: string }[];
      expect(stored.map((x) => x.tenant_id)).toEqual(["acme"]);
      const list = await call("GET", "/v1/alerts", { key: analyst });
      expect(list.status, list.text).toBe(200);
      expect(JSON.stringify(list.json)).toContain(rule);
    } finally { await s.close(); }
  }, 60_000);
});
