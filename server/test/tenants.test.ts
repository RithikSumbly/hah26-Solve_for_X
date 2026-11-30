/**
 * F11 Tenants (platform mode), on the FIXTURE engine: one complete app per tenant behind a front server. The isolation matrix,
 * credential routing, the platform plane and its roles, suspend and resume, the tenant cap, the credential index across a restart,
 * and one end-to-end run with real sessions through the front server.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { createKey, type Role } from "../src/auth.ts";
import { loadConfig, type Config } from "../src/config.ts";
import { createFront, type Front } from "../src/platform/front.ts";
import { TenantHost, type Running } from "../src/platform/host.ts";
import { ed25519Verify, keyIdOf } from "../src/signing.ts";
import { FIXTURE_ENGINE, FIXTURE_NOVEL_EVENT, FIXTURE_SOURCE, makeApp, nd } from "./helpers.ts";
import { SoftAuthenticator } from "./webauthn-soft.ts";

const ORIGIN = "http://localhost:8932";
const tmp: string[] = [];
const scratch = () => { const d = fs.mkdtempSync(path.join(os.tmpdir(), "mth-tenants-")); tmp.push(d); return d; };
afterAll(() => { for (const d of tmp) fs.rmSync(d, { recursive: true, force: true }); });

const TENANT_CFG: Partial<Config> = {
  rateLimitPerMinute: 0, publicRateLimitPerMinute: 0, canaryDwellS: 0, analysisWorkers: 1, analysisSpare: false, maxConcurrentResponses: 1, webhookBackoffBaseMs: 1,
  canaryHosts: ["fixture-host"], canaryPercent: 0, checkpointEvery: 0, shadowMinEvents: 0, shadowMaxHits: 1_000_000, canaryMinEvents: 0, featuresStrict: true,
  rpId: "localhost", rpOrigin: ORIGIN, port: 8932,
};
const newHost = (dir: string, max = 5) =>
  new TenantHost({ dir, max, cfg: TENANT_CFG, engineEntry: FIXTURE_ENGINE, source: FIXTURE_SOURCE, logger: false });

interface Reply { status: number; text: string; json: any; headers: Headers }
function client(base: string) {
  return async (method: string, p: string, o: { key?: string; body?: unknown; headers?: Record<string, string>; raw?: string } = {}): Promise<Reply> => {
    const headers: Record<string, string> = { ...(o.key ? { authorization: `Bearer ${o.key}` } : {}), ...(o.headers ?? {}) };
    if (o.body !== undefined) headers["content-type"] = "application/json";
    if (o.raw !== undefined) headers["content-type"] = "application/x-ndjson";
    const r = await fetch(base + p, { method, headers, ...(o.body !== undefined ? { body: JSON.stringify(o.body) } : o.raw !== undefined ? { body: o.raw } : {}) });
    const text = await r.text();
    let json: any = null;
    try { json = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
    return { status: r.status, text, json, headers: r.headers };
  };
}

interface Fixture { dir: string; host: TenantHost; front: Front; base: string; call: ReturnType<typeof client>; platformKey: string; A: Running; B: Running; keys: Record<"a" | "b", Record<Role, string>> }

async function boot(dir: string, max = 5): Promise<{ host: TenantHost; front: Front; base: string; call: ReturnType<typeof client>; platformKey: string }> {
  const host = newHost(dir, max);
  const front = await createFront(host, loadConfig({ ...TENANT_CFG, consoleDir: null }));
  const port = await front.listen("127.0.0.1", 0);
  const base = `http://127.0.0.1:${port}`;
  const platformKey = host.store.createPlatformKey("test-operator").token;
  return { host, front, base, call: client(base), platformKey };
}

const ROLE_LIST: Role[] = ["sensor", "viewer", "analyst", "approver", "admin"];
function mkKeys(host: TenantHost, run: Running, prefix: string): Record<Role, string> {
  const out = {} as Record<Role, string>;
  for (const r of ROLE_LIST) out[r] = createKey(run.db, r, `${prefix}-${r}`, r === "sensor" ? {} : { person: `${prefix}-${r}` }).token;
  host.reindex(run.id, run.db);
  return out;
}

let F: Fixture;
const marker = { a: "a-only-host-3", b: "b-only-host-7" }; // the Computer field of each tenant's first event
let bIds: string[] = [];
let aIds: string[] = [];

beforeAll(async () => {
  const dir = scratch();
  const b0 = await boot(dir);
  const { host, call, platformKey } = b0;
  expect((await call("POST", "/v1/platform/tenants", { key: platformKey, body: { id: "tenant-a", name: "Tenant A" } })).status).toBe(201);
  expect((await call("POST", "/v1/platform/tenants", { key: platformKey, body: { id: "tenant-b", name: "Tenant B" } })).status).toBe(201);
  const A = host.get("tenant-a")!;
  const B = host.get("tenant-b")!;
  const keys = { a: mkKeys(host, A, "a"), b: mkKeys(host, B, "b") };
  F = { dir, ...b0, A, B, keys };
  // One novel event in each tenant, from that tenant's sensor.
  for (const [t, run, host_] of [["a", A, marker.a], ["b", B, marker.b]] as const) {
    const r = await call("POST", "/v1/events", { key: keys[t].sensor, raw: nd({ ...FIXTURE_NOVEL_EVENT, Computer: host_, CommandLine: `cmd.exe /c FIXTURE_NOVEL ${t}only` }) });
    expect(r.status, r.text).toBe(202);
    await run.svc.idle();
  }
  // B-only objects of several kinds, so the matrix has ids that exist in B and nowhere else.
  const bResp = (await call("GET", "/v1/responses", { key: keys.b.admin })).json.responses[0].id as string;
  const made = [
    await call("POST", "/v1/cases", { key: keys.b.admin, body: { title: "b-only case", source: { response_id: bResp } } }),
    await call("POST", "/v1/searches", { key: keys.b.admin, body: { name: "b-only search", shared: true, query: { command: "bonly" } } }),
    await call("POST", "/v1/hunts", { key: keys.b.admin, body: { name: "b-only hunt", kind: "query", body: JSON.stringify({ command: "bonly" }), every_s: 3600 } }),
  ];
  for (const m of made) expect([200, 201], m.text).toContain(m.status);
  const ids = async (t: "a" | "b") => {
    const found = new Set<string>();
    for (const p of ["/v1/responses", "/v1/rules", "/v1/events?limit=50", "/v1/alerts", "/v1/cases", "/v1/searches", "/v1/hunts", "/v1/entities", "/v1/library/packs", "/v1/approvals"]) {
      const text = (await call("GET", p, { key: keys[t].admin })).text;
      for (const m of text.matchAll(/"([a-z]{2,6}_[0-9a-f]{12}|[0-9a-f]{16}|[0-9a-f]{64})"/g)) found.add(m[1]!);
      for (const k of ["id", "rule_id", "response_id", "certificate_id", "event_id"]) for (const m of text.matchAll(new RegExp(`"${k}":"([^"]{3,80})"`, "g"))) found.add(m[1]!);
    }
    return [...found];
  };
  const allA = await ids("a");
  aIds = allA;
  bIds = (await ids("b")).filter((x) => !allA.includes(x));
}, 120_000);

afterAll(async () => {
  await F?.front.close();
  await F?.host.close();
});

describe("two tenants", () => {
  it("each tenant has its own folder, database, signing key and ledger head", () => {
    for (const id of ["tenant-a", "tenant-b"]) {
      const d = path.join(F.dir, "tenants", id);
      expect(fs.existsSync(path.join(d, "mithridate.db"))).toBe(true);
      expect(fs.existsSync(path.join(d, "keys", "signing.key"))).toBe(true);
      expect(fs.existsSync(path.join(d, "keys", "ledger-head.json"))).toBe(true);
    }
    expect(fs.existsSync(path.join(F.dir, "platform.db"))).toBe(true);
    expect(F.A.cfg.dbPath).not.toBe(F.B.cfg.dbPath);
    expect(F.A.svc.publicKey).not.toBe(F.B.svc.publicKey);
  });

  it("whoami names the tenant of the credential, and the response carries the tenant header", async () => {
    const a = await F.call("GET", "/v1/whoami", { key: F.keys.a.viewer });
    expect(a.status).toBe(200);
    expect(a.json.tenant).toBe("tenant-a");
    expect(a.headers.get("x-mithridate-tenant")).toBe("tenant-a");
    expect((await F.call("GET", "/v1/whoami", { key: F.keys.b.viewer })).json.tenant).toBe("tenant-b");
    expect((await F.call("GET", "/v1/me", { key: F.keys.a.viewer })).json.tenant).toBe("tenant-a");
  });

  it("GET /v1/platform/mode: the front answers true in platform mode, a single-tenant service answers false with no credential", async () => {
    const f = await F.call("GET", "/v1/platform/mode");
    expect(f.status).toBe(200); expect(f.json).toEqual({ platform: true });
    const t = await makeApp({}, { keys: false });
    try {
      const r = await t.app.inject({ method: "GET", url: "/v1/platform/mode" });
      expect(r.statusCode).toBe(200); expect(r.json()).toEqual({ platform: false });
    } finally { await t.app.close(); }
  });

  it("a header, path or query cannot move a credential to another tenant", async () => {
    const r = await F.call("GET", "/v1/whoami?tenant=tenant-b", { key: F.keys.a.viewer, headers: { "x-mithridate-tenant": "tenant-b" } });
    expect(r.status).toBe(200);
    expect(r.json.tenant).toBe("tenant-a");
  });

  it("a key id the index does not hold, a platform key and junk are refused without reaching any tenant", async () => {
    const forged = "mth_0123456789_" + "A".repeat(32);
    expect((await F.call("GET", "/v1/whoami", { key: forged, headers: { "x-mithridate-tenant": "tenant-a" } })).status).toBe(401);
    expect((await F.call("GET", "/v1/whoami", { key: F.platformKey })).status).toBe(401);
    expect((await F.call("GET", "/v1/whoami", { key: "junk" })).status).toBe(401);
    // A real id with a wrong secret is the tenant's own refusal.
    // Cut after the id's own separator: the secret is base64url and may itself hold or end with "_".
    const viewer = F.keys.a.viewer;
    const wrong = viewer.slice(0, viewer.indexOf("_", "mth_".length) + 1) + "B".repeat(32);
    expect(wrong).not.toBe(viewer);
    expect((await F.call("GET", "/v1/whoami", { key: wrong })).status).toBe(401);
  });

  it("unauthenticated routes take the tenant from the header; none named is refused; an unknown tenant is 404", async () => {
    expect((await F.call("GET", "/v1/auth/config", { headers: { "x-mithridate-tenant": "tenant-a" } })).status).toBe(200);
    expect((await F.call("GET", "/v1/auth/config")).status).toBe(400);
    expect((await F.call("GET", "/v1/auth/config", { headers: { "x-mithridate-tenant": "nope" } })).status).toBe(404);
    expect((await F.call("GET", "/v1/auth/config", { headers: { "x-mithridate-tenant": "../x" } })).status).toBe(404);
    const hz = await F.call("GET", "/healthz", { headers: { "x-mithridate-tenant": "tenant-b" } });
    expect(hz.status).toBe(200);
    expect(hz.json.ready).toBe(true);
  });

  it("lists hold only the caller's own data", async () => {
    const a = await F.call("GET", "/v1/responses", { key: F.keys.a.admin });
    const b = await F.call("GET", "/v1/responses", { key: F.keys.b.admin });
    expect(a.json.responses).toHaveLength(1);
    expect(b.json.responses).toHaveLength(1);
    expect(a.json.responses[0].id).not.toBe(b.json.responses[0].id);
    const bOnly = bIds.filter((x) => x.startsWith("resp_"));
    const textOf = async (key: string, p: string) => (await F.call("GET", p, { key })).text;
    for (const p of ["/v1/responses", "/v1/events?limit=100", "/v1/alerts"]) {
      const forA = await textOf(F.keys.a.admin, p);
      for (const id of bOnly) expect(forA, p).not.toContain(id);
    }
    expect(await textOf(F.keys.b.admin, "/v1/responses")).toContain(bOnly[0]);
    expect(await textOf(F.keys.a.admin, "/v1/cases")).not.toContain("b-only case");
    expect(await textOf(F.keys.b.admin, "/v1/cases")).toContain("b-only case");
  });
});

describe("isolation matrix over every route in the generated document", () => {
  it("A's viewer, analyst, approver and admin keys against B's ids never get a 2xx; reads are 404", async () => {
    const doc = (F.A.app as unknown as { openapiDoc: () => { paths: Record<string, Record<string, unknown>> } }).openapiDoc();
    const routes: { method: string; path: string }[] = [];
    for (const [p, ops] of Object.entries(doc.paths)) for (const m of Object.keys(ops)) if (["get", "post", "put", "patch", "delete"].includes(m)) routes.push({ method: m.toUpperCase(), path: p });
    expect(routes.length).toBeGreaterThan(100);
    const withParams = routes.filter((r) => r.path.includes("{"));
    expect(withParams.length).toBeGreaterThan(50);
    // One id of each kind (by prefix), so every route meets an id of the shape it expects.
    const kinds = new Map<string, string>();
    for (const x of bIds.filter((v) => /^[A-Za-z0-9_.:-]{3,80}$/.test(v))) if (!kinds.has(x.split("_")[0]!.slice(0, 6))) kinds.set(x.split("_")[0]!.slice(0, 6), x);
    const ids = [...kinds.values()].slice(0, 6);
    expect(ids.length).toBeGreaterThan(2);
    const bad: string[] = [];
    let n = 0;
    const counts = new Map<number, number>();
    for (const role of ["viewer", "analyst", "approver", "admin"] as Role[]) {
      for (const r of withParams) {
        for (const id of ids) {
          const url = r.path.replace(/\{[^}]+\}/g, encodeURIComponent(id));
          const res = await F.call(r.method, url, { key: F.keys.a[role], ...(r.method === "GET" || r.method === "DELETE" ? {} : { body: {} }) });
          n++;
          // A refusal of any kind is fine (404 for an id that is not A's, 400 for a body or an id of the wrong shape, 403 for a role, 5xx for a feature the fixture lacks); a success is a leak.
          if (res.status < 400) bad.push(`${role} ${r.method} ${url} -> ${res.status} (success)`);
          if (r.method === "GET") counts.set(res.status, (counts.get(res.status) ?? 0) + 1);
        }
      }
    }
    expect(n).toBeGreaterThan(500);
    expect(bad).toEqual([]);
    // Reads are overwhelmingly 404, as the spec says; the rest are validation (400) and features the fixture engine lacks.
    expect(counts.get(404) ?? 0).toBeGreaterThan((counts.get(400) ?? 0) + (counts.get(500) ?? 0) + (counts.get(502) ?? 0));
    // The ids really are B's: B's own key finds them, A's key does not.
    const resp = (await F.call("GET", "/v1/responses", { key: F.keys.b.admin })).json.responses[0].id as string;
    expect((await F.call("GET", `/v1/responses/${resp}`, { key: F.keys.b.admin })).status).toBe(200);
    expect((await F.call("GET", `/v1/responses/${resp}`, { key: F.keys.a.admin })).status).toBe(404);
    expect((await F.call("GET", `/v1/responses/${resp}`, { key: F.keys.a.viewer })).status).toBe(404);
  }, 240_000);

  it("every read route without an id, called with A's admin key, shows nothing of B", async () => {
    const doc = (F.A.app as unknown as { openapiDoc: () => { paths: Record<string, Record<string, unknown>> } }).openapiDoc();
    const reads = Object.entries(doc.paths).filter(([p, ops]) => !p.includes("{") && "get" in ops && !/stream|openapi|docs/.test(p)).map(([p]) => p);
    expect(reads.length).toBeGreaterThan(40);
    const needles = bIds.filter((x) => x.length >= 12);
    const leaks: string[] = [];
    for (const p of reads) {
      const res = await F.call("GET", p, { key: F.keys.a.admin });
      for (const nd_ of needles) if (res.text.includes(nd_)) leaks.push(`${p} holds ${nd_.slice(0, 20)}`);
    }
    expect(leaks).toEqual([]);
  }, 120_000);
});

describe("keys, ledgers and certificates stay in their tenant", () => {
  it("A's key reaching B's app directly is rejected", async () => {
    const r = await F.B.app.inject({ method: "GET", url: "/v1/whoami", headers: { authorization: `Bearer ${F.keys.a.admin}` } });
    expect(r.statusCode).toBe(401);
    const r2 = await F.A.app.inject({ method: "GET", url: "/v1/whoami", headers: { authorization: `Bearer ${F.keys.b.admin}` } });
    expect(r2.statusCode).toBe(401);
  });

  it("ledgers verify independently and differ", async () => {
    const a = await F.call("GET", "/v1/ledger/verify", { key: F.keys.a.viewer });
    const b = await F.call("GET", "/v1/ledger/verify", { key: F.keys.b.viewer });
    expect(a.json.ok).toBe(true);
    expect(b.json.ok).toBe(true);
    expect(a.json.head.hash).not.toBe(b.json.head.hash);
  });

  it("each tenant has its own certificate, approval and ledger keys, so a signature from one never verifies in the other", () => {
    const ka = F.A.svc.keys!;
    const kb = F.B.svc.keys!;
    expect(ka.certificatePublic).not.toBe(kb.certificatePublic);
    expect(ka.approvalPublic).not.toBe(kb.approvalPublic);
    expect(ka.ledgerPublic).not.toBe(kb.ledgerPublic);
    const msg = "mithridate.ledger/1|1|abc";
    const sig = ka.signLedger(msg);
    expect(kb.ledgerKeys().some((k) => ed25519Verify(k, msg, sig))).toBe(false);
    expect(ka.ledgerKeys().some((k) => ed25519Verify(k, msg, sig))).toBe(true);
    expect(keyIdOf(ka.certificatePublic)).not.toBe(keyIdOf(kb.certificatePublic));
  });

  it("A's certificate fails verification in B", async () => {
    const rule = (await F.call("GET", "/v1/rules", { key: F.keys.a.admin })).json.rules[0];
    const certId = rule.certificate_id ?? rule.certificate?.id;
    expect(certId).toBeTruthy();
    const got = await F.call("GET", `/v1/certificates/${certId}`, { key: F.keys.a.viewer });
    expect(got.status).toBe(200);
    const cert = got.json.certificate ?? got.json;
    expect(F.A.svc.verifyCertSignature(cert).ok).toBe(true);
    expect(F.B.svc.verifyCertSignature(cert).ok).toBe(false);
  });
});

describe("the platform plane", () => {
  it("accepts only a platform key: tenant keys of every role are refused, and a platform key reads no tenant data", async () => {
    for (const role of ROLE_LIST) {
      expect((await F.call("GET", "/v1/platform/tenants", { key: F.keys.a[role] })).status).toBe(401);
      expect((await F.call("POST", "/v1/platform/tenants", { key: F.keys.a[role], body: { id: "evil" } })).status).toBe(401);
    }
    expect((await F.call("GET", "/v1/platform/tenants")).status).toBe(401);
    for (const p of ["/v1/rules", "/v1/events", "/v1/responses", "/v1/whoami", "/v1/ledger"]) {
      expect((await F.call("GET", p, { key: F.platformKey, headers: { "x-mithridate-tenant": "tenant-a" } })).status).toBe(401);
    }
    const list = await F.call("GET", "/v1/platform/tenants", { key: F.platformKey });
    expect(list.status).toBe(200);
    expect(list.json.tenants.map((t: { id: string }) => t.id).sort()).toEqual(["tenant-a", "tenant-b"]);
    expect(list.json.max).toBe(5);
  });

  it("a platform-made key works in its tenant only, never has platform scope, and is limited to sensor, viewer, analyst", async () => {
    const k = await F.call("POST", "/v1/platform/tenants/tenant-a/keys", { key: F.platformKey, body: { role: "viewer", label: "ops-viewer" } });
    expect(k.status, k.text).toBe(201);
    const token = k.json.token as string;
    expect((await F.call("GET", "/v1/whoami", { key: token })).json.tenant).toBe("tenant-a");
    expect((await F.call("GET", "/v1/platform/tenants", { key: token })).status).toBe(401);
    expect((await F.B.app.inject({ method: "GET", url: "/v1/whoami", headers: { authorization: `Bearer ${token}` } })).statusCode).toBe(401);
    for (const role of ["admin", "approver"]) {
      const r = await F.call("POST", "/v1/platform/tenants/tenant-a/keys", { key: F.platformKey, body: { role, label: `x-${role}` } });
      expect(r.status).toBe(403);
      expect(r.json.error.code).toBe("role_not_allowed");
    }
    expect((await F.call("POST", "/v1/platform/tenants/tenant-a/keys", { key: F.platformKey, body: { role: "platform", label: "x" } })).status).toBe(400);
    expect((await F.call("POST", "/v1/platform/tenants/tenant-a/keys", { key: F.platformKey, body: { role: "viewer", label: "ops-viewer" } })).status).toBe(400);
    expect((await F.call("POST", "/v1/platform/tenants/nope/keys", { key: F.platformKey, body: { role: "viewer", label: "z" } })).status).toBe(404);
    expect((await F.call("POST", "/v1/platform/tenants/tenant-a/keys", { key: F.platformKey, body: { role: "viewer", label: "z", extra: 1 } })).status).toBe(400);
  });

  it("every platform action is in the signed platform ledger, which verifies and holds no secret", async () => {
    const v = await F.call("GET", "/v1/platform/ledger/verify", { key: F.platformKey });
    expect(v.json.ok).toBe(true);
    const entries = F.host.store.entries(500);
    const kinds = entries.map((e) => e.kind);
    expect(kinds).toContain("platform.key_created");
    expect(kinds.filter((k) => k === "platform.tenant_created")).toHaveLength(2);
    expect(kinds).toContain("platform.tenant_key_created");
    const all = JSON.stringify(entries);
    // A key is <prefix>_<id>_<secret>; the secret is base64url and may itself start with "_", so take everything after the id.
    const secretOf = (k: string) => k.replace(/^[a-z]+_[0-9a-f]+_/, "");
    expect(all).not.toContain(secretOf(F.platformKey));
    expect(all).not.toContain(secretOf(F.keys.a.admin));
    // A change to an entry is detected.
    F.host.store.db.prepare("UPDATE platform_ledger SET json=replace(json,'platform.tenant_created','platform.tenant_xxxxxxx') WHERE seq=(SELECT MIN(seq) FROM platform_ledger WHERE json LIKE '%platform.tenant_created%')").run();
    expect(F.host.store.verify().ok).toBe(false);
    F.host.store.db.prepare("UPDATE platform_ledger SET json=replace(json,'platform.tenant_xxxxxxx','platform.tenant_created')").run();
    expect(F.host.store.verify().ok).toBe(true);
  });

  it("a revoked platform key is refused; a row without a valid seal is refused", async () => {
    const k = F.host.store.createPlatformKey("temp-op");
    expect((await F.call("GET", "/v1/platform/tenants", { key: k.token })).status).toBe(200);
    F.host.store.revokePlatformKey("temp-op");
    expect((await F.call("GET", "/v1/platform/tenants", { key: k.token })).status).toBe(401);
    const k2 = F.host.store.createPlatformKey("temp-op2");
    F.host.store.db.prepare("UPDATE platform_keys SET label='forged' WHERE ref=?").run(k2.ref);
    expect((await F.call("GET", "/v1/platform/tenants", { key: k2.token })).status).toBe(401);
  });
});

describe("suspend and resume", () => {
  it("a suspended tenant's keys are refused with 403 tenant_suspended and its app stops; the other tenant is unaffected; resume starts it again", async () => {
    const s = await F.call("POST", "/v1/platform/tenants/tenant-b/suspend", { key: F.platformKey, body: {} });
    expect(s.status, s.text).toBe(200);
    expect(s.json.status).toBe("suspended");
    expect(F.host.state("tenant-b")).toBe("stopped");
    for (const role of ["viewer", "admin", "sensor"] as Role[]) {
      const r = await F.call("GET", "/v1/whoami", { key: F.keys.b[role] });
      expect(r.status).toBe(403);
      expect(r.json.error.code).toBe("tenant_suspended");
    }
    expect((await F.call("GET", "/v1/auth/config", { headers: { "x-mithridate-tenant": "tenant-b" } })).status).toBe(403);
    expect((await F.call("GET", "/v1/whoami", { key: F.keys.a.viewer })).status).toBe(200);
    expect((await F.call("POST", "/v1/platform/tenants/tenant-b/suspend", { key: F.platformKey, body: {} })).status).toBe(409);
    expect((await F.call("POST", "/v1/platform/tenants/tenant-b/keys", { key: F.platformKey, body: { role: "viewer", label: "late" } })).status).toBe(409);
    const r = await F.call("POST", "/v1/platform/tenants/tenant-b/resume", { key: F.platformKey, body: {} });
    expect(r.status, r.text).toBe(200);
    expect(F.host.state("tenant-b")).toBe("running");
    F.B = F.host.get("tenant-b")!;
    const back = await F.call("GET", "/v1/responses", { key: F.keys.b.admin });
    expect(back.status).toBe(200);
    expect(back.json.responses).toHaveLength(1);
    expect((await F.call("GET", "/v1/ledger/verify", { key: F.keys.b.viewer })).json.ok).toBe(true);
    const kinds = F.host.store.entries(500).map((e) => e.kind);
    expect(kinds).toContain("platform.tenant_suspended");
    expect(kinds).toContain("platform.tenant_resumed");
  }, 60_000);
});

describe("ids and the cap", () => {
  it("tenant ids are validated", async () => {
    for (const id of ["A", "1ab", "a", "a_b", "../x", "x".repeat(33), "ab cd", "-ab", "Ab"]) {
      const r = await F.call("POST", "/v1/platform/tenants", { key: F.platformKey, body: { id } });
      expect(r.status, id).toBe(400);
    }
    expect((await F.call("POST", "/v1/platform/tenants", { key: F.platformKey, body: { id: "tenant-a" } })).status).toBe(409);
    expect(fs.existsSync(path.join(F.dir, "tenants", "A"))).toBe(false);
  });

  it("a process refuses to create more tenants than the cap", async () => {
    const dir = scratch();
    const s = await boot(dir, 2);
    try {
      expect((await s.call("POST", "/v1/platform/tenants", { key: s.platformKey, body: { id: "one" } })).status).toBe(201);
      expect((await s.call("POST", "/v1/platform/tenants", { key: s.platformKey, body: { id: "two" } })).status).toBe(201);
      const r = await s.call("POST", "/v1/platform/tenants", { key: s.platformKey, body: { id: "three" } });
      expect(r.status).toBe(409);
      expect(r.json.error.code).toBe("tenant_cap");
      expect(fs.existsSync(path.join(dir, "tenants", "three"))).toBe(false);
      expect(s.host.store.tenantCount()).toBe(2);
    } finally {
      await s.front.close();
      await s.host.close();
    }
  }, 60_000);
});

describe("restart", () => {
  it("the credential index, keys, tenants and platform ledger survive a restart", async () => {
    const dir = scratch();
    const s = await boot(dir, 3);
    let token: string;
    let platformKey: string;
    try {
      expect((await s.call("POST", "/v1/platform/tenants", { key: s.platformKey, body: { id: "keep" } })).status).toBe(201);
      const k = await s.call("POST", "/v1/platform/tenants/keep/keys", { key: s.platformKey, body: { role: "analyst", label: "kept" } });
      token = k.json.token;
      platformKey = s.platformKey;
      expect((await s.call("GET", "/v1/whoami", { key: token })).json.tenant).toBe("keep");
    } finally {
      await s.front.close();
      await s.host.close();
    }
    const host = newHost(dir, 3);
    await host.startAll();
    const front = await createFront(host, loadConfig({ ...TENANT_CFG, consoleDir: null }));
    const base = `http://127.0.0.1:${await front.listen("127.0.0.1", 0)}`;
    const call = client(base);
    try {
      expect(host.state("keep")).toBe("running");
      expect(host.store.tenantOfKey(/^mth_([0-9a-f]{10})_/.exec(token)![1]!)).toBe("keep");
      const w = await call("GET", "/v1/whoami", { key: token });
      expect(w.status).toBe(200);
      expect(w.json.tenant).toBe("keep");
      expect(w.json.role).toBe("analyst");
      expect((await call("GET", "/v1/platform/tenants", { key: platformKey })).status).toBe(200);
      expect(host.store.verify().ok).toBe(true);
      // A key the tenant's own CLI made while the process was down is indexed at start.
      const run = host.get("keep")!;
      const late = createKey(run.db, "viewer", "late-cli", { person: "late-cli" }).token;
      // (also found while the platform runs: the index is filled from the running tenants on first use)
      expect((await call("GET", "/v1/whoami", { key: late })).json.tenant).toBe("keep");
      host.reindex("keep", run.db);
      expect((await call("GET", "/v1/whoami", { key: late })).json.tenant).toBe("keep");
    } finally {
      await front.close();
      await host.close();
    }
  }, 90_000);
});

describe("end to end with real sessions through the front server", () => {
  it("alice in A signs in with a passkey, sees A's alerts and never B's, and cannot reach B with her session", async () => {
    const { call, base } = F;
    void base;
    // The platform plane makes alice the first admin of A and she registers a passkey from the invite.
    const inv = await call("POST", "/v1/platform/tenants/tenant-a/people/invite", { key: F.platformKey, body: { person: "alice@a.example" } });
    expect(inv.status, inv.text).toBe(201);
    const ticket = inv.json.invite.ticket as string;
    expect(String(inv.json.invite.link)).toContain("&tenant=tenant-a");
    const H = { "x-mithridate-tenant": "tenant-a", origin: ORIGIN };
    const opt = await call("POST", "/v1/auth/redeem/options", { body: { ticket }, headers: H });
    expect(opt.status, opt.text).toBe(200);
    const auth = new SoftAuthenticator();
    const red = await call("POST", "/v1/auth/redeem", { body: { ticket, challenge_id: opt.json.challenge_id, attestation: auth.register(opt.json.options, ORIGIN), label: "soft" }, headers: H });
    expect(red.status, red.text).toBe(200);
    const cookie = String(red.headers.get("set-cookie")).split(";")[0]!;
    const csrf = red.json.csrf as string;
    // The index learned the cookie from the tenant's own response.
    const me = await call("GET", "/v1/me", { headers: { cookie } });
    expect(me.status, me.text).toBe(200);
    expect(me.json.person).toBe("alice@a.example");
    expect(me.json.tenant).toBe("tenant-a");
    expect(me.headers.get("x-mithridate-tenant")).toBe("tenant-a");

    // New work arrives in B only.
    const bBefore = (await call("GET", "/v1/responses", { key: F.keys.b.admin })).json.responses.length;
    const ing = await call("POST", "/v1/events", { key: F.keys.b.sensor, raw: nd({ ...FIXTURE_NOVEL_EVENT, Computer: "b-late-host", CommandLine: "cmd.exe /c FIXTURE_NOVEL blate" }) });
    expect(ing.status).toBe(202);
    await F.B.svc.idle();
    const bResp = (await call("GET", "/v1/responses", { key: F.keys.b.admin })).json.responses;
    expect(bResp.length).toBe(bBefore + 1);
    const bAll = bResp.map((r: { id: string }) => r.id) as string[];

    // Alice, by cookie alone, sees A's data and nothing of B's.
    for (const p of ["/v1/responses", "/v1/alerts", "/v1/rules", "/v1/events?limit=100", "/v1/cases"]) {
      const r = await call("GET", p, { headers: { cookie } });
      expect(r.status, `${p} ${r.text.slice(0, 200)}`).toBe(200);
      for (const id of bAll) expect(r.text, p).not.toContain(id);
      for (const id of bIds.filter((x) => x.startsWith("resp_"))) expect(r.text, p).not.toContain(id);
    }
    expect((await call("GET", "/v1/responses", { headers: { cookie } })).json.responses).toHaveLength(1);
    // B's id through Alice's session is a 404.
    expect((await call("GET", `/v1/responses/${bAll[0]}`, { headers: { cookie } })).status).toBe(404);
    // Naming B beside her cookie is refused, and the answer expires the cookie rather than switching tenants.
    const mix = await call("GET", "/v1/whoami", { headers: { cookie, "x-mithridate-tenant": "tenant-b" } });
    expect(mix.status).toBe(409);
    expect(mix.json.error.code).toBe("tenant_mismatch");
    // Her session is not a key: the platform plane refuses it.
    expect((await call("GET", "/v1/platform/tenants", { headers: { cookie } })).status).toBe(401);
    // Sign-out works through the front and drops the index row.
    const out = await call("POST", "/v1/auth/logout", { headers: { cookie, origin: ORIGIN, "x-csrf": csrf }, body: {} });
    expect(out.status, out.text).toBe(200);
    expect((await call("GET", "/v1/me", { headers: { cookie } })).status).toBe(400);
    // A suspended tenant refuses a live session as well; checked on a second session below is not needed: the check is by tenant.
  }, 60_000);
});

describe("keys made by a tenant's own CLI while the platform runs, and the temporary invite key", () => {
  const idOf = (token: string) => /^mth_([0-9a-f]{10})_/.exec(token)![1]!;

  it("a key the index does not know is found in exactly one running tenant and indexed; a miss is not looked up again for 60 s", async () => {
    const { call, host } = F;
    const k = createKey(F.A.db, "viewer", "cli-made", { person: "cli-made" }).token; // as the tenant's CLI does: no reindex
    expect(host.store.tenantOfKey(idOf(k))).toBeNull();
    const r = await call("GET", "/v1/responses", { key: k });
    expect(r.status, r.text).toBe(200);
    expect(host.store.tenantOfKey(idOf(k))).toBe("tenant-a");

    // An id no tenant holds: one look at each running tenant, then nothing for 60 s. The host's handle on each database counts its reads.
    const ghost = "mth_fedcba9876_" + "a".repeat(32);
    let reads = 0;
    const real = [F.A.db, F.B.db];
    const counting = (db: typeof F.A.db) => new Proxy(db, { get: (t, k) => { if (k === "prepare") reads++; const v = Reflect.get(t, k) as unknown; return typeof v === "function" ? v.bind(t) : v; } });
    F.A.db = counting(real[0]!);
    F.B.db = counting(real[1]!);
    try {
      expect((await call("GET", "/v1/responses", { key: ghost })).status).toBe(401);
      const first = reads;
      expect(first).toBe(2);
      for (let i = 0; i < 5; i++) expect((await call("GET", "/v1/responses", { key: ghost })).status).toBe(401);
      expect(reads).toBe(first);
      // After the minute it looks again.
      const now = vi.spyOn(Date, "now").mockReturnValue(Date.now() + 61_000);
      expect(host.tenantOfKey("fedcba9876")).toBeNull();
      now.mockRestore();
      expect(reads).toBe(first + 2);
    } finally {
      F.A.db = real[0]!;
      F.B.db = real[1]!;
    }
  });

  it("a key id found in two tenants is refused and not indexed", async () => {
    const { call, host } = F;
    const k = createKey(F.A.db, "viewer", "dup-made", { person: "dup-made" }).token;
    const id = idOf(k);
    const row = F.A.db.prepare("SELECT * FROM api_keys WHERE id=?").get(id) as Record<string, unknown>;
    const cols = Object.keys(row);
    F.B.db.prepare(`INSERT INTO api_keys (${cols.join(",")}) VALUES (${cols.map(() => "?").join(",")})`).run(...(Object.values(row) as never[]));
    expect((await call("GET", "/v1/responses", { key: k })).status).toBe(401);
    expect(host.store.tenantOfKey(id)).toBeNull();
  });

  it("the temporary admin key is revoked through the tenant's own revocation: the tenant's ledger records it", async () => {
    const { call } = F;
    expect((await call("POST", "/v1/platform/tenants", { key: F.platformKey, body: { id: "tenant-c", name: "Tenant C" } })).status).toBe(201);
    const C = F.host.get("tenant-c")!;
    const inv = await call("POST", "/v1/platform/tenants/tenant-c/people/invite", { key: F.platformKey, body: { person: "carol@c.example" } });
    expect(inv.status, inv.text).toBe(201);
    const row = C.db.prepare("SELECT ref, revoked_at FROM api_keys WHERE label LIKE 'platform-invite-%'").get() as { ref: string; revoked_at: string | null };
    expect(row.revoked_at).not.toBeNull();
    const led = C.db.prepare("SELECT json FROM ledger WHERE json_extract(json,'$.kind')='key.revoked' AND json_extract(json,'$.data.target')=?").all(row.ref);
    expect(led).toHaveLength(1);
  });
});

describe("single-tenant mode is unchanged", () => {
  it("platform mode is off unless MITHRIDATE_TENANTS_DIR is set, and whoami carries no tenant", async () => {
    expect(loadConfig().tenantsDir).toBeNull();
    expect(loadConfig().tenantId).toBeNull();
    const t = await makeApp();
    try {
      const r = await t.app.inject({ method: "GET", url: "/v1/whoami", headers: t.h("viewer") });
      expect(Object.keys(r.json()).sort()).toEqual(["expires_at", "key_id", "person", "role", "scopes"]);
    } finally {
      await t.app.close();
    }
  });
});
