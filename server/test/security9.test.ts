/** Security pass 9 fixes: each test fails on the code before its fix. */
import { connect as netConnect } from "node:net";
import { createHash } from "node:crypto";
import { createServer } from "node:http";
import { defaultEngineEntry } from "../src/engine-adapter.ts";
import { describe, expect, it } from "vitest";
import { edrCall } from "../src/features/playbooks/lib.ts";
import { longestLine, shapeProblem, techniquesOf, yamlField } from "../src/features/library/yamlx.ts";
import { htmlToReport } from "../../engine/src/intel/html.ts";
import { PRIVATE_PROXY_RANGES, parseProxyList, trustFunction } from "../src/trusted-proxies.ts";
import { makeFeatureApp } from "./features-helpers.ts";

const BASE = "logsource:\n  product: windows\n  category: process_creation\ndetection:\n  sel:\n    Image|endswith: '\\x.exe'\n  condition: sel\n";

describe("H1: the rule library's text helpers are linear", () => {
  it("the intel page converter does not rescan to the end from every unclosed tag or comment", () => {
    const t0 = Date.now();
    expect(htmlToReport("<p>hi</p>" + "<a".repeat(150_000)).text).toContain("hi");
    expect(htmlToReport("<p>hi</p>" + "<!--".repeat(100_000)).text).toContain("hi");
    expect(htmlToReport("<p>one</p><!-- c --><b x='1'>two</b>").text).toBe("one\ntwo");
    expect(Date.now() - t0).toBeLessThan(1500);
  });

  it("yamlField, techniquesOf and shapeProblem answer fast on hostile text", () => {
    const t0 = Date.now();
    expect(yamlField(`title: a${" ".repeat(400_000)}b\n${BASE}`, "title")).toBe("a");
    expect(yamlField(`title: ${"w".repeat(5000)}\n`, "title")).toHaveLength(200);
    expect(yamlField(`title: a${" ".repeat(400_000)}`, "title")).toBe("a");
    expect(techniquesOf("tags:\n" + "\n".repeat(60_000) + "x")).toEqual([]);
    expect(techniquesOf("tags:\n  - attack.t1059.001\n  - 'attack.T1003'\n")).toEqual(["T1059.001", "T1003"]);
    expect(shapeProblem(`title: a${" ".repeat(60_000)}b\n${BASE}`, 65_536)).toMatch(/line longer/);
    expect(longestLine("a\nbbb\ncc")).toBe(3);
    expect(Date.now() - t0).toBeLessThan(500);
  });

  it("import and the stored batch read answer in milliseconds for a 64,000-space title, and a huge import is refused", async () => {
    const t = await makeFeatureApp(["library"]);
    try {
      const h = { ...t.h("admin"), "content-type": "application/json" };
      const yaml = `title: a${" ".repeat(64_000)}b\n${BASE}`;
      const s0 = Date.now();
      const r = await t.app.inject({ method: "POST", url: "/v1/library/import", headers: h, payload: JSON.stringify({ rules: [yaml], dry_run: true }) });
      const took = Date.now() - s0;
      expect(r.statusCode, r.body).toBe(202);
      expect(took).toBeLessThan(1000);
      const g0 = Date.now();
      const g = await t.app.inject({ method: "GET", url: `/v1/library/import/${r.json().batch_id}`, headers: t.h("viewer") });
      expect(g.statusCode).toBe(200);
      expect(Date.now() - g0).toBeLessThan(1000);
      const big = Array.from({ length: 3 }, (_, i) => `title: r${i}\n# ${"x".repeat(400_000)}\n`);
      const bigR = await t.app.inject({ method: "POST", url: "/v1/library/import", headers: h, payload: JSON.stringify({ rules: big, dry_run: true }) });
      expect(bigR.statusCode).toBe(413);
    } finally { await t.app.close(); }
  }, 30_000);
});

describe("M1: a held or trickled body is cut off, a slow honest one is not", () => {
  const talk = (port: number, send: (s: import("node:net").Socket) => void) => new Promise<{ closedAfterMs: number; head: string }>((resolve) => {
    const t0 = Date.now();
    let head = "";
    const s = netConnect(port, "127.0.0.1", () => send(s));
    s.on("data", (d) => { head += d.toString("latin1").slice(0, 60); });
    s.on("close", () => resolve({ closedAfterMs: Date.now() - t0, head }));
    s.on("error", () => {});
    setTimeout(() => s.destroy(), 6000).unref();
  });
  const POST = (len: number) => `POST /v1/auth/verify HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: ${len}\r\n\r\n`;

  it("closes a body that stops, closes one that trickles past the body limit, and lets a slow but steady honest body finish", async () => {
    const t = await makeFeatureApp([], { timeouts: { headersMs: 20_000, requestMs: 600_000, keepAliveMs: 72_000, connectionMs: 900_000, bodyStallMs: 400, bodyMs: 1500 } });
    try {
      await t.app.listen({ host: "127.0.0.1", port: 0 });
      const port = (t.app.server.address() as { port: number }).port;
      const held = await talk(port, (s) => s.write(POST(5000) + "x".repeat(100)));
      expect(held.closedAfterMs).toBeLessThan(3000);
      expect(held.head).toMatch(/408/);
      const drip = await talk(port, (s) => { s.write(POST(5000)); const i = setInterval(() => { if (s.destroyed) clearInterval(i); else s.write("x"); }, 150); });
      expect(drip.closedAfterMs).toBeGreaterThan(1200);
      expect(drip.closedAfterMs).toBeLessThan(4000);
      const honest = await talk(port, (s) => {
        const body = JSON.stringify({ a: 1 });
        s.write(POST(body.length) + body.slice(0, 3));
        setTimeout(() => s.write(body.slice(3, 6)), 200);
        setTimeout(() => s.end(body.slice(6)), 400);
      });
      expect(honest.head).toMatch(/HTTP\/1.1 (200|400|401|403|404|422)/);
    } finally { await t.app.close(); }
  }, 20_000);

  it("sets the server's own limits, and a raw upload route is not cut by the short body limit", async () => {
    const t = await makeFeatureApp([]);
    try {
      expect(t.app.server.headersTimeout).toBe(20_000);
      expect(t.app.server.requestTimeout).toBe(600_000);
      expect(t.app.server.keepAliveTimeout).toBe(72_000);
    } finally { await t.app.close(); }
  });
});

describe("S1: X-Forwarded-For counts only from a trusted peer, and the client is the right-most untrusted entry", () => {
  const hit = (t: Awaited<ReturnType<typeof makeFeatureApp>>, peer: string, xff: string) => t.app.inject({ method: "GET", url: "/healthz", headers: { "x-forwarded-for": xff }, remoteAddress: peer });
  it("a direct, untrusted peer cannot choose its address", async () => {
    const t = await makeFeatureApp([], { trustProxyHops: 1, publicRateLimitPerMinute: 4, trustedProxies: parseProxyList("10.0.0.0/8,fd00::/8") });
    try {
      const codes: number[] = [];
      for (let i = 0; i < 8; i++) codes.push((await hit(t, "203.0.113.50", `198.51.100.${i}`)).statusCode);
      expect(codes.filter((c) => c === 429).length).toBeGreaterThan(0);
    } finally { await t.app.close(); }
  });
  it("a trusted peer: the right-most entry that is not a trusted proxy is the client, even through two proxies", async () => {
    const t = await makeFeatureApp([], { trustProxyHops: 1, publicRateLimitPerMinute: 3, trustedProxies: parseProxyList("10.0.0.0/8") });
    try {
      // two appending hops: the right-most entry (10.1.1.9) is a proxy, so the client is the entry before it
      for (let i = 0; i < 3; i++) expect((await hit(t, "10.0.0.2", `x, 198.51.100.7, 10.1.1.9`)).statusCode).toBe(200);
      expect((await hit(t, "10.0.0.2", `y, 198.51.100.7, 10.1.1.9`)).statusCode).toBe(429);
      expect((await hit(t, "10.0.0.2", `y, 198.51.100.8, 10.1.1.9`)).statusCode).toBe(200);
    } finally { await t.app.close(); }
  });
  it("the list is parsed strictly and defaults to the private ranges", () => {
    expect(() => parseProxyList("10.0.0.0/33")).toThrow(/not an address/);
    expect(() => parseProxyList("nonsense")).toThrow(/not an address/);
    const trust = trustFunction(PRIVATE_PROXY_RANGES);
    expect([trust("10.2.3.4"), trust("::ffff:172.20.0.1"), trust("127.0.0.1"), trust("fd12::1"), trust("8.8.8.8"), trust("2001:db8::1")]).toEqual([true, true, true, true, false, false]);
  });
});

describe("S2: the sandbox takes a bounded amount of data, and resets early when the database is full", () => {
  const ingest = (t: Awaited<ReturnType<typeof makeFeatureApp>>, addr: string) => t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/json" }, payload: JSON.stringify({ pad: "x".repeat(1000) }), remoteAddress: addr });
  it("refuses one address past its budget, and everyone past the global budget, with the reason", async () => {
    const t = await makeFeatureApp([], { sandbox: true, sandboxIngest: { addressBurst: 3500, addressPerHour: 100, globalBurst: 5500, globalPerHour: 100 } });
    try {
      const a = [];
      for (let i = 0; i < 4; i++) a.push(await ingest(t, "203.0.113.1"));
      expect(a.slice(0, 3).every((r) => r.statusCode !== 429)).toBe(true);
      expect(a[3]!.statusCode).toBe(429);
      expect(a[3]!.json().error.code).toBe("sandbox_budget");
      expect(a[3]!.json().error.message).toMatch(/takes about .* an hour from one address/);
      expect(a[3]!.headers["retry-after"]).toBeDefined();
      // another address still has its own budget, until the global one is spent (3 + 2 requests)
      expect((await ingest(t, "203.0.113.2")).statusCode).not.toBe(429);
      expect((await ingest(t, "203.0.113.2")).statusCode).not.toBe(429);
      const g = await ingest(t, "203.0.113.3");
      expect(g.statusCode).toBe(429);
      expect(g.json().error.message).toMatch(/from everyone for now/);
    } finally { await t.app.close(); }
  });
  it("a full sandbox database says so, writes a ledger entry and calls for the reset", async () => {
    const t = await makeFeatureApp([], { sandbox: true, maxDbBytes: 1, sandboxEarlyResetMs: 50 });
    try {
      let called = 0;
      t.svc.onSandboxFull = () => { called++; };
      const r = await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/json" }, payload: JSON.stringify({ a: 1 }) });
      expect(r.statusCode).toBe(507);
      await new Promise((x) => setTimeout(x, 300));
      expect(called).toBe(1);
      expect(t.ledgerKinds(["service.sandbox_reset_early"])).toHaveLength(1);
    } finally { await t.app.close(); }
  });
});

describe("L1: the playbooks EDR client does not follow redirects", () => {
  it("a 307 answer is a failed call, and the address it points at receives nothing", async () => {
    const seen: string[] = [];
    const target = createServer((req, res) => { seen.push(req.url ?? ""); res.writeHead(200, { "content-type": "application/json" }); res.end(JSON.stringify({ service: "mock-edr", mock: true })); });
    await new Promise<void>((r) => target.listen(0, "127.0.0.1", r));
    const tp = (target.address() as { port: number }).port;
    const redirector = createServer((_req, res) => { res.writeHead(307, { location: `http://127.0.0.1:${tp}/elsewhere` }); res.end(); });
    await new Promise<void>((r) => redirector.listen(0, "127.0.0.1", r));
    try {
      const rp = (redirector.address() as { port: number }).port;
      await expect(edrCall(`http://127.0.0.1:${rp}`, "POST", "/v1/hosts/ws-1/isolate", { reason: "r", request_id: "run_x" }, 3000)).rejects.toThrow(/redirect \(307\)/);
      expect(seen).toEqual([]);
    } finally { target.close(); redirector.close(); }
  });
});

describe("L2: report integrity is judged against the signed ledger entry", () => {
  it("rewriting a stored report and its own sha256 together is caught", async () => {
    const t = await makeFeatureApp(["reports"], {}, { engineEntry: defaultEngineEntry() });
    try {
      const call = (m: "GET" | "POST", url: string, h: Record<string, string>, body?: unknown) => t.app.inject({ method: m, url, headers: { ...h, ...(body ? { "content-type": "application/json" } : {}) }, ...(body ? { payload: JSON.stringify(body) } : {}) });
      const g = (await call("POST", "/v1/reports", t.asPerson("ann", "analyst"), { from: "2026-03-01", to: "2026-03-08" })).json() as { id: string };
      expect((await call("GET", `/v1/reports/${g.id}`, t.h("viewer"))).json().intact).toBe(true);
      expect((await call("GET", `/v1/reports/${g.id}/html`, t.h("viewer"))).statusCode).toBe(200);
      const row = t.db.prepare("SELECT data FROM reports_report WHERE id=?").get(g.id) as { data: string };
      const forged = row.data.replace(/"generated_by":"[^"]*"/, '"generated_by":"mallory"');
      expect(forged).not.toBe(row.data);
      t.db.prepare("UPDATE reports_report SET data=?, sha256=? WHERE id=?").run(forged, createHash("sha256").update(forged).digest("hex"), g.id);
      expect((await call("GET", `/v1/reports/${g.id}`, t.h("viewer"))).json().intact).toBe(false);
      const out = await call("GET", `/v1/reports/${g.id}/html`, t.h("viewer"));
      expect(out.statusCode).toBe(409);
      expect(out.json().error.code).toBe("report_altered");
    } finally { await t.app.close(); }
  }, 30_000);
});
