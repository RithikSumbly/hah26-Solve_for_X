/**
 * The front server. It picks the tenant for a request, then hands the raw request to that tenant's app (`app.routing(req, res)` on a
 * non-listening Fastify instance), so no body is read or changed on the way. It serves the platform plane itself and the console.
 *
 * Which tenant: from the credential only. A bearer key's id maps to exactly one tenant through the credential index; a session cookie
 * maps through the index (filled when a tenant's app sets a session cookie). A header, a path or a query never moves a credential to
 * another tenant. Requests that carry no credential yet (sign-in, invite redemption, health) name their tenant with X-Mithridate-Tenant.
 */
import { createHash, randomUUID } from "node:crypto";
import http from "node:http";
import https from "node:https";
import fastify, { type FastifyInstance } from "fastify";
import { registerConsole } from "../console-static.ts";
import type { Config } from "../config.ts";
import { applyServerTimeouts } from "../http-timeouts.ts";
import { RateLimiter } from "../limits.ts";
import { VERSION } from "../app.ts";
import { PlatformError, PLATFORM_KEY_ROLES, type TenantHost } from "./host.ts";
import { TENANT_ID } from "./store.ts";

export const TENANT_HEADER = "x-mithridate-tenant";
const SESSION_COOKIES = ["__Host-mth_session", "mth_session"];
const KEY_ID = /^mth_([0-9a-f]{10})_[A-Za-z0-9_-]{20,64}$/;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

type Raw = http.IncomingMessage;
type Res = http.ServerResponse;
type Routing = (req: Raw, res: Res) => void;

function send(res: Res, status: number, body: unknown, headers: Record<string, string | string[]> = {}): void {
  const text = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8", "content-length": Buffer.byteLength(text), "cache-control": "no-store",
    "x-content-type-options": "nosniff", "referrer-policy": "no-referrer", "content-security-policy": "default-src 'none'; frame-ancestors 'none'", ...headers,
  });
  res.end(text);
}

const failure = (res: Res, status: number, code: string, message: string, rid: string, headers: Record<string, string | string[]> = {}) =>
  send(res, status, { error: { code, message, request_id: rid } }, { "x-request-id": rid, ...headers });

function cookieValue(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim() || null;
  }
  return null;
}

function sessionTokenOf(req: Raw): string | null {
  for (const n of SESSION_COOKIES) {
    const v = cookieValue(req.headers.cookie, n);
    if (v) return v;
  }
  return null;
}

/** The static console, served once for all tenants by a bare Fastify instance (no tenant, no data). */
async function consoleShell(cfg: Config): Promise<{ app: FastifyInstance; routing: Routing }> {
  const app = fastify({ logger: false });
  const limiter = new RateLimiter(cfg.publicRateLimitPerMinute * 10);
  app.addHook("onRequest", async (req, reply) => {
    const w = limiter.take(req.ip);
    if (w) { reply.header("retry-after", String(w)); return reply.status(429).send({ error: { code: "rate_limited", message: `Too many requests from this address. Wait ${w} s.`, request_id: req.id } }); }
  });
  app.addHook("onSend", async (_req, reply, payload) => {
    if (!reply.hasHeader("cache-control")) reply.header("cache-control", "no-store");
    reply.header("x-content-type-options", "nosniff");
    reply.header("referrer-policy", "no-referrer");
    if (!reply.hasHeader("content-security-policy")) reply.header("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
    return payload;
  });
  app.setNotFoundHandler((req, reply) => reply.status(404).send({ error: { code: "not_found", message: "Not found.", request_id: req.id } }));
  registerConsole(app, cfg);
  await app.ready();
  return { app, routing: (app as unknown as { routing: Routing }).routing };
}

async function readJson(req: Raw, limit = 65_536): Promise<unknown> {
  const parts: Buffer[] = [];
  let size = 0;
  for await (const c of req) {
    size += (c as Buffer).length;
    if (size > limit) throw new PlatformError(413, "too_large", `Too large. Limit is ${limit} bytes.`);
    parts.push(c as Buffer);
  }
  const s = Buffer.concat(parts).toString("utf8").trim();
  if (!s) return {};
  try { return JSON.parse(s); } catch { throw new PlatformError(400, "bad_json", "Rejected. Not valid JSON."); }
}

function strictBody(b: unknown, allowed: Record<string, "string" | "number">, required: string[]): Record<string, string | number> {
  if (!b || typeof b !== "object" || Array.isArray(b)) throw new PlatformError(400, "rejected", "Rejected. The body is a JSON object.");
  const out: Record<string, string | number> = {};
  for (const [k, v] of Object.entries(b)) {
    if (!(k in allowed)) throw new PlatformError(400, "rejected", `Rejected. Unknown field ${k.slice(0, 40)}.`);
    if (typeof v !== allowed[k]) throw new PlatformError(400, "rejected", `Rejected. ${k} is a ${allowed[k]}.`);
    out[k] = v as string | number;
  }
  for (const k of required) if (out[k] === undefined) throw new PlatformError(400, "rejected", `Rejected. ${k} is required.`);
  return out;
}

export interface Front {
  server: http.Server | https.Server;
  /** The handler (for tests that call it without a socket). */
  handle(req: Raw, res: Res): void;
  listen(host: string, port: number): Promise<number>;
  close(): Promise<void>;
}

export async function createFront(host: TenantHost, cfg: Config, opts: { https?: { cert: string | Buffer; key: string | Buffer } } = {}): Promise<Front> {
  const store = host.store;
  const shell = await consoleShell(cfg);
  const failIp = new RateLimiter(30, { maxIds: 50_000 });
  const sessionTtl = cfg.sessionAbsoluteS;

  // ---- the platform plane ----------------------------------------------------------------------------------------------
  const tenantView = (t: { id: string; name: string; status: string; created_at: string; suspended_at: string | null }) => ({
    id: t.id, name: t.name, status: t.status, state: host.state(t.id), created_at: t.created_at, suspended_at: t.suspended_at, ...(host.failure(t.id) ? { reason: host.failure(t.id) } : {}),
  });

  async function platform(req: Raw, res: Res, rid: string): Promise<void> {
    const url = new URL(req.url ?? "/", "http://x");
    const p = url.pathname.replace(/\/+$/, "") || "/";
    const method = req.method ?? "GET";
    if (method === "GET" && p === "/v1/platform/mode") return send(res, 200, { platform: true }, { "x-request-id": rid });
    const m = /^Bearer (\S{1,200})$/.exec(String(req.headers.authorization ?? ""));
    const ip = req.socket.remoteAddress ?? "unknown";
    const key = store.checkPlatformToken(m?.[1]);
    if (!key) {
      // Any other credential, a tenant key included, is refused the same way: the platform plane knows only platform keys.
      const w = failIp.take(ip);
      if (w) return failure(res, 429, "rate_limited", `Too many failed attempts from this address. Wait ${w} s.`, rid, { "retry-after": String(w) });
      return failure(res, 401, "unauthorized", "No valid platform key. Not admitted.", rid);
    }
    const actor = `platform:${key.label}`;
    const idRoute = /^\/v1\/platform\/tenants\/([^/]+)(?:\/(suspend|resume|keys|people\/invite))?$/.exec(p);
    try {
      if (p === "/v1/platform/tenants" && method === "GET") return send(res, 200, { tenants: store.tenants().map(tenantView), max: host.max }, { "x-request-id": rid });
      if (p === "/v1/platform/tenants" && method === "POST") {
        const b = strictBody(await readJson(req), { id: "string", name: "string" }, ["id"]);
        const id = String(b.id);
        const name = String(b.name ?? id).slice(0, 80) || id;
        const t = await host.createTenant(id, name, actor);
        return send(res, 201, tenantView(t), { "x-request-id": rid });
      }
      if (p === "/v1/platform/ledger/verify" && method === "GET") return send(res, 200, store.verify(), { "x-request-id": rid });
      if (idRoute) {
        const id = decodeURIComponent(idRoute[1]!);
        const sub = idRoute[2];
        if (!TENANT_ID.test(id) || !store.tenant(id)) return failure(res, 404, "not_found", "Not found.", rid);
        if (!sub && method === "GET") return send(res, 200, tenantView(store.tenant(id)!), { "x-request-id": rid });
        if ((sub === "suspend" || sub === "resume") && method === "POST") {
          await readJson(req);
          const t = await host.setStatus(id, sub === "suspend" ? "suspended" : "active", actor);
          return send(res, 200, tenantView(t), { "x-request-id": rid });
        }
        if (sub === "keys" && method === "POST") {
          const b = strictBody(await readJson(req), { role: "string", label: "string", expires_days: "number" }, ["role", "label"]);
          const days = b.expires_days === undefined ? undefined : Number(b.expires_days);
          if (days !== undefined && !(days > 0 && days <= 3650)) throw new PlatformError(400, "rejected", "Rejected. expires_days is above 0 and at most 3650.");
          const k = host.createKey(id, String(b.role), String(b.label), actor, { expiresDays: days });
          return send(res, 201, { tenant: id, token: k.token, ref: k.ref, role: k.role, label: k.label, expires_at: k.expires_at, note: "Shown once. Stored only as a hash." }, { "x-request-id": rid });
        }
        if (sub === "people/invite" && method === "POST") {
          const b = strictBody(await readJson(req), { person: "string", display: "string" }, ["person"]);
          const out = await host.inviteFirstAdmin(id, String(b.person), b.display === undefined ? undefined : String(b.display), actor);
          return send(res, 201, { tenant: id, ...out }, { "x-request-id": rid });
        }
      }
      return failure(res, 404, "not_found", "Not found.", rid);
    } catch (err) {
      if (err instanceof PlatformError) return failure(res, err.status, err.code, err.message, rid);
      host.o.log?.error({ err: (err as Error).message }, "Platform plane error.");
      return failure(res, 500, "internal", `Failed. Logged under request ${rid}.`, rid);
    }
  }

  // ---- tenant selection ------------------------------------------------------------------------------------------------
  type Pick = { id: string; via: "key" | "session" | "header" } | { refuse: { status: number; code: string; message: string; headers?: Record<string, string | string[]> } } | null;

  function pick(req: Raw): Pick {
    const m = /^Bearer (\S{1,200})$/.exec(String(req.headers.authorization ?? ""));
    const hdrRaw = req.headers[TENANT_HEADER];
    const hdr = typeof hdrRaw === "string" && hdrRaw ? hdrRaw : null;
    if (m) {
      // A bearer token decides. One that is not a tenant key (a platform key, junk) belongs to no tenant.
      const k = KEY_ID.exec(m[1]!);
      const tenant = k ? host.tenantOfKey(k[1]!) : null;
      if (!tenant) return { refuse: { status: 401, code: "unauthorized", message: "No valid key. Not admitted." } };
      return { id: tenant, via: "key" };
    }
    const tok = sessionTokenOf(req);
    const viaSession = tok ? store.tenantOfSession(sha(tok)) : null;
    if (viaSession) {
      if (hdr && hdr !== viaSession) {
        const expire = SESSION_COOKIES.map((n) => `${n}=; Path=/; Max-Age=0; HttpOnly; SameSite=Strict`);
        return { refuse: { status: 409, code: "tenant_mismatch", message: "Refused. This browser holds a session for another tenant. Sign out of it first, then sign in to the tenant you named.", headers: { "set-cookie": expire } } };
      }
      return { id: viaSession, via: "session" };
    }
    if (hdr) {
      if (!TENANT_ID.test(hdr) || !store.tenant(hdr)) return { refuse: { status: 404, code: "unknown_tenant", message: "Not found. No such tenant." } };
      return { id: hdr, via: "header" };
    }
    return null;
  }

  /** Learns session cookies from what a tenant's app sets, so the index can route the next request. The tenant still checks every session itself. */
  function watch(res: Res, req: Raw, tenant: string): void {
    const original = res.writeHead.bind(res) as (...a: unknown[]) => Res;
    const old = sessionTokenOf(req);
    (res as unknown as { writeHead: (...a: unknown[]) => Res }).writeHead = (...args: unknown[]): Res => {
      try {
        const hs = args.find((a) => a && typeof a === "object" && !Array.isArray(a)) as Record<string, unknown> | undefined;
        const raw = hs ? (hs["set-cookie"] ?? hs["Set-Cookie"]) : undefined;
        const cookies = ([] as unknown[]).concat(raw ?? res.getHeader("set-cookie") ?? []).map(String);
        for (const c of cookies) {
          const [pair = ""] = c.split(";");
          const i = pair.indexOf("=");
          const name = pair.slice(0, i).trim();
          const val = pair.slice(i + 1).trim();
          if (!SESSION_COOKIES.includes(name)) continue;
          if (val && !/max-age=0/i.test(c)) store.indexSession(sha(val), tenant, sessionTtl);
          else if (old) store.dropSession(sha(old));
        }
      } catch { /* the index is a routing aid; a failure here never blocks the response */ }
      return original(...args);
    };
  }

  function handle(req: Raw, res: Res): void {
    const rid = randomUUID();
    const path = (req.url ?? "/").split("?")[0]!;
    void (async () => {
      try {
        if (path === "/v1/platform" || path.startsWith("/v1/platform/")) return await platform(req, res, rid);
        const got = pick(req);
        if (got && "refuse" in got) return failure(res, got.refuse.status, got.refuse.code, got.refuse.message, rid, got.refuse.headers);
        if (!got) {
          if ((path === "/healthz" || path === "/readyz") && req.method === "GET") return send(res, 200, path === "/healthz" ? { ok: true, ready: host.runningCount() > 0, version: VERSION, platform: true } : { ready: true }, { "x-request-id": rid });
          if (path.startsWith("/v1/") || path === "/v1") return failure(res, 400, "tenant_required", "Rejected. Name the tenant with the X-Mithridate-Tenant header, or send a key or session of one.", rid);
          return shell.routing(req, res);
        }
        const t = store.tenant(got.id);
        if (!t) return failure(res, 401, "unauthorized", "No valid key. Not admitted.", rid);
        if (t.status === "suspended") return failure(res, 403, "tenant_suspended", "Refused. This tenant is suspended. Its keys and sessions are refused until the operator resumes it.", rid);
        const run = host.get(got.id);
        if (!run) return failure(res, 503, "tenant_unavailable", "Not available. This tenant's service is not running.", rid, { "retry-after": "5" });
        res.setHeader("x-mithridate-tenant", got.id);
        watch(res, req, got.id);
        (run.app as unknown as { routing: Routing }).routing(req, res);
      } catch (err) {
        host.o.log?.error({ err: (err as Error).message }, "Front error.");
        if (!res.headersSent) failure(res, 500, "internal", `Failed. Logged under request ${rid}.`, rid);
        else res.end();
      }
    })();
  }

  const server = opts.https ? https.createServer(opts.https, handle) : http.createServer(handle);
  // The same request, header and keep-alive limits as a single-tenant service (src/http-timeouts.ts), so a held or
  // trickled body is cut off here too before it reaches a tenant's app.
  applyServerTimeouts(server, cfg.timeouts);
  return {
    server, handle,
    listen: (h, port) => new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, h, () => resolve((server.address() as { port: number }).port));
    }),
    close: async () => {
      await new Promise<void>((r) => { server.close(() => r()); server.closeAllConnections?.(); });
      await shell.app.close();
    },
  };
}

export { PLATFORM_KEY_ROLES };
