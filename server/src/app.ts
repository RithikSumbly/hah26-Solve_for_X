import Fastify, { type FastifyInstance, type FastifyRequest } from "fastify";
import swagger from "@fastify/swagger";
import { randomUUID } from "node:crypto";
import { Authenticator, actorOf, registerKeySealer, roleAtLeast, type Principal, type Role } from "./auth.ts";
import { AuthSeam, type StepUpAction } from "./auth-seam.ts";
import { FeatureBus } from "./features/bus.ts";
import { FeatureRuntime } from "./features/loader.ts";
import { registerConsole } from "./console-static.ts";
import { TenantRouter } from "./tenant.ts";
import { describeDefinition } from "./canary.ts";
import { LastUsed, registerDashboard } from "./dashboard.ts";
import type { Config } from "./config.ts";
import { Store, type Db } from "./db.ts";
import { defaultEngineEntry, loadEngine, type ApprovalToken, type Engine } from "./engine-adapter.ts";
import { IngestError } from "./ingest.ts";
import { RateLimiter } from "./limits.ts";
import type { ScoringSource } from "./scoring.ts";
import { Service, ServiceError, type Ring } from "./service.ts";
import { KeyRing, keyIdOf, type TrustedKey } from "./signing.ts";
import { trustFunction } from "./trusted-proxies.ts";
import { fastifyTimeouts, watchBody } from "./http-timeouts.ts";
import { StreamSlots, streamResponse } from "./sse.ts";
import { escapeMarkdownOutsideCode } from "./text.ts";
import { Webhooks } from "./webhook.ts";

declare module "fastify" {
  interface FastifyRequest { principal?: Principal }
  interface FastifyContextConfig { role?: Role | "any"; static?: boolean; rawBody?: boolean }
}

export const VERSION = "0.2.0";

export interface AppOptions {
  db: Db;
  cfg: Config;
  /** Engine module path. Omitted: MITHRIDATE_ENGINE_ENTRY or engine/src/index.ts. null: run without an engine. */
  engineEntry?: string | null;
  /** Baseline and existing ruleset for the workers. Omitted: the corpus and rules directories from the config. */
  source?: ScoringSource;
  /** Deployment signing seed (hex). null: not ready. */
  signingKey: string | null;
  signingKeyReason?: string | null;
  trustedKeys?: TrustedKey[];
  /** The root seed's own public key as a legacy certificate key (certificates signed before round 5). Omitted: not trusted. */
  legacyCertKey?: { notAfter: string | null };
  fetchImpl?: typeof fetch;
  logger?: boolean;
  https?: { cert: string | Buffer; key: string | Buffer };
  /** Folder holding the feature folders. Omitted: src/features. Tests point it at a scratch folder. */
  featuresDir?: string;
}

const obj = { type: "object", additionalProperties: true } as const;
const okObj = { 200: { description: "OK", ...obj } } as const;
const idParam = { type: "object", properties: { id: { type: "string", maxLength: 80 } }, required: ["id"] } as const;
/** Newest events searched when an event filter reads the body (host, image, text). */
const EVENT_FILTER_WINDOW = 20_000;
/** The deepest offset a filtered ledger page may ask for, and the cap of the match count. */
const LEDGER_MAX_FROM = 10_000;
const strictBody = (props: Record<string, unknown>, required: string[] = []) => ({ type: "object", additionalProperties: false, properties: props, required }) as const;
const PUBLIC = { security: [] as never[] };
const reasonProp = { type: "string", maxLength: 500 } as const;
const ticketProp = { type: "string", maxLength: 64 } as const;
const HEX64 = { type: "string", pattern: "^[0-9a-f]{64}$" } as const;
const approvalSchema = {
  type: "object",
  additionalProperties: false,
  required: ["approver", "ticket", "ruleId", "ruleSha256", "ring", "issuedAt", "expiresAt", "signature", "approverKey", "nonce", "certificateSha256", "fromRing"],
  properties: {
    approver: { type: "string", maxLength: 64 }, approverRef: { type: "string", maxLength: 32 }, approverPerson: { type: "string", maxLength: 128 }, ticket: ticketProp, reason: reasonProp,
    ruleId: { type: "string", maxLength: 80 }, ruleSha256: HEX64, certificateSha256: HEX64, ring: { type: "string", enum: ["enforce"] },
    fromRing: { type: "string", maxLength: 16 }, nonce: { type: "string", pattern: "^[0-9a-f]{32}$" },
    canaryGroupSha256: { type: ["string", "null"], maxLength: 64 }, canaryHits: { type: "integer", minimum: 0 },
    issuedAt: { type: "string", maxLength: 40 }, expiresAt: { type: "string", maxLength: 40 }, approverKey: HEX64,
    signature: { type: "string", pattern: "^[0-9a-f]{128}$" },
  },
} as const;

export async function buildApp(o: AppOptions): Promise<{ app: FastifyInstance; svc: Service }> {
  const { cfg, db } = o;
  const app = Fastify({
    logger: o.logger === false ? false : {
      level: cfg.logLevel,
      redact: ["req.headers.authorization", "req.headers.cookie"],
      serializers: {
        req: (r) => ({ method: r.method, url: String(r.url).split("?")[0], id: r.id, ip: r.ip }),
      },
    },
    genReqId: () => randomUUID(),
    bodyLimit: cfg.bodyLimit,
    // M1: a held or trickled body is cut off (see http-timeouts.ts); Fastify's own default was none at all.
    ...fastifyTimeouts(cfg.timeouts),
    http: { connectionsCheckingInterval: 5000 },
    // MITHRIDATE_TRUST_PROXY=1: X-Forwarded-For counts only when the socket's peer is a trusted proxy (MITHRIDATE_TRUSTED_PROXIES, default the private and loopback ranges), and the client is the right-most entry that is not itself a trusted proxy. See trusted-proxies.ts.
    trustProxy: cfg.trustProxyHops ? trustFunction(cfg.trustedProxies) : cfg.trustProxy.length ? cfg.trustProxy : false,
    // Strict bodies: unknown keys are rejected, not silently removed; arrays are never coerced to strings.
    ajv: { customOptions: { removeAdditional: false, coerceTypes: true, allErrors: false } },
    ...(o.https ? { https: o.https } : {}),
  }) as unknown as FastifyInstance;
  (app.server as import("node:http").Server).headersTimeout = cfg.timeouts.headersMs;
  const log = {
    error: (x: object, m: string) => app.log.error(x, m),
    warn: (x: object, m: string) => app.log.warn(x, m),
    info: (x: object, m: string) => app.log.info(x, m),
  };

  let engine: Engine | null = null;
  let engineReason: string | null = null;
  const engineEntry = o.engineEntry === undefined ? defaultEngineEntry() : o.engineEntry;
  if (engineEntry) {
    const loaded = await loadEngine(engineEntry);
    engine = loaded.engine;
    engineReason = loaded.reason;
    if (!engine) app.log.warn({ reason: engineReason }, "Engine not loaded. Ingest answers 503 until it is.");
  } else {
    engineReason = "No engine configured.";
  }
  const keys = o.signingKey ? new KeyRing(o.signingKey, o.trustedKeys ?? [], o.legacyCertKey ? { legacyCertificate: o.legacyCertKey } : {}) : null;
  const store = new Store(db);
  const webhooks = new Webhooks(store, {
    url: cfg.sandbox ? null : cfg.webhookUrl, secret: cfg.sandbox ? null : cfg.webhookSecret, concurrency: cfg.webhookConcurrency, maxAttempts: cfg.webhookMaxAttempts,
    backoffBaseMs: cfg.webhookBackoffBaseMs, maxPending: cfg.webhookMaxPending,
    ...(o.fetchImpl ? { fetchImpl: o.fetchImpl } : {}), log: { warn: (x, m) => app.log.warn(x, m) },
  });
  const source: ScoringSource = o.source ?? { kind: "files", corpusDir: cfg.corpusDir, rulesDir: cfg.rulesDir };
  const svc = new Service({
    store, cfg, engine, engineReason, engineEntry: engineEntry ?? "", keys, keyReason: o.signingKeyReason ?? (o.signingKey ? null : "No signing key."), source, webhooks, log,
  });
  // Seams for the features (notes/SEAM.md): an event bus, extra credential providers and the step-up hook, and the tenant router.
  const bus = new FeatureBus(store, (x, m) => app.log.warn(x, m));
  svc.bus = bus;
  const authSeam = new AuthSeam();
  authSeam.humansExist = () => {
    try { return !!db.prepare("SELECT 1 x FROM identity_people WHERE automation=0 LIMIT 1").get(); } catch { return false; } // no table: no people
  };
  svc.approverCheck = (ref, person) => authSeam.approverCheck(ref, person);
  const router = new TenantRouter(svc);
  const svcFor = (req: { principal?: Principal | undefined }): Service => router.serviceFor(req.principal);
  if (keys) registerKeySealer(db, (m) => keys.keyRowMac(m));
  const auth = new Authenticator(db, {
    denied: (row) => svc.keyDenied(row),
    failPerMinutePerIp: cfg.authFailPerMinutePerIp, failPerMinutePerKey: cfg.authFailPerMinutePerKey, kdfConcurrency: cfg.kdfConcurrency, kdfQueue: cfg.kdfQueue,
  });
  const limiter = new RateLimiter(cfg.rateLimitPerMinute);
  const publicLimiter = new RateLimiter(cfg.publicRateLimitPerMinute);
  // The console's own files: a page load is a dozen requests, so this budget is ten times the public one (still per address).
  const staticLimiter = new RateLimiter(cfg.publicRateLimitPerMinute * 10);
  // Sandbox: every API call also counts against the client's address (the real one behind the proxy), whoever the session is.
  const addressLimiter = new RateLimiter(cfg.addressRateLimitPerMinute);
  // Sandbox: the data one address, and everyone together, may hand in (S2). Burst, then a slow refill; a clear refusal when it is used up.
  const sbx = cfg.sandbox ? cfg.sandboxIngest : null;
  const ingestAddr = sbx ? new RateLimiter(sbx.addressPerHour / 60, { burst: sbx.addressBurst }) : null;
  const ingestAll = sbx ? new RateLimiter(sbx.globalPerHour / 60, { burst: sbx.globalBurst }) : null;
  const slots = new StreamSlots(cfg);
  const lastUsed = new LastUsed(db);
  const features = new FeatureRuntime({ app, svc, store, db, cfg, bus, auth: authSeam, log: (l, x, m) => app.log[l](x, m), ...(o.featuresDir ? { dir: o.featuresDir } : {}) });

  await app.register(swagger, {
    openapi: {
      openapi: "3.1.0",
      info: {
        title: "Mithridate API",
        version: VERSION,
        description:
          "Immune system for detections. Ingest Sysmon event ID 1 telemetry, watch immune responses, release rules through rings (shadow, canary for a host group, enforce with a signed single-use approval), audit everything in a signed hash chain.",
      },
      components: { securitySchemes: { bearer: { type: "http", scheme: "bearer", description: "API key from `npm run keys -- create`. Roles: sensor (ingest only), viewer, analyst, approver, admin." } } },
      security: [{ bearer: [] }],
      tags: [
        { name: "ingest" }, { name: "responses" }, { name: "rules" }, { name: "approvals" }, { name: "audit" }, { name: "certificates" }, { name: "system" }, { name: "dashboard" },
      ],
    },
  });

  // ---- content types -------------------------------------------------------------------------------------------
  app.removeContentTypeParser("application/json");
  app.addContentTypeParser("application/json", { parseAs: "string" }, (_req, body, done) => {
    const s = String(body).trim();
    if (s === "") return done(null, {});
    try {
      done(null, JSON.parse(s));
    } catch {
      done(new ServiceError(400, "bad_json", "Rejected. Not valid JSON."), undefined);
    }
  });
  // Raw bytes only for a feature route that opted in (`rawBody: true`). Every other route refuses octet-stream as an unregistered
  // type does (415, "The request was not understood"), without reading the body. The limit is the route's own `bodyLimit`.
  app.addContentTypeParser("application/octet-stream", (req, payload, done) => {
    if (!req.routeOptions.config?.rawBody) {
      const e = Object.assign(new Error("Unsupported Media Type: application/octet-stream"), { code: "FST_ERR_CTP_INVALID_MEDIA_TYPE", statusCode: 415 });
      payload.resume();
      return done(e, undefined);
    }
    const limit = req.routeOptions.bodyLimit ?? cfg.bodyLimit;
    const tooLarge = () => new ServiceError(413, "too_large", `Too large. Limit is ${limit} bytes.`);
    const declared = Number(req.headers["content-length"]);
    if (Number.isFinite(declared) && declared > limit) { payload.resume(); return done(tooLarge(), undefined); }
    const parts: Buffer[] = [];
    let size = 0;
    let over = false;
    payload.on("data", (c: Buffer) => {
      if (over) return;
      size += c.length;
      if (size > limit) { over = true; parts.length = 0; done(tooLarge(), undefined); return; }
      parts.push(c);
    });
    payload.on("error", (e) => { if (!over) { over = true; done(e, undefined); } });
    payload.on("end", () => { if (!over) done(null, Buffer.concat(parts, size)); });
  });
  app.addContentTypeParser(["application/x-ndjson", "application/jsonl", "text/plain"], { parseAs: "string" }, (_req, body, done) => done(null, body));

  // ---- hooks ---------------------------------------------------------------------------------------------------
  app.addHook("onRequest", async (req, reply) => {
    reply.header("x-request-id", req.id);
    // A body that stalls or drags is cut off. A raw upload route (up to 8 MiB a chunk) gets the whole-request limit instead of the short body limit.
    if (req.headers["content-length"] !== undefined || req.headers["transfer-encoding"] !== undefined) {
      const t = cfg.timeouts;
      watchBody(req.raw, reply.raw, t.bodyStallMs, req.routeOptions.config?.rawBody ? t.requestMs : t.bodyMs);
    }
    const role = req.routeOptions.config?.role;
    if (!role) {
      const w = (req.routeOptions.config?.static ? staticLimiter : publicLimiter).take(req.ip);
      if (w) throw new ServiceError(429, "rate_limited", `Too many requests from this address. Wait ${w} s.`, w);
      return;
    }
    if (addressLimiter.enabled) {
      const w = addressLimiter.take(req.ip);
      if (w) throw new ServiceError(429, "rate_limited", `Too many requests from this address. Wait ${w} s.`, w);
    }
    const m = /^Bearer (\S{1,200})$/.exec(req.headers.authorization ?? "");
    let p: Principal | null = null;
    if (!m && authSeam.providers.length) {
      // No bearer key: a registered provider (a session, for instance) may recognise the request.
      for (const prov of authSeam.providers) {
        const got = await prov.authenticate(req);
        if (!got) continue;
        if (!got.ok) throw new ServiceError(got.status, got.code, got.message);
        p = got.principal;
        break;
      }
    }
    if (!p) {
      const r = await auth.verify(m?.[1], req.ip);
      if (!r.ok) throw new ServiceError(r.status, r.status === 401 ? "unauthorized" : r.status === 429 ? "rate_limited" : "busy", r.message, r.retryAfter);
      p = r.principal;
    }
    const wait = limiter.take(p.ref);
    if (wait) throw new ServiceError(429, "rate_limited", `Too many requests. Wait ${wait} s.`, wait);
    lastUsed.touch(p.ref);
    if (p.role === "sensor") svc.noteBeat(p.ref);
    if (role !== "any" && !roleAtLeast(p.role, role)) throw new ServiceError(403, "forbidden", `Not allowed. This needs ${role}, the key is ${p.role}.`);
    req.principal = p;
  });
  app.addHook("preValidation", async (req) => {
    if (req.method === "POST" && req.body === undefined) req.body = {};
    if (ingestAddr && ingestAll && req.method === "POST") {
      const path = req.url.split("?")[0];
      const declared = path === "/v1/onboarding/imports" ? Number((req.body as { size?: unknown } | null)?.size) : path === "/v1/events" ? Number(req.headers["content-length"]) : 0;
      if (Number.isFinite(declared) && declared > 0) {
        const mb = (n: number) => `${Math.round(n / 1_048_576)} MB`;
        const every = cfg.sandboxResetHours === 1 ? "every hour" : `every ${cfg.sandboxResetHours} hours`;
        const a = ingestAddr.take(req.ip, declared);
        if (a) throw new ServiceError(429, "sandbox_budget", `Not stored. This public sandbox takes about ${mb(sbx!.addressPerHour)} an hour from one address (${mb(sbx!.addressBurst)} at first), and yours is used up. Try again in ${a} s. Everything resets ${every} anyway.`, a);
        const g = ingestAll.take("all", declared);
        if (g) { ingestAddr.refund(req.ip, declared); throw new ServiceError(429, "sandbox_budget", `Not stored. This public sandbox has taken all the data it accepts from everyone for now. Try again in ${g} s. Everything resets ${every} anyway.`, g); }
      }
    }
    // The CSRF hook point: checks registered by a credential feature run on every unsafe method.
    if (authSeam.unsafeChecks.length && req.method !== "GET" && req.method !== "HEAD" && req.method !== "OPTIONS") {
      for (const check of authSeam.unsafeChecks) await check(req);
    }
  });
  app.addHook("onSend", async (_req, reply, payload) => {
    // The console's own routes set their policy before this hook; every other response keeps the blanket one.
    if (!reply.hasHeader("cache-control")) reply.header("cache-control", "no-store");
    reply.header("x-content-type-options", "nosniff");
    if (!reply.hasHeader("content-security-policy")) reply.header("content-security-policy", "default-src 'none'; frame-ancestors 'none'");
    reply.header("referrer-policy", "no-referrer");
    if (o.https) reply.header("strict-transport-security", "max-age=31536000");
    return payload;
  });
  app.setErrorHandler((err: Error & { statusCode?: number; code?: string; validation?: unknown }, req, reply) => {
    const fail = (status: number, code: string, message: string) => reply.status(status).send({ error: { code, message, request_id: req.id } });
    if (err instanceof ServiceError) {
      if (err.retryAfter) reply.header("retry-after", String(err.retryAfter));
      return err.details
        ? reply.status(err.status).send({ error: { code: err.code, message: err.message, request_id: req.id, details: err.details } })
        : fail(err.status, err.code, err.message);
    }
    if (err instanceof IngestError) return fail(400, "rejected", err.line ? `Line ${err.line}. ${err.message}` : err.message);
    if (err.validation) return fail(400, "rejected", `Rejected. ${err.message}.`);
    if (err.code === "FST_ERR_CTP_BODY_TOO_LARGE" || err.statusCode === 413) return fail(413, "too_large", `Too large. Limit is ${cfg.bodyLimit} bytes.`);
    if (err.statusCode && err.statusCode < 500) return fail(err.statusCode, "rejected", "Rejected. The request was not understood.");
    req.log.error({ err: err.message, stack: err.stack }, "Unhandled error.");
    return fail(500, "internal", `Failed. Logged under request ${req.id}.`);
  });
  app.setNotFoundHandler((req, reply) => reply.status(404).send({ error: { code: "not_found", message: "Not found.", request_id: req.id } }));

  const cfgRole = (role: Role) => ({ config: { role } });
  /** The step-up hook: passes unless a feature installed a policy (the identity feature does). A refusal is the policy's own words. */
  const stepUp = async (req: FastifyRequest, action: StepUpAction, ruleId: string): Promise<void> => {
    const r = await authSeam.stepUp(action, req.principal!, { ruleId, req });
    if (!r.ok) throw new ServiceError(r.status, r.code, r.message);
  };
  const principal = (req: { principal?: Principal }) => req.principal!;

  // ---- system --------------------------------------------------------------------------------------------------
  app.get("/healthz", { schema: { tags: ["system"], summary: "Liveness: the process answers. No detail without a key.", ...PUBLIC, response: okObj } }, async () => ({
    ok: true, ready: svc.ready, version: VERSION,
  }));
  app.get("/readyz", { schema: { tags: ["system"], summary: "Readiness: 200 only when events can be scored; 503 otherwise", ...PUBLIC } }, async (_req, reply) => {
    if (svc.ready) return { ready: true };
    reply.status(503);
    return { ready: false, message: "Not ready. A viewer key reads the reason at GET /v1/status." };
  });
  const SCOPES: Record<Role, string[]> = {
    sensor: ["events:write"],
    viewer: ["read"],
    analyst: ["read", "events:write", "rules:change", "retrohunt:run"],
    approver: ["read", "events:write", "rules:change", "retrohunt:run", "approvals:issue", "rules:restore"],
    admin: ["read", "events:write", "rules:change", "retrohunt:run", "approvals:issue", "rules:restore", "admin:status"],
  };
  app.get("/v1/whoami", {
    config: { role: "any" },
    schema: {
      tags: ["system"], summary: "The calling key's own identity (any role): person, role, opaque key id, scopes, expiry. Never key material.",
      description: "Any authenticated key may call it, including sensor keys. `key_id` is the opaque key ref (k_...), never the secret and never the key id inside the token. `person` is null for sensor keys (machine identities). `scopes` lists what the role allows. A client that must not run with an approver key (the MCP server) reads `role` here and refuses.",
      response: { 200: { description: "OK", type: "object", additionalProperties: false, properties: {
        person: { type: ["string", "null"] }, role: { type: "string", enum: ["sensor", "viewer", "analyst", "approver", "admin"] }, key_id: { type: "string" },
        scopes: { type: "array", items: { type: "string" } }, expires_at: { type: ["string", "null"] },
        tenant: { type: "string", description: "Platform mode only: the tenant this key belongs to." },
      }, required: ["person", "role", "key_id", "scopes", "expires_at"] } },
    },
  }, async (req) => {
    const p = principal(req);
    const k = db.prepare("SELECT expires_at FROM api_keys WHERE ref=?").get(p.ref) as { expires_at: string | null } | undefined;
    return { person: p.person, role: p.role, key_id: p.ref, scopes: SCOPES[p.role], expires_at: k?.expires_at ?? null, ...(cfg.tenantId ? { tenant: cfg.tenantId } : {}) };
  });
  app.get("/v1/status", { ...cfgRole("viewer"), schema: { tags: ["system"], summary: "Service status in detail (paths reduced to file names; admin sees the raw reason)", response: okObj } }, async (req) => {
    const p = principal(req);
    const svc = svcFor(req);
    const admin = roleAtLeast(p.role, "admin");
    const count = (sql: string) => (db.prepare(sql).get() as { c: number }).c;
    const def = svc.deploymentCanary;
    return {
      ready: svc.ready,
      reason: svc.ready ? null : svc.notReadyReason,
      ...(admin && !svc.ready ? { reason_raw: svc.rawNotReadyReason } : {}),
      version: VERSION,
      engine: engine ? "loaded" : "missing",
      baseline: svc.stats,
      analysis: svc.analysis?.load ?? null,
      responses: {
        workers: cfg.maxConcurrentResponses,
        queued: count("SELECT COUNT(*) c FROM responses WHERE status='queued'"),
        running: count("SELECT COUNT(*) c FROM responses WHERE status='running'"),
        deferred_events: count("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred'"),
        deferred_requeued: count("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred' AND releases>=1"),
        deferred_oldest_s: svc.oldestDeferredS(),
        max_queued: cfg.maxQueuedResponses,
      },
      webhook: webhooks.enabled ? webhooks.backlog : "off",
      storage: { bytes: svc.storageBytes(), max_bytes: cfg.maxDbBytes || null, retention_days: cfg.retentionDays || null },
      ledger: svc.ledger ? {
        unsigned_entries: svc.ledgerUnsigned.length, entries: svc.ledger.size,
        chain: { ok: !svc.chainProblem, reason: svc.chainProblem?.reason ?? null, first_bad: svc.chainProblem?.first_bad ?? null, checked_at: svc.chainCheckedAt, promotions_held: !!svc.chainProblem, accepted_breaks: svc.ledger.breaksAccepted },
        migration: svc.ledger.migrationAnchor ? { seq: svc.ledger.migrationAnchor.seq, kind: svc.ledger.migrationAnchor.kind, problem: svc.ledger.migrationProblem } : { seq: null, kind: null, problem: svc.ledger.migrationProblem }, head: svc.ledger.headEntry ? { seq: svc.ledger.headEntry.seq, hash: svc.ledger.headEntry.hash } : null } : null,
      legacy_certificates: svc.legacyStatus(),
      features: features.status(),
      canary_group: def ? { ...(admin ? { hosts: def.hosts } : { hosts_count: def.hosts.length }), percent: def.percent, sha256: def.sha256, description: describeDefinition(def) } : null,
      streams_open: slots.open,
      budgets: { event_ms: cfg.eventBudgetMs, request_ms: cfg.requestBudgetMs, response_ms: cfg.responseBudgetMs, canary_dwell_s: cfg.canaryDwellS, approval_ttl_s: cfg.approvalTtlS },
      ...(admin ? { auth: auth.stats } : {}),
    };
  });

  // The console asks this on every start. A single-tenant service says platform mode is off; in platform mode the front server answers before a request reaches here, with { platform: true }.
  app.get("/v1/platform/mode", { schema: { tags: ["system"], summary: "Whether this address serves several tenants (public; a single-tenant service says false)", ...PUBLIC, response: { 200: { type: "object", additionalProperties: false, required: ["platform"], properties: { platform: { type: "boolean" } } } } } }, async () => ({ platform: false }));

  app.get("/v1/keys/public", { schema: { tags: ["certificates"], summary: "Ed25519 public keys: certificates, approvals, ledger, plus trusted keys for rotation", ...PUBLIC, response: okObj } }, async () => {
    if (!keys) throw new ServiceError(503, "not_ready", "Not ready. No signing key loaded.");
    return { algorithm: "Ed25519", public_key_hex: keys.certificatePublic, key_id: keyIdOf(keys.certificatePublic), keys: keys.publicKeys() };
  });

  // ---- ingest --------------------------------------------------------------------------------------------------
  app.post("/v1/events", {
    ...cfgRole("sensor"),
    schema: {
      tags: ["ingest"], summary: "Ingest Sysmon event ID 1 (JSON lines, JSON array, one object; normalised or Winlogbeat)",
      description: `Body limit ${cfg.bodyLimit} bytes, ${cfg.maxEventsPerRequest} events per request. Atomic: one bad line rejects the request. Fields over ${cfg.maxFieldChars} characters are cut and the cut is recorded as a finding. Every event is analysed in a worker under a ${cfg.eventBudgetMs} ms budget; an event over budget is held as a finding (disposition quarantined), never filed as normal. 503 with Retry-After when the analysis queue is full; novel events beyond the response queue are deferred, not dropped. Send an Idempotency-Key header (1 to 128 characters of letters, digits and . _ : ~ -) to make a retry safe: the server assigns event ids, so a batch whose answer was lost (a crash, a dropped connection) is stored twice unless it is sent again with the same key, which returns the original answer with the header Idempotent-Replayed: true. The same key with a different body is refused with 422.`,
      response: { 202: { description: "Accepted", ...obj } },
    },
  }, async (req, reply) => {
    const len = Number(req.headers["content-length"]);
    const bytes = Number.isFinite(len) && len > 0 ? len : Buffer.byteLength(typeof req.body === "string" ? req.body : JSON.stringify(req.body ?? ""));
    const raw = req.headers["idempotency-key"];
    const idem = Array.isArray(raw) ? raw[0] : raw;
    if (idem !== undefined && !/^[A-Za-z0-9._:~-]{1,128}$/.test(idem)) throw new ServiceError(400, "rejected", "Rejected. Idempotency-Key must be 1 to 128 characters of letters, digits and . _ : ~ -");
    let out: Awaited<ReturnType<Service["ingest"]>>;
    try {
      out = await svcFor(req).ingest(principal(req), req.body, req.id, bytes, idem ?? null);
    } catch (err) {
      if (err instanceof IngestError) bus.emit("ingest.rejected", { key_ref: principal(req).ref, reason: err.message.slice(0, 200), count: 1 });
      throw err;
    }
    reply.status(202);
    if (out.idempotent_replay) reply.header("idempotent-replayed", "true");
    return out;
  });

  app.get("/v1/events", {
    ...cfgRole("viewer"),
    schema: {
      tags: ["ingest"], summary: "Stored events, newest first, filterable by disposition",
      querystring: { type: "object", properties: { disposition: { type: "string", maxLength: 32 }, before: { type: "integer", minimum: 1 }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, host: { type: "string", minLength: 1, maxLength: 255 }, image: { type: "string", minLength: 1, maxLength: 512 }, text: { type: "string", minLength: 1, maxLength: 200 }, since: { type: "string", format: "date-time", maxLength: 40 } } },
      response: okObj,
    },
  }, async (req) => {
    const q = req.query as { disposition?: string; before?: number; limit?: number; host?: string; image?: string; text?: string; since?: string };
    const where: string[] = [];
    const args: (string | number)[] = [];
    if (q.disposition) { where.push("disposition=?"); args.push(q.disposition); }
    if (q.before) { where.push("seq<?"); args.push(q.before); }
    // Filters on the event body: bound values only, case-insensitive substring (instr, so % and _ are plain characters), over the newest EVENT_FILTER_WINDOW events.
    if (q.since) { const t = Date.parse(q.since); if (!Number.isFinite(t)) throw new ServiceError(400, "rejected", "Rejected. since is not a date-time."); where.push("received_at>=?"); args.push(new Date(t).toISOString()); }
    if (q.host) { where.push("instr(lower(COALESCE(json_extract(json,'$.Computer'),'')), lower(?))>0"); args.push(q.host); }
    if (q.image) { where.push("instr(lower(COALESCE(json_extract(json,'$.Image'),'')), lower(?))>0"); args.push(q.image); }
    if (q.text) { where.push("instr(lower(json), lower(?))>0"); args.push(q.text); }
    const bodyFilter = !!(q.host || q.image || q.text);
    const rows = db.prepare(`SELECT seq, id, received_at, disposition, response_id, findings, injection FROM ${bodyFilter ? "(SELECT * FROM events ORDER BY seq DESC LIMIT " + EVENT_FILTER_WINDOW + ")" : "events"} ${where.length ? "WHERE " + where.join(" AND ") : ""} ORDER BY seq DESC LIMIT ?`).all(...args, q.limit ?? 50) as Record<string, unknown>[];
    return {
      events: rows.map((r) => ({
        cursor: r.seq, id: r.id, received_at: r.received_at, disposition: r.disposition, response_id: r.response_id,
        findings: JSON.parse(String(r.findings ?? "[]")).length + JSON.parse(String(r.injection ?? "[]")).length,
      })),
    };
  });

  app.get("/v1/events/:id", { ...cfgRole("viewer"), schema: { tags: ["ingest"], summary: "One stored event with its disposition and findings", params: idParam, response: okObj } }, async (req) => {
    const { id } = req.params as { id: string };
    const r = db.prepare("SELECT * FROM events WHERE id=? ORDER BY seq DESC LIMIT 1").get(id) as Record<string, string | null> | undefined;
    if (!r) throw new ServiceError(404, "not_found", "No such event.");
    return {
      event: JSON.parse(r.json!), received_at: r.received_at, disposition: r.disposition, novelty: JSON.parse(r.novelty ?? "null"),
      known_by: JSON.parse(r.known_by ?? "[]"), injection_findings: JSON.parse(r.injection ?? "[]"), findings: JSON.parse(r.findings ?? "[]"), response_id: r.response_id,
    };
  });

  app.get("/v1/findings", {
    ...cfgRole("viewer"),
    schema: {
      tags: ["ingest"], summary: "Findings: injection attempts, over-budget events, truncated or repaired fields, integrity failures",
      querystring: { type: "object", properties: { kind: { type: "string", enum: ["injection", "analysis", "ingest", "integrity"] }, pattern: { type: "string", maxLength: 64 }, since: { type: "integer", minimum: 0 }, limit: { type: "integer", minimum: 1, maximum: 500, default: 100 } } },
      response: okObj,
    },
  }, async (req) => {
    const q = req.query as { kind?: string; pattern?: string; since?: number; limit?: number };
    const where: string[] = ["seq>?"];
    const args: (string | number)[] = [q.since ?? 0];
    if (q.kind) { where.push("kind=?"); args.push(q.kind); }
    if (q.pattern) { where.push("pattern=?"); args.push(q.pattern); }
    const rows = db.prepare(`SELECT seq, ts, event_id, response_id, rule_id, kind, pattern, field, excerpt, detail, source FROM findings WHERE ${where.join(" AND ")} ORDER BY seq LIMIT ?`).all(...args, q.limit ?? 100) as Record<string, unknown>[];
    return { findings: rows.map((r) => ({ ...r, cursor: r.seq, detail: JSON.parse(String(r.detail ?? "null")) })) };
  });

  // ---- responses -----------------------------------------------------------------------------------------------
  const respView = (r: Record<string, unknown>) => ({ ...r, event_ids: JSON.parse(String(r.event_ids)), rule_ids: JSON.parse(String(r.rule_ids ?? "[]")) });
  app.get("/v1/responses", {
    ...cfgRole("viewer"),
    schema: { tags: ["responses"], summary: "List immune responses, newest first", querystring: { type: "object", properties: { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, status: { type: "string", enum: ["queued", "running", "complete", "failed"] } } }, response: okObj },
  }, async (req) => {
    const q = req.query as { limit?: number; status?: string };
    const cols = "id, created_at, finished_at, status, event_ids, rule_id, rule_ids, verdict, error, kind, attempts, reason";
    const rows = q.status
      ? db.prepare(`SELECT ${cols} FROM responses WHERE status=? ORDER BY created_at DESC, rowid DESC LIMIT ?`).all(q.status, q.limit ?? 50)
      : db.prepare(`SELECT ${cols} FROM responses ORDER BY created_at DESC, rowid DESC LIMIT ?`).all(q.limit ?? 50);
    return { responses: (rows as Record<string, unknown>[]).map(respView) };
  });
  app.post("/v1/responses", {
    ...cfgRole("analyst"),
    schema: {
      tags: ["responses"], summary: "Report an incident: stored events become one immune response, whatever the innate layer said (analyst, reason required)",
      body: strictBody({ event_ids: { type: "array", minItems: 1, maxItems: cfg.maxIncidentEvents, items: { type: "string", maxLength: 64 } }, reason: reasonProp }, ["event_ids", "reason"]),
      response: { 202: { description: "Queued", ...obj } },
    },
  }, async (req, reply) => {
    const out = await svcFor(req).report(principal(req), req.body as { event_ids?: unknown; reason?: unknown }, req.id);
    reply.status(202);
    return out;
  });
  app.get("/v1/responses/:id", { ...cfgRole("viewer"), schema: { tags: ["responses"], summary: "One immune response", params: idParam, response: okObj } }, async (req) => {
    const r = db.prepare("SELECT id, created_at, finished_at, status, event_ids, rule_id, rule_ids, verdict, error, kind, attempts, reason FROM responses WHERE id=?").get((req.params as { id: string }).id) as Record<string, unknown> | undefined;
    if (!r) throw new ServiceError(404, "not_found", "No such response.");
    return respView(r);
  });
  app.get("/v1/responses/:id/stream", {
    ...cfgRole("viewer"),
    schema: {
      tags: ["responses"], summary: "Server-Sent Events: the engine's ImmuneEvent union, replayed then live",
      description: `Each SSE frame has \`id\` (sequence), \`event\` (the ImmuneEvent type) and \`data\` (JSON). Resume with \`Last-Event-ID\`. Ends with \`event: end\`. At most ${cfg.maxStreamsPerKey} open streams per key; a stream closes after ${cfg.streamMaxSeconds} s (reconnect to resume). Send the key in the Authorization header, never in the URL.`,
      params: idParam, response: { 200: { description: "text/event-stream", type: "string" } },
    },
  }, async (req, reply) => streamResponse(req, reply, svc, slots, cfg));

  // ---- rules ---------------------------------------------------------------------------------------------------
  const ruleWithCert = (svc: Service, id: string, role: string) => {
    const r = svc.getRule(id);
    const v = svc.engine && svc.keys ? svc.verifyRule(r) : { ok: false, reason: "not ready", cert: svc.certificateOf(r) };
    return { ...svc.ruleView(r, { history: true, role }), certificate: v.cert, certificate_verified: v.ok, certificate_check: v.reason };
  };
  app.get("/v1/rules", { ...cfgRole("viewer"), schema: { tags: ["rules"], summary: "Rules with ring, canary group, and whether the certificate verifies and covers the rule text", response: okObj } }, async (req) => {
    const rows = db.prepare("SELECT * FROM rules ORDER BY created_at DESC, rowid DESC").all() as unknown as Parameters<Service["ruleView"]>[0][];
    const role = principal(req).role;
    return {
      rules: rows.map((r) => {
        const v = svcFor(req).engine && svcFor(req).keys ? svcFor(req).verifyRule(r) : { ok: false, reason: "not ready", cert: svcFor(req).certificateOf(r) };
        return { ...svcFor(req).ruleView(r, { role }), certificate: v.cert, certificate_verified: v.ok, certificate_check: v.reason };
      }),
    };
  });
  app.get("/v1/rules/:id", { ...cfgRole("viewer"), schema: { tags: ["rules"], summary: "One rule with history, canary host group and certificate binding", params: idParam, response: okObj } }, async (req) =>
    ruleWithCert(svcFor(req), (req.params as { id: string }).id, principal(req).role));

  /** Exports only text that its certificate covers. A mismatch is refused and recorded. */
  const exportable = (svc: Service, id: string) => {
    svc.requireReady();
    const r = svc.getRule(id);
    const v = svc.verifyRule(r);
    if (!v.ok) {
      svc.integrityScan();
      throw new ServiceError(409, "certificate_invalid", `Not exported. ${v.reason[0]!.toUpperCase()}${v.reason.slice(1)}.`);
    }
    return { r, cert: v.cert! };
  };
  app.get("/v1/rules/:id/sigma", { ...cfgRole("viewer"), schema: { tags: ["rules"], summary: "Export Sigma YAML (only when its certificate covers it)", params: idParam, response: { 200: { description: "application/yaml", type: "string" } } } }, async (req, reply) => {
    const { r } = exportable(svcFor(req), (req.params as { id: string }).id);
    reply.type("application/yaml; charset=utf-8").header("content-disposition", `attachment; filename="${r.id}.yml"`);
    return r.yaml;
  });
  app.get("/v1/rules/:id/ads", { ...cfgRole("viewer"), schema: { tags: ["rules"], summary: "Alerting and Detection Strategy document (markdown, HTML-escaped outside code)", params: idParam, response: { 200: { description: "text/markdown", type: "string" } } } }, async (req, reply) => {
    const { r, cert } = exportable(svcFor(req), (req.params as { id: string }).id);
    reply.type("text/markdown; charset=utf-8");
    return escapeMarkdownOutsideCode(engine!.toADS(r.yaml, cert));
  });

  app.post("/v1/rules/:id/promote", {
    ...cfgRole("analyst"),
    schema: {
      tags: ["rules"], summary: "Promote one ring: shadow to canary (analyst), canary to enforce (a signed single-use approval issued to a named approver)",
      params: idParam, body: strictBody({ target: { type: "string", enum: ["canary", "enforce"] }, reason: reasonProp, approval: approvalSchema }), response: okObj,
    },
  }, async (req) => {
    const b = (req.body ?? {}) as { target?: Ring; reason?: string; approval?: ApprovalToken };
    // Presenting an approval is what moves a rule to enforce (the target may be left out), so it is held to the same step-up.
    if (b.target === "enforce" || b.approval) await stepUp(req, "rule.enforce", (req.params as { id: string }).id);
    return svcFor(req).promote((req.params as { id: string }).id, principal(req), b, req.id);
  });
  app.get("/v1/rules/:id/retrohunt", {
    ...cfgRole("viewer"),
    schema: {
      tags: ["rules"], summary: "Retrohunt: the rule run over ALL stored history (FTS5 trigram prefilter, every candidate confirmed by the engine's compiled rule)",
      description: "Per run: events scanned, prefilter candidates, confirmed hits by disposition (self, known, foreign), first and last hit time, duration, engine version, and the ledger entry. `latest` carries samples of hits on normal activity (self) and of the others. A run with hits on normal activity outside the rule's seed incident, over MITHRIDATE_RETROHUNT_MAX_SELF_HITS, blocks promotion past shadow (`blocks_promotion`).",
      params: idParam, querystring: { type: "object", additionalProperties: false, properties: { runs: { type: "integer", minimum: 1, maximum: 100 } } }, response: okObj,
    },
  }, async (req) => svcFor(req).retrohuntOf((req.params as { id: string }).id, (req.query as { runs?: number }).runs ?? 10));
  app.post("/v1/rules/:id/retrohunt", {
    ...cfgRole("analyst"),
    schema: {
      tags: ["rules"], summary: "Run a retrohunt over all stored history now (analyst). 202 queued; 200 with the finished run when wait is true. One open run per rule: asking again returns it.",
      params: idParam, body: strictBody({ wait: { type: "boolean" } }), response: { 200: { description: "Finished", ...obj }, 202: { description: "Queued or running", ...obj } },
    },
  }, async (req, reply) => {
    const r = await svcFor(req).retrohuntNow((req.params as { id: string }).id, principal(req), !!((req.body ?? {}) as { wait?: boolean }).wait);
    reply.status(r.status);
    return r.body;
  });
  app.post("/v1/rules/:id/approvals", {
    ...cfgRole("approver"),
    schema: {
      tags: ["approvals"], summary: "Issue a signed, single-use, expiring approval for canary to enforce",
      description: `Needs a reason with at least ${cfg.minReasonChars} visible characters and a change ticket. The rule must have spent ${cfg.canaryDwellS} s in canary, and the approver cannot be the person who promoted it to canary. The token is bound to the rule id, rule sha256, certificate, target ring, approver and a nonce, expires after ${cfg.approvalTtlS} s, and works once. Rollback, pause or pin withdraws it.`,
      params: idParam, body: strictBody({ reason: reasonProp, ticket: ticketProp }), response: okObj,
    },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string; ticket?: string };
    await stepUp(req, "approval.issue", (req.params as { id: string }).id);
    return svcFor(req).issueApproval((req.params as { id: string }).id, principal(req), b, req.id);
  });
  app.get("/v1/rules/:id/approvals", { ...cfgRole("viewer"), schema: { tags: ["approvals"], summary: "Approvals for one rule (without signatures)", params: idParam, response: okObj } }, async (req) => {
    svcFor(req).getRule((req.params as { id: string }).id);
    return { approvals: svcFor(req).listApprovals({ ruleId: (req.params as { id: string }).id, limit: 100 }) };
  });
  app.get("/v1/approvals", {
    ...cfgRole("approver"),
    schema: { tags: ["approvals"], summary: "Approvals across rules", querystring: { type: "object", properties: { status: { type: "string", enum: ["issued", "used", "revoked"] }, limit: { type: "integer", minimum: 1, maximum: 200, default: 50 } } }, response: okObj },
  }, async (req) => {
    const q = req.query as { status?: string; limit?: number };
    return { approvals: svcFor(req).listApprovals({ ...(q.status ? { status: q.status } : {}), limit: q.limit ?? 50 }) };
  });
  app.post("/v1/rules/:id/pin", {
    ...cfgRole("analyst"),
    schema: { tags: ["rules"], summary: "Pin the rule at its current ring (blocks promotion; withdraws open approvals)", params: idParam, body: strictBody({ pinned: { type: "boolean", default: true }, reason: reasonProp }), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { pinned?: boolean; reason?: string };
    return svcFor(req).setFlag((req.params as { id: string }).id, "pinned", b.pinned ?? true, principal(req), b.reason, req.id);
  });
  app.post("/v1/rules/:id/pause", {
    ...cfgRole("analyst"),
    schema: { tags: ["rules"], summary: "Pause the rule (it stops matching). In enforce this needs an approver; in canary or enforce a reason.", params: idParam, body: strictBody({ paused: { type: "boolean", default: true }, reason: reasonProp }), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { paused?: boolean; reason?: string };
    return svcFor(req).setFlag((req.params as { id: string }).id, "paused", b.paused ?? true, principal(req), b.reason, req.id);
  });
  app.post("/v1/rules/:id/rollback", {
    ...cfgRole("analyst"),
    schema: { tags: ["rules"], summary: "Roll back one ring; from shadow the rule is retired (reversible). From enforce this needs an approver; always a reason outside shadow.", params: idParam, body: strictBody({ reason: reasonProp }), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string };
    return svcFor(req).rollback((req.params as { id: string }).id, principal(req), b.reason, req.id);
  });
  app.post("/v1/rules/:id/restore", {
    ...cfgRole("approver"),
    schema: { tags: ["rules"], summary: "Bring a retired rule back to shadow (approver, reason)", params: idParam, body: strictBody({ reason: reasonProp }, ["reason"]), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string };
    await stepUp(req, "rule.restore", (req.params as { id: string }).id);
    return svcFor(req).restore((req.params as { id: string }).id, principal(req), b.reason, req.id);
  });

  app.post("/v1/rules/:id/retire", {
    ...cfgRole("approver"),
    schema: { tags: ["rules"], summary: "Retire a rule from any ring (approver, reason). Works on a rule whose legacy-key certificate ended its window.", params: idParam, body: strictBody({ reason: reasonProp }, ["reason"]), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string };
    return svcFor(req).retire((req.params as { id: string }).id, principal(req), b.reason, req.id);
  });
  app.post("/v1/rules/:id/recertify", {
    ...cfgRole("approver"),
    schema: { tags: ["rules"], summary: "Re-sign a legacy-key certificate with the certificate key while the legacy window is open (approver, reason)", params: idParam, body: strictBody({ reason: reasonProp }, ["reason"]), response: okObj },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string };
    return svcFor(req).recertify((req.params as { id: string }).id, principal(req), b.reason, req.id);
  });
  app.post("/v1/rules/:id/reattest", {
    ...cfgRole("approver"),
    schema: {
      tags: ["rules"], summary: "Two-person re-attestation of a quarantined rule, or one whose state no longer verifies (approver, reason, a different person each)",
      description: "Each approver states why in a signed ledger entry. When a second person (a different one) has attested to the same hold within 24 h, the service restores the rule and records why: a rule whose signed state still verifies keeps its ring and stays paused; otherwise the row is not trusted and the rule returns to a paused shadow. The first call answers 200 with `reattestation.restored: false`.",
      params: idParam, body: strictBody({ reason: reasonProp }, ["reason"]), response: okObj,
    },
  }, async (req) => {
    const b = (req.body ?? {}) as { reason?: string };
    return svcFor(req).reattest((req.params as { id: string }).id, principal(req), b.reason, req.id);
  });

  // ---- audit ---------------------------------------------------------------------------------------------------
  app.get("/v1/ledger", {
    ...cfgRole("viewer"),
    schema: { tags: ["audit"], summary: "Hash-chained, signed audit ledger (read from the database)", querystring: { type: "object", properties: { from: { type: "integer", minimum: 0, default: 0 }, limit: { type: "integer", minimum: 1, maximum: 1000, default: 200 }, kind: { type: "string", minLength: 1, maxLength: 80 }, actor: { type: "string", minLength: 1, maxLength: 200 }, target: { type: "string", minLength: 1, maxLength: 200 }, since: { type: "string", format: "date-time", maxLength: 40 } } }, response: okObj },
  }, async (req) => {
    svcFor(req).requireReady();
    const q = req.query as { from?: number; limit?: number; kind?: string; actor?: string; target?: string; since?: string };
    const from = q.from ?? 0;
    if (q.kind || q.actor || q.target || q.since) {
      if (from > LEDGER_MAX_FROM) throw new ServiceError(400, "rejected", `Rejected. A filtered page starts at most ${LEDGER_MAX_FROM} entries in. Narrow the filter (kind, actor, target, since) instead.`);
      // Filtered: bound values only. kind, actor and target match exactly; since is entry time at or after. `from` is an offset into the matches.
      const where: string[] = [];
      const args: (string | number)[] = [];
      if (q.kind) { where.push("json_extract(json,'$.kind')=?"); args.push(q.kind); }
      if (q.actor) { where.push("json_extract(json,'$.data.actor')=?"); args.push(q.actor); }
      if (q.target) { where.push("json_extract(json,'$.data.target')=?"); args.push(q.target); }
      if (q.since) { const t = Date.parse(q.since); if (!Number.isFinite(t)) throw new ServiceError(400, "rejected", "Rejected. since is not a date-time."); where.push("json_extract(json,'$.time')>=?"); args.push(new Date(t).toISOString()); }
      const w = where.join(" AND ");
      // A bounded count (an index walk that stops at the cap), never a count of every match.
      const matched = (db.prepare(`SELECT COUNT(*) c FROM (SELECT 1 FROM ledger WHERE ${w} LIMIT ${LEDGER_MAX_FROM + 1})`).get(...args) as { c: number }).c;
      const rows = db.prepare(`SELECT json FROM ledger WHERE ${w} ORDER BY seq LIMIT ? OFFSET ?`).all(...args, q.limit ?? 200, from) as { json: string }[];
      return { total: svcFor(req).ledger!.size, matched, from, entries: rows.map((r) => JSON.parse(r.json)) };
    }
    return { total: svcFor(req).ledger!.size, from, entries: svcFor(req).ledger!.page(from, q.limit ?? 200) };
  });
  app.get("/v1/ledger/verify", { ...cfgRole("viewer"), schema: { tags: ["audit"], summary: "Verify the whole chain from the database: hashes, per-entry signatures, checkpoints", response: okObj } }, async (req) => {
    svcFor(req).requireReady();
    return svcFor(req).ledger!.verify();
  });
  app.get("/v1/ledger/checkpoints", { ...cfgRole("viewer"), schema: { tags: ["audit"], summary: "Signed checkpoints of the ledger head (also exported by webhook)", response: okObj } }, async (req) => {
    svcFor(req).requireReady();
    return { checkpoints: svcFor(req).ledger!.checkpoints(), public_key_hex: keys!.ledgerPublic, key_id: keyIdOf(keys!.ledgerPublic) };
  });
  app.post("/v1/ledger/checkpoints", { ...cfgRole("admin"), schema: { tags: ["audit"], summary: "Sign and export a checkpoint of the head now (admin)", response: okObj } }, async (req) => {
    svcFor(req).requireReady();
    const c = svcFor(req).ledger!.checkpoint();
    if (c) svcFor(req).ledger!.append(actorOf(principal(req)), "ledger.checkpoint", null, { seq: c.seq, hash: c.hash, request_id: req.id });
    return { checkpoint: c ?? svcFor(req).ledger!.checkpoints(1)[0] ?? null };
  });

  // ---- certificates --------------------------------------------------------------------------------------------
  const getCert = (id: string) => {
    const row = db.prepare("SELECT json, rule_id FROM certificates WHERE id=?").get(id) as { json: string; rule_id: string } | undefined;
    if (!row) throw new ServiceError(404, "not_found", "No such certificate.");
    return { cert: JSON.parse(row.json) as import("./engine-adapter.ts").Certificate, ruleId: row.rule_id };
  };
  app.get("/v1/certificates/:id", { ...cfgRole("viewer"), schema: { tags: ["certificates"], summary: "A signed certificate", params: idParam, response: okObj } }, async (req) => {
    const { cert, ruleId } = getCert((req.params as { id: string }).id);
    return { rule_id: ruleId, certificate: cert };
  });
  app.get("/v1/certificates/:id/verify", { ...cfgRole("viewer"), schema: { tags: ["certificates"], summary: "Verify the signature against the deployment's keys and the binding to the stored rule text", params: idParam, response: okObj } }, async (req) => {
    svcFor(req).requireReady();
    const { cert, ruleId } = getCert((req.params as { id: string }).id);
    const sig = svcFor(req).verifyCertSignature(cert);
    const rule = db.prepare("SELECT * FROM rules WHERE id=?").get(ruleId) as Parameters<Service["ruleView"]>[0] | undefined;
    const bound = rule ? svcFor(req).verifyRule(rule) : { ok: false, reason: "no rule stored for this certificate" };
    return {
      rule_id: ruleId, valid: sig.ok, reason: sig.reason, bound_to_rule: bound.ok, binding: bound.reason,
      public_key_hex: svcFor(req).publicKey, key_id: svcFor(req).publicKey ? keyIdOf(svcFor(req).publicKey!) : null, checked_at: new Date().toISOString(),
    };
  });

  // ---- dashboard (read-only) ----------------------------------------------------------------------------------
  registerDashboard(app, { db, svc, cfg });

  // ---- openapi -------------------------------------------------------------------------------------------------
  app.get("/v1/openapi.json", { schema: { hide: true } }, async () => openapiDoc());

  function openapiDoc(): object {
    const doc = app.swagger() as { paths?: Record<string, Record<string, Record<string, unknown>>> };
    const ev = doc.paths?.["/v1/events"]?.post;
    if (ev) {
      ev.requestBody = {
        required: true,
        content: {
          "application/x-ndjson": { schema: { type: "string", description: "One Sysmon EID 1 event per line." } },
          "application/json": { schema: { oneOf: [{ type: "object" }, { type: "array", items: { type: "object" } }] } },
        },
      };
    }
    return doc;
  }
  (app as unknown as { openapiDoc: () => object }).openapiDoc = openapiDoc;

  app.addHook("preClose", async () => {
    slots.closeAll();
  });
  app.addHook("onClose", async () => {
    features.stop();
    await svc.close();
  });
  // The service starts first (the ledger chain is checked), then the features load, because a feature's migrations are
  // ledgered and refused while the chain does not verify. Fastify needs every route registered before it is ready.
  if (engine && keys) {
    await svc.start();
    if (!svc.ready) app.log.warn({ reason: svc.rawNotReadyReason }, "Started without readiness. Ingest answers 503.");
  }
  await features.load();
  registerConsole(app, cfg);
  await app.ready();
  features.start();
  (app as unknown as { features: FeatureRuntime }).features = features;
  return { app, svc };
}

