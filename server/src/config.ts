import { fileURLToPath } from "node:url";
import path from "node:path";

import { PRIVATE_PROXY_RANGES, parseProxyList } from "./trusted-proxies.ts";
import { DEFAULT_TIMEOUTS, type HttpTimeouts } from "./http-timeouts.ts";

export interface Config {
  host: string;
  port: number;
  dbPath: string;
  /** Hard cap on request body bytes. */
  bodyLimit: number;
  maxEventsPerRequest: number;
  /** Events per immune response (one incident). */
  maxIncidentEvents: number;
  /** Longest kept value of any event field. Longer values are truncated and the truncation is recorded as a finding. */
  maxFieldChars: number;
  /** Requests per minute per API key. 0 disables. */
  rateLimitPerMinute: number;
  /** Events per minute per API key (cost limit). 0 disables. */
  eventsPerMinutePerKey: number;
  /** Worker milliseconds of analysis per minute per API key (cost limit). 0 disables. */
  analysisMsPerMinutePerKey: number;
  /** Requests per minute per client address on public routes. 0 disables. */
  publicRateLimitPerMinute: number;
  /** Failed key checks per minute, per client address and per key id, before any key derivation runs. */
  authFailPerMinutePerIp: number;
  authFailPerMinutePerKey: number;
  /** Concurrent key derivations (scrypt runs on the libuv pool, never on the event loop) and how many may wait. */
  kdfConcurrency: number;
  kdfQueue: number;
  corpusDir: string;
  rulesDir: string;
  signingKeyFile: string;
  /** Refuse to start without an existing signing key (no silent new root of trust). Default on when NODE_ENV=production. */
  requireSigningKey: boolean;
  /** Extra Ed25519 public keys accepted when verifying (rotation overlap). JSON file, optional. */
  trustedKeysFile: string | null;
  seed: number;
  webhookUrl: string | null;
  webhookSecret: string | null;
  webhookConcurrency: number;
  webhookMaxAttempts: number;
  webhookBackoffBaseMs: number;
  webhookMaxPending: number;
  /** Analysis worker threads (novelty, existing rules, injection scan, bred-rule matching). */
  analysisWorkers: number;
  /** Keep one initialised spare analysis worker so a terminated worker is replaced at once (off by default: with two workers one keeps serving while the other restarts). */
  analysisSpare: boolean;
  /** Immune responses that run at once, each in its own worker thread. */
  maxConcurrentResponses: number;
  /** Time budget for analysing one event in a worker. Over budget: the worker is terminated and the event is held as a finding. */
  eventBudgetMs: number;
  /** Deadline for analysing one request. Events not analysed by then are held as findings. */
  requestBudgetMs: number;
  /** Time budget for one immune response. */
  responseBudgetMs: number;
  maxResponseAttempts: number;
  /** Events allowed to wait for analysis across all requests. Above it, ingest answers 503 with Retry-After. */
  maxPendingEvents: number;
  /** Responses allowed in the durable queue (queued plus running). Above it, novel events are deferred, never dropped. */
  maxQueuedResponses: number;
  /** Same behaviour does not open a second response within this window after a shadow or known verdict. */
  dedupWindowS: number;
  /** ...and within this window after a reject or failure. */
  dedupRejectWindowS: number;
  /** Minimum time a rule spends in canary before an enforce approval can be issued. */
  canaryDwellS: number;
  /** Events from the canary hosts that must have been evaluated during the dwell before an approval is issued (0: no exposure gate). */
  canaryMinEvents: number;
  /** Distinct registered sensors (keys registered for canary hosts) whose events must make up the canary evidence (security pass 5, F4). */
  canaryMinSensors: number;
  /** A canary sensor (a key that reported canary-host events) must have sent a heartbeat this recently (seconds). */
  canarySensorSilenceS: number;
  /** Canary host group: Computer names (full or short, case-insensitive). */
  canaryHosts: string[];
  /** Canary host group: share of hosts, chosen by a keyed hash of the short host name (0-100). */
  canaryPercent: number;
  approvalTtlS: number;
  ticketPattern: string;
  minReasonChars: number;
  maxStreamsPerKey: number;
  maxStreamsTotal: number;
  streamMaxSeconds: number;
  /** Signed ledger checkpoint exported (webhook) every N entries. */
  checkpointEvery: number;
  /** Signed ledger head, written after every append and checked at boot; keep it on the keys volume, not the state volume. null: off. */
  ledgerHeadFile: string | null;
  /** Accept the database ledger as it is and rewrite the signed head (after a deliberate restore). Recorded in the ledger. */
  ledgerHeadReset: boolean;
  /** Concurrent ingest requests per key. Above it: 429. 0 disables. */
  maxInflightPerKey: number;
  /** Events one key may have waiting for analysis. Above it: 429. 0 disables. */
  maxPendingEventsPerKey: number;
  /** Analysis milliseconds reserved per event at admission (refunded when the work turns out cheaper). */
  analysisReserveMsPerEvent: number;
  /** Share of the response queue one key's events may hold (queued plus running); the rest of its novel events wait, deferred. */
  maxQueuedResponsesPerKey: number;
  /** Re-queued (already rejected) events a key may hold deferred for a response of their own (P3-6); beyond it they stay with their response, flagged. */
  maxRequeuedPerKey: number;
  /** Oldest deferred event age (s) that raises an events.backlog alarm. */
  deferredAlarmS: number;
  /** Shadow evidence before canary (P3-8): real ingested events the rule must have run over in shadow. */
  shadowMinEvents: number;
  /** Shadow evidence before canary: most shadow hits on that traffic. */
  shadowMaxHits: number;
  /** Shadow evidence (P4-3): the counted events must span at least this many seconds. Applies when shadowMinEvents > 0. */
  shadowMinSpanS: number;
  /** Shadow evidence (P4-3): the counted events must come from at least this many distinct hosts, the seed incident's hosts excluded. Applies when shadowMinEvents > 0. */
  shadowMinHosts: number;
  /** Distinct sensor keys (provenance) the shadow evidence must come from, outside the seed incident's key. */
  shadowMinSources: number;
  /** Days the root seed's own public key stays trusted for certificates issued before round 5 (written once, at the first upgraded boot). */
  legacyCertKeyDays: number;
  /** Retrohunt every rule over all stored history when it reaches shadow, and gate promotion past shadow on the result. */
  retrohunt: boolean;
  /** Most hits on the organisation's own normal activity (disposition self, outside the rule's seed incident) a retrohunt may find before promotion past shadow is refused. */
  retrohuntMaxSelfHits: number;
  /** Full ledger chain verification every N seconds (P4-2); also at boot. 0 disables the timer, never the boot check. */
  ledgerVerifyS: number;
  /** Accept a database whose one-time migration record (named by the signed head) is missing or unsigned (P4-1). Recorded in the ledger and the signed head. */
  migrationOverride: boolean;
  /** Accept a ledger chain break at this entry (P4-2), as reported by verify's first_bad. Recorded in the ledger and the signed head. -1: none. */
  ledgerBreakAccept: number;
  /** Request body bytes per minute per key (storage budget). 0 disables. */
  bytesPerMinutePerKey: number;
  /** Database size at which ingest stops with 507 and an alert. 0 disables. */
  maxDbBytes: number;
  /** Stored events and response streams older than this many days are removed (except what a rule or its response needs). 0 keeps everything. */
  retentionDays: number;
  /** Deadline-held events are analysed again in the background, this many times at most. */
  heldRetries: number;
  /** Request timeouts (src/http-timeouts.ts): headers, whole request, body stall, body, keep-alive, idle connection. */
  timeouts: HttpTimeouts;
  /** Proxy addresses whose X-Forwarded-For is trusted. Empty: none. */
  trustProxy: string[];
  /** MITHRIDATE_TRUST_PROXY=1: a proxy is in front. X-Forwarded-For is read only when the immediate peer is in `trustedProxies`; the client is the right-most entry that is not itself a trusted proxy. 0: not trusted. */
  trustProxyHops: 0 | 1;
  /** MITHRIDATE_TRUSTED_PROXIES: addresses or CIDR ranges that may speak for a client (used with MITHRIDATE_TRUST_PROXY=1). Unset: private, loopback and link-local ranges. */
  trustedProxies: string[];
  /** Public sandbox (MITHRIDATE_SANDBOX=1, with identity demo mode): demo mode is allowed on a public bind, no outbound network, tighter limits. See deploy/space/README.md. */
  sandbox: boolean;
  /** Hours between resets of the sandbox (MITHRIDATE_SANDBOX_RESET_HOURS, default 2). Shown in the banner. */
  sandboxResetHours: number;
  /** When this sandbox run started, epoch milliseconds (MITHRIDATE_SANDBOX_STARTED_AT, set by the launcher; default: now). The banner's reset time is this plus the period. */
  sandboxStartedAt: number;
  /** Requests per minute per client address across every API route (0 disables). Sandbox only. */
  addressRateLimitPerMinute: number;
  /** Sandbox only: milliseconds between the database passing its cap and the early reset. */
  sandboxEarlyResetMs: number;
  /** Sandbox only: the ingest budget in bytes (burst and refill per hour) for one client address and for everyone together. null: none. */
  sandboxIngest: { addressBurst: number; addressPerHour: number; globalBurst: number; globalPerHour: number } | null;
  /** Largest upload one import may declare, in bytes (sandbox: 5 MiB). null: the onboarding feature's own limit. */
  uploadMaxBytes: number | null;
  tlsCertFile: string | null;
  tlsKeyFile: string | null;
  /** Plain HTTP on a non-loopback address only when the operator says a TLS proxy or a loopback-only port mapping is in front. */
  allowPlaintext: boolean;
  logLevel: string;
  /** Feature folders to load (MITHRIDATE_FEATURES=a,b). null: every folder under src/features except those starting with `_`. */
  features: string[] | null;
  /** Feature folders never loaded (MITHRIDATE_FEATURES_OFF=a). */
  featuresOff: string[];
  /** Load folders whose name starts with `_` (the template). Off in production. */
  featuresExample: boolean;
  /** Heavy feature jobs that may run at once. */
  featuresHeavyMax: number;
  /** A feature route that changed state and appended no ledger entry answers 500 (tests set it; production logs an error). */
  featuresStrict: boolean;
  /** Seconds a step-up confirmation stays valid (read by the identity feature). */
  stepUpTtlS: number;
  sessionIdleS: number;
  sessionAbsoluteS: number;
  /** Directory of the built console (console/dist). When set, the service serves it at / on its own origin. */
  consoleDir: string | null;
  /** WebAuthn relying-party id and origin (read by the identity feature). */
  rpId: string | null;
  rpOrigin: string | null;
  /** Platform mode (MITHRIDATE_TENANTS_DIR): the folder holding platform.db and tenants/<id>/. null: one tenant, as ever. */
  tenantsDir: string | null;
  /** Most tenants one process holds (MITHRIDATE_TENANTS_MAX). Each tenant runs its own engine and workers. */
  tenantsMax: number;
  /** Set by the platform host on a tenant's own app, never from the environment: the tenant this whole instance serves. null: single tenant. */
  tenantId: string | null;
}

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..", "..");

function int(name: string, dflt: number, max = Number.MAX_SAFE_INTEGER): number {
  const v = process.env[name];
  if (v === undefined || v === "") return dflt;
  const n = Number(v);
  if (!Number.isInteger(n) || n < 0 || n > max) throw new Error(`${name} must be an integer from 0 to ${max}.`);
  return n;
}

function flag(name: string, dflt: boolean): boolean {
  const v = process.env[name];
  if (v === undefined || v === "") return dflt;
  if (/^(1|true|yes|on)$/i.test(v)) return true;
  if (/^(0|false|no|off)$/i.test(v)) return false;
  throw new Error(`${name} must be 1 or 0.`);
}

function list(name: string): string[] {
  return (process.env[name] ?? "").split(",").map((s) => s.trim()).filter(Boolean);
}

/** The sandbox's limits, one place: a public demo takes small uploads and few requests. Each can still be lowered by its own setting. */
export const SANDBOX_LIMITS = {
  bodyLimit: 524_288, maxEventsPerRequest: 500, rateLimitPerMinute: 600, publicRateLimitPerMinute: 600, addressRateLimitPerMinute: 6000,
  authFailPerMinutePerIp: 10, eventsPerMinutePerKey: 20_000, bytesPerMinutePerKey: 8 * 1_048_576, maxDbBytes: 256 * 1_048_576,
  uploadMaxBytes: 5 * 1_048_576, maxStreamsTotal: 64, maxStreamsPerKey: 4,
  // The data one address, and all addresses together, may hand in (events and uploads): a burst, then a refill per hour. Sized so two hours of full use stays under maxDbBytes.
  ingestBytesPerAddress: 16 * 1_048_576, ingestBytesPerAddressPerHour: 8 * 1_048_576, ingestBytesGlobal: 96 * 1_048_576, ingestBytesGlobalPerHour: 48 * 1_048_576,
} as const;

export function loadConfig(over: Partial<Config> = {}): Config {
  const e = process.env;
  const production = e.NODE_ENV === "production";
  const sandbox = flag("MITHRIDATE_SANDBOX", false);
  const L = (name: string, key: keyof typeof SANDBOX_LIMITS, dflt: number, max?: number) => int(name, sandbox ? SANDBOX_LIMITS[key] : dflt, max);
  const proxy = (e.MITHRIDATE_TRUST_PROXY ?? "").trim();
  const cfg: Config = {
    host: e.MITHRIDATE_HOST ?? "127.0.0.1",
    port: int("MITHRIDATE_PORT", 8787, 65535),
    dbPath: e.MITHRIDATE_DB ?? path.join(root, "server", "var", "mithridate.db"),
    bodyLimit: L("MITHRIDATE_BODY_LIMIT", "bodyLimit", 1_048_576),
    maxEventsPerRequest: L("MITHRIDATE_MAX_EVENTS", "maxEventsPerRequest", 2000),
    maxIncidentEvents: int("MITHRIDATE_MAX_INCIDENT_EVENTS", 25),
    // Windows caps a command line at 32,767 UTF-16 code units; Sysmon logs it whole.
    maxFieldChars: int("MITHRIDATE_MAX_FIELD_CHARS", 32_768),
    rateLimitPerMinute: L("MITHRIDATE_RATE_LIMIT", "rateLimitPerMinute", 600),
    eventsPerMinutePerKey: L("MITHRIDATE_EVENTS_PER_MINUTE", "eventsPerMinutePerKey", 120_000),
    analysisMsPerMinutePerKey: int("MITHRIDATE_ANALYSIS_MS_PER_MINUTE", 60_000),
    publicRateLimitPerMinute: L("MITHRIDATE_PUBLIC_RATE_LIMIT", "publicRateLimitPerMinute", 120),
    authFailPerMinutePerIp: L("MITHRIDATE_AUTH_FAILS_PER_IP", "authFailPerMinutePerIp", 30),
    authFailPerMinutePerKey: int("MITHRIDATE_AUTH_FAILS_PER_KEY", 10),
    kdfConcurrency: int("MITHRIDATE_KDF_CONCURRENCY", 2),
    kdfQueue: int("MITHRIDATE_KDF_QUEUE", 64),
    corpusDir: e.MITHRIDATE_CORPUS_DIR ?? path.join(root, "data", "corpus"),
    rulesDir: e.MITHRIDATE_RULES_DIR ?? path.join(root, "data", "rules", "sigmahq"),
    signingKeyFile: e.MITHRIDATE_SIGNING_KEY_FILE ?? path.join(root, "server", "var", "signing.key"),
    requireSigningKey: flag("MITHRIDATE_REQUIRE_SIGNING_KEY", production),
    trustedKeysFile: e.MITHRIDATE_TRUSTED_KEYS_FILE || null,
    seed: int("MITHRIDATE_SEED", 1),
    webhookUrl: e.MITHRIDATE_WEBHOOK_URL || null,
    webhookSecret: e.MITHRIDATE_WEBHOOK_SECRET || null,
    webhookConcurrency: int("MITHRIDATE_WEBHOOK_CONCURRENCY", 2, 32),
    webhookMaxAttempts: int("MITHRIDATE_WEBHOOK_MAX_ATTEMPTS", 5, 20),
    webhookBackoffBaseMs: int("MITHRIDATE_WEBHOOK_BACKOFF_MS", 1000),
    webhookMaxPending: int("MITHRIDATE_WEBHOOK_MAX_PENDING", 10_000),
    analysisWorkers: int("MITHRIDATE_ANALYSIS_WORKERS", 2, 64),
    analysisSpare: flag("MITHRIDATE_ANALYSIS_SPARE", false),
    maxConcurrentResponses: int("MITHRIDATE_MAX_RESPONSES", 1, 16),
    eventBudgetMs: int("MITHRIDATE_EVENT_BUDGET_MS", 2000),
    requestBudgetMs: int("MITHRIDATE_REQUEST_BUDGET_MS", 60_000),
    responseBudgetMs: int("MITHRIDATE_RESPONSE_BUDGET_MS", 300_000),
    maxResponseAttempts: int("MITHRIDATE_RESPONSE_ATTEMPTS", 3, 20),
    maxPendingEvents: int("MITHRIDATE_MAX_PENDING_EVENTS", 20_000),
    maxQueuedResponses: int("MITHRIDATE_MAX_QUEUED_RESPONSES", 200),
    dedupWindowS: int("MITHRIDATE_DEDUP_WINDOW_S", 86_400),
    dedupRejectWindowS: int("MITHRIDATE_DEDUP_REJECT_WINDOW_S", 3600),
    canaryDwellS: int("MITHRIDATE_CANARY_DWELL_S", 3600),
    canaryMinEvents: int("MITHRIDATE_CANARY_MIN_EVENTS", 20),
    canaryMinSensors: int("MITHRIDATE_CANARY_MIN_SENSORS", 2),
    canarySensorSilenceS: int("MITHRIDATE_CANARY_SENSOR_SILENCE_S", 300),
    canaryHosts: list("MITHRIDATE_CANARY_HOSTS"),
    canaryPercent: int("MITHRIDATE_CANARY_PERCENT", 10, 100),
    approvalTtlS: int("MITHRIDATE_APPROVAL_TTL_S", 900),
    ticketPattern: e.MITHRIDATE_TICKET_PATTERN || "^(?=[^0-9]*[0-9])[A-Z][A-Z0-9]{1,15}(?:-[A-Z0-9]{1,12}){0,3}$",
    minReasonChars: int("MITHRIDATE_MIN_REASON_CHARS", 10, 400),
    maxStreamsPerKey: L("MITHRIDATE_MAX_STREAMS_PER_KEY", "maxStreamsPerKey", 8),
    maxStreamsTotal: L("MITHRIDATE_MAX_STREAMS", "maxStreamsTotal", 256),
    streamMaxSeconds: int("MITHRIDATE_STREAM_MAX_S", 900),
    checkpointEvery: int("MITHRIDATE_CHECKPOINT_EVERY", 100),
    ledgerHeadFile: e.MITHRIDATE_LEDGER_HEAD_FILE === "off" ? null : e.MITHRIDATE_LEDGER_HEAD_FILE || null,
    ledgerHeadReset: flag("MITHRIDATE_LEDGER_HEAD_RESET", false),
    maxInflightPerKey: int("MITHRIDATE_MAX_INFLIGHT_PER_KEY", 4),
    maxPendingEventsPerKey: int("MITHRIDATE_MAX_PENDING_EVENTS_PER_KEY", 4000),
    analysisReserveMsPerEvent: int("MITHRIDATE_ANALYSIS_RESERVE_MS_PER_EVENT", 5),
    maxQueuedResponsesPerKey: int("MITHRIDATE_MAX_QUEUED_RESPONSES_PER_KEY", 50),
    maxRequeuedPerKey: int("MITHRIDATE_MAX_REQUEUED_PER_KEY", 200),
    deferredAlarmS: int("MITHRIDATE_DEFERRED_ALARM_S", 300),
    shadowMinEvents: int("MITHRIDATE_SHADOW_MIN_EVENTS", 5000),
    shadowMaxHits: int("MITHRIDATE_SHADOW_MAX_HITS", 0),
    shadowMinSpanS: int("MITHRIDATE_SHADOW_MIN_SPAN_S", 86_400),
    // Hosts come from the sender's own Computer field: supporting detail, off by default (round 5, N-hosts).
    shadowMinHosts: int("MITHRIDATE_SHADOW_MIN_HOSTS", 0),
    shadowMinSources: int("MITHRIDATE_SHADOW_MIN_SOURCES", 2),
    legacyCertKeyDays: int("MITHRIDATE_LEGACY_CERT_KEY_DAYS", 365),
    retrohunt: flag("MITHRIDATE_RETROHUNT", true),
    retrohuntMaxSelfHits: int("MITHRIDATE_RETROHUNT_MAX_SELF_HITS", 0),
    ledgerVerifyS: int("MITHRIDATE_LEDGER_VERIFY_S", 600),
    migrationOverride: flag("MITHRIDATE_MIGRATION_OVERRIDE", false),
    ledgerBreakAccept: e.MITHRIDATE_LEDGER_BREAK_ACCEPT ? int("MITHRIDATE_LEDGER_BREAK_ACCEPT", -1) : -1,
    bytesPerMinutePerKey: L("MITHRIDATE_BYTES_PER_MINUTE", "bytesPerMinutePerKey", 64 * 1_048_576),
    maxDbBytes: L("MITHRIDATE_MAX_DB_BYTES", "maxDbBytes", 16 * 1024 ** 3),
    retentionDays: int("MITHRIDATE_RETENTION_DAYS", 30),
    heldRetries: int("MITHRIDATE_HELD_RETRIES", 3, 20),
    timeouts: {
      headersMs: int("MITHRIDATE_HEADERS_TIMEOUT_MS", DEFAULT_TIMEOUTS.headersMs), requestMs: int("MITHRIDATE_REQUEST_TIMEOUT_MS", DEFAULT_TIMEOUTS.requestMs),
      keepAliveMs: int("MITHRIDATE_KEEPALIVE_TIMEOUT_MS", DEFAULT_TIMEOUTS.keepAliveMs), connectionMs: int("MITHRIDATE_CONNECTION_TIMEOUT_MS", DEFAULT_TIMEOUTS.connectionMs),
      bodyStallMs: int("MITHRIDATE_BODY_STALL_MS", DEFAULT_TIMEOUTS.bodyStallMs), bodyMs: int("MITHRIDATE_BODY_TIMEOUT_MS", DEFAULT_TIMEOUTS.bodyMs),
    },
    trustProxy: proxy === "1" ? [] : list("MITHRIDATE_TRUST_PROXY"),
    trustProxyHops: proxy === "1" ? 1 : 0,
    trustedProxies: e.MITHRIDATE_TRUSTED_PROXIES?.trim() ? parseProxyList(e.MITHRIDATE_TRUSTED_PROXIES) : [...PRIVATE_PROXY_RANGES],
    sandbox,
    sandboxResetHours: int("MITHRIDATE_SANDBOX_RESET_HOURS", 2, 168),
    sandboxStartedAt: int("MITHRIDATE_SANDBOX_STARTED_AT", Date.now()),
    addressRateLimitPerMinute: sandbox ? int("MITHRIDATE_ADDRESS_RATE_LIMIT", SANDBOX_LIMITS.addressRateLimitPerMinute) : 0,
    sandboxEarlyResetMs: 15_000,
    sandboxIngest: sandbox ? { addressBurst: SANDBOX_LIMITS.ingestBytesPerAddress, addressPerHour: SANDBOX_LIMITS.ingestBytesPerAddressPerHour, globalBurst: SANDBOX_LIMITS.ingestBytesGlobal, globalPerHour: SANDBOX_LIMITS.ingestBytesGlobalPerHour } : null,
    uploadMaxBytes: sandbox ? int("MITHRIDATE_SANDBOX_UPLOAD_MAX_BYTES", SANDBOX_LIMITS.uploadMaxBytes) : null,
    tlsCertFile: e.MITHRIDATE_TLS_CERT_FILE || null,
    tlsKeyFile: e.MITHRIDATE_TLS_KEY_FILE || null,
    allowPlaintext: flag("MITHRIDATE_ALLOW_PLAINTEXT", false),
    logLevel: e.MITHRIDATE_LOG_LEVEL ?? "info",
    features: e.MITHRIDATE_FEATURES ? list("MITHRIDATE_FEATURES") : null,
    featuresOff: list("MITHRIDATE_FEATURES_OFF"),
    featuresExample: flag("MITHRIDATE_FEATURES_EXAMPLE", false),
    featuresHeavyMax: int("MITHRIDATE_FEATURES_HEAVY_MAX", 1, 8),
    featuresStrict: flag("MITHRIDATE_FEATURES_STRICT", false),
    stepUpTtlS: int("MITHRIDATE_STEPUP_TTL_S", 120, 3600),
    sessionIdleS: int("MITHRIDATE_SESSION_IDLE_S", 1800),
    sessionAbsoluteS: int("MITHRIDATE_SESSION_ABSOLUTE_S", 43_200),
    consoleDir: e.MITHRIDATE_CONSOLE_DIR || null,
    rpId: e.MITHRIDATE_RP_ID || null,
    rpOrigin: e.MITHRIDATE_RP_ORIGIN || null,
    tenantsDir: e.MITHRIDATE_TENANTS_DIR || null,
    tenantsMax: int("MITHRIDATE_TENANTS_MAX", 20, 1000),
    tenantId: null,
    ...over,
  };
  // The signed ledger head lives next to the signing key (its own volume), never beside the database.
  if (over.ledgerHeadFile === undefined && e.MITHRIDATE_LEDGER_HEAD_FILE === undefined && cfg.dbPath !== ":memory:") {
    cfg.ledgerHeadFile = path.join(path.dirname(cfg.signingKeyFile), "ledger-head.json");
  }
  if (cfg.sandbox) {
    // A public sandbox is refused unless identity demo mode is on (nothing else makes it usable), and it never sends anything out.
    // (The environment is checked here; a sandbox set only through `over` meets the identity feature's own guard.)
    if (sandbox && !flag("MITHRIDATE_F_IDENTITY_DEMO", false)) throw new Error("MITHRIDATE_SANDBOX is refused without MITHRIDATE_F_IDENTITY_DEMO=1. The sandbox exists to let anyone act as the demo people; without demo mode there is nobody to act as.");
    if (cfg.tenantsDir) throw new Error("MITHRIDATE_SANDBOX is refused with platform mode (MITHRIDATE_TENANTS_DIR). The sandbox is one tenant.");
    if (cfg.webhookUrl) throw new Error("MITHRIDATE_SANDBOX is refused with MITHRIDATE_WEBHOOK_URL. The public sandbox makes no outbound network calls.");
    if (cfg.sandboxResetHours < 1) throw new Error("MITHRIDATE_SANDBOX_RESET_HOURS must be at least 1.");
  }
  if (cfg.webhookUrl && !cfg.webhookSecret) {
    throw new Error("MITHRIDATE_WEBHOOK_URL is set without MITHRIDATE_WEBHOOK_SECRET. Unsigned webhooks are not sent.");
  }
  if (!!cfg.tlsCertFile !== !!cfg.tlsKeyFile) throw new Error("Set both MITHRIDATE_TLS_CERT_FILE and MITHRIDATE_TLS_KEY_FILE, or neither.");
  try {
    new RegExp(cfg.ticketPattern, "u");
  } catch {
    throw new Error("MITHRIDATE_TICKET_PATTERN is not a valid regular expression.");
  }
  if (cfg.analysisWorkers < 1) throw new Error("MITHRIDATE_ANALYSIS_WORKERS must be at least 1.");
  if (cfg.maxConcurrentResponses < 1) throw new Error("MITHRIDATE_MAX_RESPONSES must be at least 1.");
  return cfg;
}

export function isLoopback(host: string): boolean {
  return host === "localhost" || host === "::1" || host === "[::1]" || /^127\./.test(host);
}
