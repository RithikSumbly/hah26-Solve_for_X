// The only way this package talks to the service. A fixed allowlist of method + path + body shape: approve,
// enforce, rollback, restore, pin, pause, key, people and settings routes are unreachable from here, whatever
// a tool asks for. Every call has a timeout and a response size cap. The key is never logged or echoed.
import { readKeyFile, parseServiceUrl } from "./config.ts";

export class RouteRefused extends Error {
  constructor(message: string) { super(message); this.name = "RouteRefused"; }
}
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) { super(message); this.name = "ApiError"; this.status = status; this.code = code; }
}

const ID = "[A-Za-z0-9][A-Za-z0-9._:-]{0,127}";
type Method = "GET" | "POST";
interface Route { method: Method; re: RegExp; body?: (b: unknown) => string | null; startupOnly?: boolean }

const isObj = (b: unknown): b is Record<string, unknown> => !!b && typeof b === "object" && !Array.isArray(b);
const onlyKeys = (b: Record<string, unknown>, keys: string[]) => Object.keys(b).every((k) => keys.includes(k));

export const ROUTES: readonly Route[] = [
  { method: "GET", re: /^\/v1\/stats\/summary$/ },
  { method: "GET", re: /^\/v1\/ledger\/verify$/ },
  { method: "GET", re: /^\/v1\/keys\/public$/ },
  { method: "GET", re: /^\/v1\/rules$/ },
  { method: "GET", re: new RegExp(`^/v1/rules/${ID}$`) },
  { method: "GET", re: new RegExp(`^/v1/rules/${ID}/sigma$`) },
  { method: "GET", re: new RegExp(`^/v1/responses/${ID}$`) },
  { method: "GET", re: new RegExp(`^/v1/events/${ID}$`) },
  { method: "GET", re: new RegExp(`^/v1/certificates/${ID}$`) },
  {
    method: "POST", re: /^\/v1\/events$/,
    body: (b) => (Array.isArray(b) && b.length >= 1 && b.length <= 500 && b.every(isObj) ? null : "events must be 1 to 500 objects"),
  },
  {
    method: "POST", re: /^\/v1\/responses$/,
    body: (b) => (isObj(b) && onlyKeys(b, ["event_ids", "reason"]) && Array.isArray(b.event_ids) && typeof b.reason === "string" ? null : "a response body is {event_ids, reason} only"),
  },
  {
    // The one move a single person may make: shadow to canary. Never enforce, never an approval token.
    method: "POST", re: new RegExp(`^/v1/rules/${ID}/promote$`),
    body: (b) => (isObj(b) && onlyKeys(b, ["target", "reason"]) && b.target === "canary" && typeof b.reason === "string" ? null : "promotion may only target canary, with a reason and no approval"),
  },
  { method: "GET", re: new RegExp(`^/v1/rules/${ID}/retrohunt$`) },
  {
    // Computes and records a run over stored history. Never changes a ring.
    method: "POST", re: new RegExp(`^/v1/rules/${ID}/retrohunt$`),
    body: (b) => (isObj(b) && onlyKeys(b, ["wait"]) && (b.wait === undefined || typeof b.wait === "boolean") ? null : "a retrohunt body is {wait} only"),
  },
  { method: "GET", re: /^\/v1\/whoami$/, startupOnly: true },
  // Read-only probe used once at startup to learn whether the key can approve. Not reachable from tools.
  { method: "GET", re: /^\/v1\/approvals$/, startupOnly: true },
];

export interface ApiOptions { url: string; keyFile: string; timeoutMs?: number; maxBytes?: number }
export interface ApiResult { status: number; body: unknown }

export class ApiClient {
  readonly #url: string;
  readonly #key: string;
  readonly #timeoutMs: number;
  readonly #maxBytes: number;

  constructor(opts: ApiOptions) {
    this.#url = parseServiceUrl(opts.url);
    this.#key = readKeyFile(opts.keyFile);
    this.#timeoutMs = opts.timeoutMs ?? 20_000;
    this.#maxBytes = opts.maxBytes ?? 16 * 1024 * 1024;
  }

  /** Removes the key from any text before it can reach a log, an error or a tool result. */
  scrub(s: string): string { return s.split(this.#key).join("[key]"); }

  #route(method: string, path: string, body: unknown, startup: boolean): void {
    if (!path.startsWith("/v1/") || /[?#%\\\s]/.test(path) || path.includes("//")) throw new RouteRefused(`Refused: ${method} ${path.slice(0, 80)} is not a path this server may call.`);
    const hit = ROUTES.find((r) => r.method === method && r.re.test(path));
    if (!hit || (hit.startupOnly && !startup)) throw new RouteRefused(`Refused: ${method} ${path.slice(0, 80)} is not on this server's route allowlist.`);
    const why = hit.body?.(body);
    if (why) throw new RouteRefused(`Refused: ${why}.`);
    if (!hit.body && body !== undefined) throw new RouteRefused("Refused: this route takes no body.");
  }

  async request(method: Method, path: string, body?: unknown, headers: { idempotencyKey?: string } = {}): Promise<ApiResult> {
    return this.#send(method, path, body, headers, false);
  }

  /** Startup only: who this key is. Null when the service has no /v1/whoami yet. */
  async whoami(): Promise<{ role: string | null } | null> {
    try {
      const r = await this.#send("GET", "/v1/whoami", undefined, {}, true);
      const b = isObj(r.body) ? r.body : {};
      return { role: typeof b.role === "string" ? b.role : null };
    } catch (e) {
      if (e instanceof ApiError && (e.status === 404 || e.status === 405)) return null;
      throw e;
    }
  }

  /** Startup only: GET /v1/approvals answers 200 for an approver or admin key and 403 for anything lower. */
  async probeCanApprove(): Promise<{ canApprove: boolean; status: number }> {
    const r = await this.#send("GET", "/v1/approvals", undefined, {}, true, true);
    return { canApprove: r.status === 200, status: r.status };
  }

  async #send(method: Method, path: string, body: unknown, headers: { idempotencyKey?: string }, startup: boolean, tolerate = false): Promise<ApiResult> {
    this.#route(method, path, body, startup);
    const h: Record<string, string> = { authorization: `Bearer ${this.#key}`, accept: "application/json, application/yaml, text/plain" };
    if (body !== undefined) h["content-type"] = "application/json";
    if (headers.idempotencyKey && /^[A-Za-z0-9._:~-]{1,128}$/.test(headers.idempotencyKey)) h["idempotency-key"] = headers.idempotencyKey;
    let res: Response;
    try {
      res = await fetch(this.#url + path, { method, headers: h, ...(body !== undefined ? { body: JSON.stringify(body) } : {}), redirect: "manual", signal: AbortSignal.timeout(this.#timeoutMs) });
    } catch (e) {
      const timedOut = e instanceof Error && (e.name === "TimeoutError" || e.name === "AbortError");
      throw new ApiError(0, timedOut ? "timeout" : "unreachable", timedOut ? `The service did not answer within ${this.#timeoutMs / 1000} s.` : "The service could not be reached.");
    }
    if (res.status >= 300 && res.status < 400) throw new ApiError(res.status, "redirect", "The service answered with a redirect, which this server does not follow.");
    const text = await this.#readCapped(res);
    let parsed: unknown = text;
    if ((res.headers.get("content-type") ?? "").includes("json")) {
      try { parsed = JSON.parse(text); } catch { throw new ApiError(res.status, "bad_body", "The service answered with invalid JSON."); }
    }
    if (!res.ok && !(tolerate && res.status === 403)) {
      const e = isObj(parsed) && isObj(parsed.error) ? parsed.error : {};
      throw new ApiError(res.status, typeof e.code === "string" ? e.code : "error", this.scrub(typeof e.message === "string" ? e.message : `The service answered ${res.status}.`));
    }
    return { status: res.status, body: parsed };
  }

  async #readCapped(res: Response): Promise<string> {
    if (!res.body) return "";
    const reader = res.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > this.#maxBytes) { await reader.cancel(); throw new ApiError(res.status, "too_large", "The service's answer is larger than this server accepts."); }
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  }
}
