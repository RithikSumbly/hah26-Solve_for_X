/**
 * Every call goes through `api()`. People sign in (a passkey) and the browser holds only the session cookie, which it cannot read
 * (HttpOnly, SameSite=Strict) and sends on its own; the one thing the page keeps is the CSRF token the service gave it at sign-in,
 * in memory, sent as x-csrf on every change. A key never reaches the browser: machines keep API keys, people do not use them.
 * The console calls /v1 on its own origin, because cookies, CSRF and WebAuthn all need one origin.
 */
export type PersonId = string;
export interface Person { id: PersonId; label: string; role: string }

/** What the service refused and why, in its own words (a 4xx with an error body): shown as is, never reworded. */
export interface Refusal { status: number; code: string; message: string }

export class ApiError extends Error {
  status: number;
  code: string;
  /** Set for any 4xx the service answered with {error:{code,message}}: a 403 or 409 reads the same everywhere. */
  refusal: Refusal | null;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
    this.refusal = status >= 400 && status < 500 ? { status, code, message } : null;
  }
}

export const apiMode = "session" as const;

let csrf = "";
/** The token the service returned at sign-in (or on GET /v1/me), kept in memory only: never in a cookie or in storage. */
export function setCsrf(token: string): void { csrf = token; }

/**
 * Platform mode (several tenants behind one address). The page names its tenant before sign-in, in a header, and once signed in it
 * only trusts answers that say they came from that tenant: a response for another tenant is dropped, never drawn.
 */
let platform = false;
let tenant = "";
let confirmed = "";
const TENANT_KEY = "mth_tenant";
export const isPlatform = (): boolean => platform;
export function setPlatform(on: boolean): void {
  platform = on;
  if (on && !tenant) { try { tenant = sessionStorage.getItem(TENANT_KEY) ?? ""; } catch { /* no storage: the field is asked again */ } }
}
export const getTenant = (): string => tenant;
export function setTenant(id: string): void {
  tenant = id.trim().toLowerCase();
  confirmed = "";
  try { sessionStorage.setItem(TENANT_KEY, tenant); } catch { /* kept in memory only */ }
}
/** The tenant the service named for the signed-in person (GET /v1/me): from now on only its answers are shown. */
export function confirmTenant(id: string | undefined): void { confirmed = id ?? ""; }
function checkTenant(r: Response): void {
  const got = r.headers.get("x-mithridate-tenant");
  if (platform && confirmed && got && got !== confirmed) throw new ApiError(0, "tenant_mismatch", `The service answered for the tenant ${got}, not ${confirmed}. Nothing from it is shown.`);
}

let unauthorized: (() => void) | null = null;
/** Called once when a signed-in call is answered 401 (the session ended): the console shows the sign-in page again. */
export function onUnauthorized(f: (() => void) | null): void { unauthorized = f; }

export interface ApiOptions {
  method?: string;
  body?: unknown;
  /** Ignored: kept so pages written for the earlier console need no change. The session says who acts. */
  as?: PersonId;
  /** Extra request headers (for example `x-stepup` from the kit's confirmStepUp). */
  headers?: Record<string, string>;
  signal?: AbortSignal;
}

export async function api<T = any>(path: string, opts: ApiOptions = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { accept: "application/json", ...(opts.headers ?? {}) };
  if (opts.body !== undefined) headers["content-type"] = "application/json";
  if (method !== "GET") headers["x-csrf"] = csrf;
  if (platform && tenant) headers["x-mithridate-tenant"] = tenant;
  const init: RequestInit = { method, headers, credentials: "same-origin", ...(opts.body !== undefined ? { body: JSON.stringify(opts.body) } : {}), ...(opts.signal ? { signal: opts.signal } : {}) };
  let r: Response | null = null;
  // A 429 means the service did not process the request, so waiting for its Retry-After (1 s if absent, at most 5 s) and sending it again is safe for every method.
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      r = await fetch(path, init);
    } catch (e) {
      if ((e as Error).name === "AbortError") throw e;
      throw new ApiError(0, "network", "The service did not answer. Nothing changed.");
    }
    if (r.status !== 429) break;
    if (attempt < 3) {
      const ra = Number(r.headers.get("retry-after"));
      const wait = Math.min(5, Number.isFinite(ra) && ra > 0 ? ra : 1) * 1000;
      await new Promise<void>((res, rej) => {
        const t = setTimeout(res, wait);
        opts.signal?.addEventListener("abort", () => { clearTimeout(t); rej(new DOMException("Aborted", "AbortError")); }, { once: true });
      });
    }
  }
  if (!r) throw new ApiError(0, "network", "The service did not answer. Nothing changed.");
  checkTenant(r);
  const text = await r.text();
  let j: any = null;
  try { j = text ? JSON.parse(text) : null; } catch { /* not JSON */ }
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith("/v1/auth/") && unauthorized) { const f = unauthorized; unauthorized = null; f(); }
    if (r.status === 429) throw new ApiError(429, j?.error?.code ?? "rate_limited", "The service is busy. Trying again shortly.");
    throw new ApiError(r.status, j?.error?.code ?? "error", j?.error?.message ?? `The service answered ${r.status}.`);
  }
  return j as T;
}

export type ResourceState<T> = { state: "loading" } | { state: "ready"; data: T; at: number } | { state: "refused"; error: ApiError } | { state: "error"; error: ApiError };
export interface Resource<T> { get(): ResourceState<T>; refresh(): void; stop(): void }

/**
 * A GET that keeps itself fresh: loads now, then every `every` ms, and stops when the route changes away from the page that
 * asked (the hash's first segment) or when `stop()` is called. A page keeps one per path and draws `get()` with the kit's
 * states: loading, ready, refused (a 4xx, in the service's words) or error (the service did not answer). `onChange` is
 * called when the state changes (pass `ctx.schedule`).
 */
export function useResource<T = any>(path: string, o: { every?: number; as?: PersonId; onChange?: () => void } = {}): Resource<T> {
  const route = () => location.hash.replace(/^#\/?/, "").split(/[/?]/)[0] ?? "";
  const home = route();
  let cur: ResourceState<T> = { state: "loading" };
  let ctrl: AbortController | null = null;
  let timer = 0;
  let stopped = false;
  const set = (s: ResourceState<T>) => { cur = s; o.onChange?.(); };
  const load = async () => {
    if (stopped) return;
    if (route() !== home) { stop(); return; }
    ctrl?.abort();
    ctrl = new AbortController();
    try {
      const data = await api<T>(path, { ...(o.as ? { as: o.as } : {}), signal: ctrl.signal });
      if (!stopped) set({ state: "ready", data, at: Date.now() });
    } catch (e) {
      if ((e as Error).name === "AbortError" || stopped) return;
      const err = e instanceof ApiError ? e : new ApiError(0, "error", "The service did not answer.");
      set({ state: err.refusal ? "refused" : "error", error: err });
    }
    if (!stopped && o.every) timer = window.setTimeout(() => void load(), o.every);
  };
  const stop = () => { stopped = true; ctrl?.abort(); clearTimeout(timer); window.removeEventListener("hashchange", onHash); };
  const onHash = () => { if (route() !== home) stop(); };
  window.addEventListener("hashchange", onHash);
  void load();
  return { get: () => cur, refresh: () => { clearTimeout(timer); void load(); }, stop };
}

export type Frame = { seq: number; type: string; data: any };

/**
 * Server-Sent Events over fetch with the session cookie (EventSource would also work, but fetch lets a 401 end the stream cleanly). Resumes with Last-Event-ID until the stream sends `end`.
 */
export function stream(responseId: string, onFrame: (f: Frame) => void, onEnd: () => void): () => void {
  let stopped = false;
  let last = 0;
  let ctrl: AbortController | null = null;
  const run = async () => {
    while (!stopped) {
      ctrl = new AbortController();
      let ended = false;
      try {
        const headers: Record<string, string> = { accept: "text/event-stream" };
        if (last) headers["last-event-id"] = String(last);
        if (platform && tenant) headers["x-mithridate-tenant"] = tenant;
        const r = await fetch(`/v1/responses/${encodeURIComponent(responseId)}/stream`, { headers, credentials: "same-origin", signal: ctrl.signal });
        checkTenant(r);
        if (!r.ok || !r.body) throw new Error(String(r.status));
        const reader = r.body.pipeThrough(new TextDecoderStream()).getReader();
        let buf = "";
        for (;;) {
          const { value, done } = await reader.read();
          if (done) break;
          buf += value;
          let i: number;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const block = buf.slice(0, i);
            buf = buf.slice(i + 2);
            let id = 0, type = "message", data = "";
            for (const line of block.split("\n")) {
              if (line.startsWith("id: ")) id = Number(line.slice(4));
              else if (line.startsWith("event: ")) type = line.slice(7);
              else if (line.startsWith("data: ")) data += line.slice(6);
            }
            if (!data) continue;
            if (type === "end") { ended = true; continue; }
            if (id) last = id;
            try { onFrame({ seq: id, type, data: JSON.parse(data) }); } catch { /* a malformed frame is skipped */ }
          }
        }
      } catch {
        if (stopped) return;
      }
      if (ended) { onEnd(); return; }
      if (!stopped) await new Promise((r) => setTimeout(r, 1500));
    }
  };
  void run();
  return () => { stopped = true; ctrl?.abort(); };
}
