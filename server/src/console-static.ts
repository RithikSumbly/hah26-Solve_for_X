/**
 * Serves the built console (console/dist) from the service itself, on the API's own origin, when MITHRIDATE_CONSOLE_DIR is set.
 * Cookies, CSRF checks and WebAuthn all need one origin, so the console cannot live on a second port in a deployment. Static
 * files only: no directory listing, no path outside the folder (symbolic links resolved), no write. The pages are public (they
 * hold no data); every call they make goes to /v1 with its own credential. Headers: a script policy with no inline script and no
 * eval, `frame-ancestors 'none'`, no sniffing, no referrer, same-origin isolation. Only the API-docs page, which loads Redoc, gets
 * inline styles and a blob worker.
 */
import fs from "node:fs";
import path from "node:path";
import type { FastifyInstance } from "fastify";
import type { Config } from "./config.ts";

const TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png", ".jpg": "image/jpeg", ".ico": "image/x-icon", ".webp": "image/webp",
  ".woff2": "font/woff2", ".woff": "font/woff", ".txt": "text/plain; charset=utf-8", ".map": "application/json; charset=utf-8",
};

export const CONSOLE_CSP = "default-src 'self'; script-src 'self'; style-src 'self'; style-src-attr 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; worker-src 'none'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
export const DOCS_CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob: https://cdn.redoc.ly; font-src 'self' data:; connect-src 'self'; worker-src blob:; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

/** The sandbox banner text. The next reset is the start plus whole periods, the first one after `now`, in UTC. */
export function sandboxBannerText(cfg: Pick<Config, "sandboxResetHours" | "sandboxStartedAt">, now = Date.now()): string {
  const period = cfg.sandboxResetHours * 3_600_000;
  let next = cfg.sandboxStartedAt + period;
  if (next <= now) next += Math.ceil((now - next + 1) / period) * period;
  const hhmm = new Date(next).toISOString().slice(11, 16);
  const every = cfg.sandboxResetHours === 1 ? "every hour" : `every ${cfg.sandboxResetHours} hours`;
  return `Public sandbox: try anything as any of the demo people. It starts fresh ${every} (next at ${hhmm} UTC). Please use made-up data.`;
}
export const bannerHtml = (text: string): string =>
  `<div id="sandbox-banner" role="status" style="position:relative;z-index:50;padding:9px 40px;font:600 13px/1.35 system-ui,sans-serif;color:#f6d28b;background:#33230c;border-bottom:1px solid #e8b04b;text-align:center">${text.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!)}</div>`;

export function registerConsole(app: FastifyInstance, cfg: Config): void {
  if (!cfg.consoleDir) return;
  let root: string;
  try {
    root = fs.realpathSync(path.resolve(cfg.consoleDir));
    if (!fs.statSync(path.join(root, "index.html")).isFile()) throw new Error("no index.html");
  } catch {
    app.log.warn({ dir: path.basename(cfg.consoleDir) }, "MITHRIDATE_CONSOLE_DIR has no built console (index.html). The console is not served. Run `npm run build` in console/.");
    return;
  }
  const serve = async (req: { url: string }, reply: { callNotFound(): void; header(k: string, v: string): unknown; type(t: string): unknown; send(b: unknown): unknown }) => {
    let pathname: string;
    try {
      pathname = decodeURIComponent(req.url.split("?")[0]!);
    } catch {
      return reply.callNotFound();
    }
    if (pathname.startsWith("/v1/") || pathname === "/v1" || pathname.includes("\0") || pathname.includes("\\")) return reply.callNotFound();
    const rel = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
    const file = path.resolve(root, rel);
    if (file !== root && !file.startsWith(root + path.sep)) return reply.callNotFound();
    let real: string;
    try {
      real = fs.realpathSync(file);
      if (!real.startsWith(root + path.sep) || !fs.statSync(real).isFile()) return reply.callNotFound();
    } catch {
      return reply.callNotFound();
    }
    const ext = path.extname(real).toLowerCase();
    const type = TYPES[ext];
    if (!type) return reply.callNotFound();
    const isDocs = path.basename(real) === "docs.html";
    reply.header("content-security-policy", isDocs ? DOCS_CSP : CONSOLE_CSP);
    reply.header("cache-control", ext === ".html" ? "no-cache" : rel.startsWith("assets/") ? "public, max-age=31536000, immutable" : "public, max-age=3600");
    reply.header("cross-origin-opener-policy", "same-origin");
    reply.header("cross-origin-resource-policy", "same-origin");
    reply.header("x-frame-options", "DENY");
    reply.header("permissions-policy", "camera=(), microphone=(), geolocation=(), payment=()");
    reply.type(type);
    // The public sandbox puts its notice at the top of every page (the sign-in page and the API docs included).
    if (cfg.sandbox && ext === ".html") {
      const html = fs.readFileSync(real, "utf8");
      return reply.send(/<body[^>]*>/i.test(html) ? html.replace(/<body[^>]*>/i, (m) => m + bannerHtml(sandboxBannerText(cfg))) : html);
    }
    return reply.send(fs.readFileSync(real));
  };
  const opts = { config: { static: true }, schema: { hide: true } } as const;
  app.get("/", opts, serve as never);
  app.get("/*", opts, serve as never);
}
