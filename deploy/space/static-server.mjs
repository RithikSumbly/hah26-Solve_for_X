#!/usr/bin/env node
// A small static file server on node:http, no dependencies. Serves one directory (the story site's dist/).
//
//   node deploy/space/static-server.mjs --dir site/dist [--port 7860] [--host 0.0.0.0]
//
// GET and HEAD only. "/" is index.html. A path that leaves the directory, by traversal, an encoded separator, a NUL byte or a symbolic
// link, is a 404. Hashed assets (under /assets/ or with a hash in the name) are cached for a year as immutable; index.html is never cached.
import fs from "node:fs";
import http from "node:http";
import path from "node:path";

const argv = process.argv.slice(2);
const opt = (f, d) => { const i = argv.indexOf(`--${f}`); return i >= 0 ? argv[i + 1] : d; };
const DIR = fs.realpathSync(path.resolve(opt("dir", "dist")));
const PORT = Number(opt("port", process.env.PORT ?? 7860));
const HOST = opt("host", "0.0.0.0");

const TYPES = {
  ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8", ".json": "application/json; charset=utf-8", ".svg": "image/svg+xml", ".png": "image/png",
  ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp", ".woff2": "font/woff2", ".wasm": "application/wasm",
  ".txt": "text/plain; charset=utf-8",
};
const BASE_HEADERS = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" };

function send(res, status, headers, body, head) {
  res.writeHead(status, { ...BASE_HEADERS, ...headers });
  res.end(head ? undefined : body);
}
const notFound = (res, head) => send(res, 404, { "Content-Type": "text/plain; charset=utf-8", "Cache-Control": "no-store" }, "Not found\n", head);

/** The real path of a file inside DIR for a request path, or null. */
function resolveFile(rawPath) {
  let p;
  try { p = decodeURIComponent(rawPath); } catch { return null; }
  if (p.includes("\0") || p.includes("\\")) return null;
  p = path.posix.normalize(p);
  if (!p.startsWith("/")) return null;
  if (p.endsWith("/")) p += "index.html";
  const candidate = path.join(DIR, ...p.split("/").filter(Boolean));
  let real;
  try { real = fs.realpathSync(candidate); } catch { return null; }
  if (real !== DIR && !real.startsWith(DIR + path.sep)) return null;
  let st;
  try { st = fs.statSync(real); } catch { return null; }
  return st.isFile() ? { real, size: st.size, mtime: st.mtime } : null;
}

const server = http.createServer((req, res) => {
  const head = req.method === "HEAD";
  if (req.method !== "GET" && !head) return send(res, 405, { Allow: "GET, HEAD", "Content-Type": "text/plain; charset=utf-8" }, "Method not allowed\n");
  const rawPath = (req.url ?? "/").split("?")[0].split("#")[0];
  if (!rawPath.startsWith("/")) return notFound(res, head);
  const f = resolveFile(rawPath);
  if (!f) return notFound(res, head);
  const ext = path.extname(f.real).toLowerCase();
  const isIndex = path.basename(f.real) === "index.html";
  const hashed = !isIndex && (/[\\/]assets[\\/]/.test(f.real) || /[.-][A-Za-z0-9_-]{8,}\.[a-z0-9]+$/.test(path.basename(f.real)));
  const etag = `"${f.size.toString(16)}-${Math.floor(f.mtime.getTime() / 1000).toString(16)}"`;
  const headers = {
    "Content-Type": TYPES[ext] ?? "application/octet-stream",
    "Content-Length": String(f.size),
    "Cache-Control": isIndex ? "no-cache" : hashed ? "public, max-age=31536000, immutable" : "public, max-age=3600",
    ETag: etag,
  };
  if (req.headers["if-none-match"] === etag) return send(res, 304, { ETag: etag, "Cache-Control": headers["Cache-Control"] }, undefined, true);
  res.writeHead(200, { ...BASE_HEADERS, ...headers });
  if (head) return res.end();
  const stream = fs.createReadStream(f.real);
  stream.on("error", () => res.destroy());
  stream.pipe(res);
});
server.requestTimeout = 30000;
server.headersTimeout = 15000;
server.listen(PORT, HOST, () => console.log(`static-server: ${DIR} on http://${HOST}:${PORT}`));
for (const s of ["SIGINT", "SIGTERM"]) process.on(s, () => server.close(() => process.exit(0)));
