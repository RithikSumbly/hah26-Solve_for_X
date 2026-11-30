/**
 * MOCK EDR. A local stand-in for an endpoint-detection-and-response product, written for development and tests.
 * It is NOT a real integration: it talks to nothing, protects nothing, and every answer says `"mock": true`.
 * It listens on 127.0.0.1 only. State lives in memory and is lost when the process stops.
 *
 *   node mock-edr.mjs [--port 0] [--control]
 *
 * Contract (what a real connector would have to answer the same way):
 *   GET  /v1/health                    -> {service:"mock-edr", mock:true}
 *   GET  /v1/hosts/:host               -> {host, state:"isolated"|"connected", isolated, since, mock:true}
 *   POST /v1/hosts/:host/isolate  {reason, request_id} -> {host, isolated:true, at, mock:true}
 *   POST /v1/hosts/:host/release  {reason, request_id} -> {host, isolated:false, at, mock:true}
 * With --control (tests only) it also answers:
 *   GET  /v1/_control/calls            -> every call it has received
 *   POST /v1/_control/fault {host, mode:"ignore_isolate"|"ignore_release"|null}
 *        makes it answer success but leave the state unchanged, so a caller's read-back check is exercised.
 * It prints `MOCK-EDR listening http://127.0.0.1:<port>` once ready; with --port 0 the system picks a free port.
 */
import http from "node:http";

const args = process.argv.slice(2);
const flag = (n) => args.includes(`--${n}`);
const opt = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 && args[i + 1] !== undefined ? args[i + 1] : d; };
const port = Number(opt("port", "0"));
const control = flag("control");

const hosts = new Map(); // lower-case name -> {isolated, since}
const faults = new Map(); // lower-case name -> mode
const calls = [];
const HOST = /^[A-Za-z0-9._-]{1,128}$/;

function send(res, status, body) {
  const text = JSON.stringify(body);
  res.writeHead(status, { "content-type": "application/json", "content-length": Buffer.byteLength(text), "x-mock-edr": "1" });
  res.end(text);
}
const stateOf = (h) => {
  const s = hosts.get(h);
  return { host: h, state: s?.isolated ? "isolated" : "connected", isolated: !!s?.isolated, since: s?.since ?? null, mock: true, service: "mock-edr" };
};

const server = http.createServer((req, res) => {
  const chunks = [];
  let size = 0;
  req.on("data", (c) => { size += c.length; if (size > 16384) { req.destroy(); } else chunks.push(c); });
  req.on("end", () => {
    let body = {};
    try { body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {}; } catch { return send(res, 400, { error: "bad_json", mock: true, service: "mock-edr" }); }
    const url = new URL(req.url ?? "/", "http://127.0.0.1");
    const path = url.pathname;
    const method = req.method ?? "GET";
    if (!path.startsWith("/v1/_control/")) calls.push({ method, path, at: new Date().toISOString(), body });
    if (method === "GET" && path === "/v1/health") return send(res, 200, { service: "mock-edr", mock: true, note: "A local mock. Not a real EDR." });
    if (control && method === "GET" && path === "/v1/_control/calls") return send(res, 200, { calls, mock: true, service: "mock-edr" });
    if (control && method === "POST" && path === "/v1/_control/fault") {
      const h = String(body.host ?? "").toLowerCase();
      if (!HOST.test(h)) return send(res, 400, { error: "bad_host", mock: true, service: "mock-edr" });
      if (body.mode) faults.set(h, String(body.mode)); else faults.delete(h);
      return send(res, 200, { host: h, mode: body.mode ?? null, mock: true, service: "mock-edr" });
    }
    const m = path.match(/^\/v1\/hosts\/([^/]+)(?:\/(isolate|release))?$/);
    if (!m) return send(res, 404, { error: "not_found", mock: true, service: "mock-edr" });
    let host;
    try { host = decodeURIComponent(m[1]).toLowerCase(); } catch { host = ""; }
    if (!HOST.test(host)) return send(res, 400, { error: "bad_host", mock: true, service: "mock-edr" });
    if (!m[2]) return method === "GET" ? send(res, 200, stateOf(host)) : send(res, 405, { error: "method", mock: true, service: "mock-edr" });
    if (method !== "POST") return send(res, 405, { error: "method", mock: true, service: "mock-edr" });
    if (typeof body.reason !== "string" || !body.reason || typeof body.request_id !== "string" || !body.request_id) return send(res, 400, { error: "reason_and_request_id_required", mock: true, service: "mock-edr" });
    const at = new Date().toISOString();
    const fault = faults.get(host);
    const isolate = m[2] === "isolate";
    if (!(fault === (isolate ? "ignore_isolate" : "ignore_release"))) {
      if (isolate) { if (!hosts.get(host)?.isolated) hosts.set(host, { isolated: true, since: at }); } else hosts.set(host, { isolated: false, since: null });
    }
    return send(res, 200, { host, isolated: isolate, at, mock: true, service: "mock-edr" });
  });
});
server.listen(port, "127.0.0.1", () => {
  const a = server.address();
  console.log(`MOCK-EDR listening http://127.0.0.1:${typeof a === "object" && a ? a.port : port}`);
});
const stop = () => server.close(() => process.exit(0));
process.on("SIGTERM", stop);
process.on("SIGINT", stop);
