/**
 * Request timeouts (security pass 9, M1). A client that sends headers and then stops, or trickles a body, used to hold its
 * connection and the bytes already buffered for ever. Four limits now cut it off:
 *  - headers: the whole header block within `headersMs` (Node's headersTimeout);
 *  - request: the whole request, body included, within `requestMs` (Node's requestTimeout). The default, ten minutes, lets an 8 MiB
 *    upload chunk through on a link of about 112 kbit/s;
 *  - stall: while a body is arriving, no gap longer than `bodyStallMs` between reads (a held body is cut off in seconds);
 *  - body: every route except a raw upload must have its whole body within `bodyMs` (bodies there are at most 1 MiB).
 * `keepAliveMs` closes idle keep-alive connections; `connectionMs` is the backstop for a socket that stays silent in both directions.
 * An answer in flight is never cut by these (a long server-side job may take longer than the stall limit): only receiving is.
 */
import type { IncomingMessage, Server, ServerResponse } from "node:http";

export interface HttpTimeouts { headersMs: number; requestMs: number; keepAliveMs: number; connectionMs: number; bodyStallMs: number; bodyMs: number }

export const DEFAULT_TIMEOUTS: HttpTimeouts = { headersMs: 20_000, requestMs: 600_000, keepAliveMs: 72_000, connectionMs: 900_000, bodyStallMs: 30_000, bodyMs: 60_000 };

/** The settings Fastify takes at construction (it applies requestTimeout, connectionTimeout and keepAliveTimeout to the server). */
export function fastifyTimeouts(t: HttpTimeouts): { requestTimeout: number; connectionTimeout: number; keepAliveTimeout: number } {
  return { requestTimeout: t.requestMs, connectionTimeout: t.connectionMs, keepAliveTimeout: t.keepAliveMs };
}

/** Apply the limits to any Node http(s) server (the platform front uses this too). */
export function applyServerTimeouts(server: Server, t: HttpTimeouts): void {
  server.headersTimeout = t.headersMs;
  server.requestTimeout = t.requestMs;
  server.keepAliveTimeout = t.keepAliveMs;
  server.setTimeout(t.connectionMs);
}

/**
 * Watches the body of one request: cut off (408, then close) when it stalls or runs past `limitMs`. Reads the socket's byte
 * counter, never the request's data events, so it does not change how the body is read. Returns a stop function.
 */
export function watchBody(req: IncomingMessage, res: ServerResponse, stallMs: number, limitMs: number): () => void {
  const socket = req.socket;
  if (!socket) return () => {};
  const started = Date.now();
  let seen = socket.bytesRead;
  let moved = started;
  const tick = Math.max(10, Math.min(1000, Math.floor(stallMs / 4)));
  const stop = () => { clearInterval(timer); };
  const cut = () => {
    stop();
    if (!res.headersSent && socket.writable) socket.write("HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    socket.destroy();
  };
  const timer = setInterval(() => {
    const now = Date.now();
    if (socket.bytesRead !== seen) { seen = socket.bytesRead; moved = now; }
    if (now - moved > stallMs || now - started > limitMs) cut();
  }, tick);
  timer.unref();
  req.once("end", stop);
  req.once("close", stop);
  res.once("close", stop);
  return stop;
}
