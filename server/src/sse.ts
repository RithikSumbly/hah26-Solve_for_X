import type { FastifyReply, FastifyRequest } from "fastify";
import type { Principal } from "./auth.ts";
import type { Config } from "./config.ts";
import { IMMUNE_EVENT_TYPES, type ImmuneEvent } from "./engine-adapter.ts";
import { ServiceError, type Service } from "./service.ts";

/** Open streams per key and in total. Every per-connection resource is bounded. */
export class StreamSlots {
  private perKey = new Map<string, number>();
  private total = 0;
  private closers = new Set<() => void>();
  private readonly cfg: Config;

  constructor(cfg: Config) {
    this.cfg = cfg;
  }

  acquire(p: Principal): () => void {
    const mine = this.perKey.get(p.ref) ?? 0;
    if (mine >= this.cfg.maxStreamsPerKey) throw new ServiceError(429, "too_many_streams", `Not opened. This key already holds ${mine} open streams, the limit. Close one first.`, 5);
    if (this.total >= this.cfg.maxStreamsTotal) throw new ServiceError(503, "too_many_streams", "Not opened. The service holds its limit of open streams. Retry in 5 s.", 5);
    this.perKey.set(p.ref, mine + 1);
    this.total++;
    let done = false;
    return () => {
      if (done) return;
      done = true;
      this.total--;
      const n = (this.perKey.get(p.ref) ?? 1) - 1;
      if (n <= 0) this.perKey.delete(p.ref);
      else this.perKey.set(p.ref, n);
    };
  }

  get open(): number {
    return this.total;
  }

  /** Registers a way to end a stream at shutdown. Returns the unregister function. */
  track(close: () => void): () => void {
    this.closers.add(close);
    return () => this.closers.delete(close);
  }

  /** Shutdown: every open stream ends now (clients resume with Last-Event-ID), so close never waits on them. */
  closeAll(): void {
    for (const c of [...this.closers]) c();
  }
}

const safeType = (t: string) => (IMMUNE_EVENT_TYPES.has(t) || t === "end" ? t : "trace");

/**
 * Server-Sent Events for one response: replay from the database in pages (honouring backpressure),
 * then live. Ends with `event: end` when the response reaches a terminal state. Closes without `end`
 * after the maximum stream time or when a slow client falls too far behind; EventSource reconnects
 * with Last-Event-ID and resumes exactly where it stopped.
 */
export async function streamResponse(req: FastifyRequest, reply: FastifyReply, svc: Service, slots: StreamSlots, cfg: Config): Promise<void> {
  const id = (req.params as { id: string }).id;
  if (!svc.db.prepare("SELECT 1 FROM responses WHERE id=?").get(id)) throw new ServiceError(404, "not_found", "No such response.");
  const after = Math.max(0, Number.parseInt(String(req.headers["last-event-id"] ?? "0"), 10) || 0);
  const release = slots.acquire(req.principal!);
  reply.hijack();
  const raw = reply.raw;
  raw.writeHead(200, {
    "content-type": "text/event-stream; charset=utf-8", "cache-control": "no-store", connection: "keep-alive",
    "x-accel-buffering": "no", "x-content-type-options": "nosniff", "x-request-id": req.id,
    "content-security-policy": "default-src 'none'",
  });
  let closed = false;
  let last = after;
  let replaying = true;
  const buffered: [number, ImmuneEvent][] = [];
  let backlog = 0;
  const MAX_BACKLOG = 2000;

  const drain = () => new Promise<void>((resolve) => {
    if (closed || !raw.writableNeedDrain) return resolve();
    const done = () => { raw.off("drain", done); raw.off("close", done); resolve(); };
    raw.once("drain", done);
    raw.once("close", done);
  });
  const write = (chunk: string): boolean => (closed ? false : raw.write(chunk));
  const frame = (seq: number, type: string, data: unknown) => write(`id: ${seq}\nevent: ${safeType(type)}\ndata: ${JSON.stringify(data)}\n\n`);
  const cleanup = () => {
    if (closed) return;
    closed = true;
    clearInterval(hb);
    clearTimeout(limit);
    unsub();
    untrack();
    release();
  };
  const end = (withEnd: boolean, note?: string) => {
    if (closed) return;
    if (note) write(`: ${note}\n\n`);
    if (withEnd) write("event: end\ndata: {}\n\n");
    cleanup();
    raw.end();
  };
  const unsub = svc.subscribe(id, (seq, ev) => {
    if (closed) return;
    if (replaying) {
      if (buffered.length >= MAX_BACKLOG) return end(false, "stream fell behind; reconnect with Last-Event-ID");
      buffered.push([seq, ev]);
      return;
    }
    if (seq === -1) return end(true);
    if (seq <= last) return;
    last = seq;
    if (!frame(seq, ev.type, ev)) {
      backlog++;
      if (backlog > MAX_BACKLOG) end(false, "stream fell behind; reconnect with Last-Event-ID");
    } else backlog = 0;
  });
  const untrack = slots.track(() => end(false, "server shutting down; reconnect with Last-Event-ID"));
  const hb = setInterval(() => write(": ping\n\n"), 15_000);
  const limit = setTimeout(() => end(false, "stream time limit reached; reconnect with Last-Event-ID"), cfg.streamMaxSeconds * 1000);
  req.raw.on("close", cleanup);

  try {
    const page = svc.db.prepare("SELECT seq, type, json FROM response_events WHERE response_id=? AND seq>? ORDER BY seq LIMIT 200");
    for (;;) {
      const rows = page.all(id, last) as { seq: number; type: string; json: string }[];
      if (rows.length === 0 || closed) break;
      for (const r of rows) {
        last = r.seq;
        if (!frame(r.seq, r.type, JSON.parse(r.json))) await drain();
        if (closed) return;
      }
    }
    const status = (svc.db.prepare("SELECT status FROM responses WHERE id=?").get(id) as { status: string }).status;
    replaying = false;
    let ended = status === "complete" || status === "failed";
    for (const [seq, ev] of buffered) {
      if (seq === -1) ended = true;
      else if (seq > last) {
        last = seq;
        frame(seq, ev.type, ev);
      }
    }
    buffered.length = 0;
    if (ended) end(true);
  } catch (err) {
    req.log.error({ err: (err as Error).message }, "Stream failed.");
    end(false);
  }
}
