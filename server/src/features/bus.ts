import { randomBytes } from "node:crypto";
import type { Store } from "../db.ts";

export interface BusEvent<T = unknown> { id: string; type: string; ts: string; data: T }
type Handler = (e: BusEvent) => void | Promise<void>;

/**
 * In-process event bus. `emit` queues the event with `store.onCommit`, so it is delivered after the transaction that
 * caused it commits (immediately when called outside one), never inside it, and never at all if that transaction rolls back.
 * Handlers run on a later turn of the event loop; an error in one is logged and does not reach the emitter or the other
 * handlers. Delivery is at-least-once from the emitter's point of view (a handler may be called again by a replaying
 * source) and handlers must be idempotent by `event.id`. It is NOT durable: an event is lost if the process ends between the
 * commit and the delivery. A feature that cannot lose one reads the tables the event describes (for example
 * `rule_hits` by `seq`) from a cursor of its own.
 */
export class FeatureBus {
  private readonly handlers = new Map<string, Set<Handler>>();
  private readonly store: Store;
  private readonly log: (o: object, m: string) => void;
  constructor(store: Store, log: (o: object, m: string) => void) {
    this.store = store;
    this.log = log;
  }

  on(type: string, h: Handler): () => void {
    const set = this.handlers.get(type) ?? new Set<Handler>();
    set.add(h);
    this.handlers.set(type, set);
    return () => { set.delete(h); };
  }

  emit(type: string, data: unknown): void {
    const ev: BusEvent = { id: `ev_${randomBytes(6).toString("hex")}`, type, ts: new Date().toISOString(), data };
    this.store.onCommit(() => this.deliver(ev));
  }

  private deliver(ev: BusEvent): void {
    const set = this.handlers.get(ev.type);
    if (!set || set.size === 0) return;
    const hs = [...set];
    setImmediate(() => {
      for (const h of hs) {
        try {
          const r = h(ev);
          if (r && typeof (r as Promise<void>).catch === "function") (r as Promise<void>).catch((err: unknown) => this.log({ type: ev.type, err: (err as Error)?.message }, "A feature's bus handler failed."));
        } catch (err) {
          this.log({ type: ev.type, err: (err as Error).message }, "A feature's bus handler failed.");
        }
      }
    });
  }
}
