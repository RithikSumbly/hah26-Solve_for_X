/**
 * Admission control primitives. Every per-client structure is bounded: buckets live in an LRU map,
 * so address rotation evicts the oldest bucket instead of clearing every bucket at once.
 */

/** Token bucket per id, refilled continuously. `perMinute` tokens per minute, burst of `burst` (default perMinute). */
export class RateLimiter {
  private buckets = new Map<string, { tokens: number; at: number }>();
  private readonly perMinute: number;
  private readonly burst: number;
  private readonly maxIds: number;

  constructor(perMinute: number, opts: { burst?: number; maxIds?: number } = {}) {
    this.perMinute = perMinute;
    this.burst = opts.burst ?? perMinute;
    this.maxIds = opts.maxIds ?? 50_000;
  }

  get enabled(): boolean {
    return this.perMinute > 0;
  }

  private refill(id: string, now: number): { tokens: number; at: number } {
    const rate = this.perMinute / 60_000;
    const b = this.buckets.get(id) ?? { tokens: this.burst, at: now };
    b.tokens = Math.min(this.burst, b.tokens + Math.max(0, now - b.at) * rate);
    b.at = now;
    // LRU: re-insert so the most recently used id is last.
    this.buckets.delete(id);
    this.buckets.set(id, b);
    while (this.buckets.size > this.maxIds) {
      const oldest = this.buckets.keys().next().value as string;
      this.buckets.delete(oldest);
    }
    return b;
  }

  private waitFor(b: { tokens: number }, cost: number): number {
    const rate = this.perMinute / 60_000;
    return Math.max(1, Math.ceil((cost - b.tokens) / rate / 1000));
  }

  /** Seconds to wait before `cost` tokens are available, without taking any. 0 when allowed. */
  peek(id: string, cost = 1, now = Date.now()): number {
    if (!this.enabled) return 0;
    const b = this.refill(id, now);
    return b.tokens >= cost ? 0 : this.waitFor(b, cost);
  }

  /** Takes `cost` tokens. Returns 0 if allowed, else seconds to wait (nothing taken). */
  take(id: string, cost = 1, now = Date.now()): number {
    if (!this.enabled) return 0;
    const b = this.refill(id, now);
    if (b.tokens < cost) return this.waitFor(b, cost);
    b.tokens -= cost;
    return 0;
  }

  /** Gives back tokens taken for work that turned out not to count (a reservation that succeeded). */
  refund(id: string, cost = 1, now = Date.now()): void {
    if (!this.enabled) return;
    const b = this.refill(id, now);
    b.tokens = Math.min(this.burst, b.tokens + cost);
  }

  /** Charges work already done; the bucket may go negative, so the next requests wait it off. */
  charge(id: string, cost: number, now = Date.now()): void {
    if (!this.enabled) return;
    const b = this.refill(id, now);
    b.tokens -= cost;
  }

  get size(): number {
    return this.buckets.size;
  }
}

export class BusyError extends Error {}

/** Counting semaphore with a bounded wait queue. `acquire` throws BusyError when the queue is full. */
export class Semaphore {
  private active = 0;
  private waiting: (() => void)[] = [];
  private readonly max: number;
  private readonly maxQueue: number;

  constructor(max: number, maxQueue: number) {
    this.max = Math.max(1, max);
    this.maxQueue = maxQueue;
  }

  async acquire(): Promise<() => void> {
    if (this.active >= this.max) {
      if (this.waiting.length >= this.maxQueue) throw new BusyError("busy");
      await new Promise<void>((resolve) => this.waiting.push(resolve));
    }
    this.active++;
    let released = false;
    return () => {
      if (released) return;
      released = true;
      this.active--;
      const next = this.waiting.shift();
      if (next) next();
    };
  }

  get load(): { active: number; waiting: number } {
    return { active: this.active, waiting: this.waiting.length };
  }
}

/** Bounded LRU cache. */
export class Lru<K, V> {
  private map = new Map<K, V>();
  private readonly max: number;

  constructor(max: number) {
    this.max = max;
  }

  get(k: K): V | undefined {
    const v = this.map.get(k);
    if (v === undefined) return undefined;
    this.map.delete(k);
    this.map.set(k, v);
    return v;
  }

  set(k: K, v: V): void {
    this.map.delete(k);
    this.map.set(k, v);
    while (this.map.size > this.max) this.map.delete(this.map.keys().next().value as K);
  }

  delete(k: K): void {
    this.map.delete(k);
  }

  clear(): void {
    this.map.clear();
  }

  get size(): number {
    return this.map.size;
  }
}
