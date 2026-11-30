import { randomBytes } from "node:crypto";
import type { Store } from "../db.ts";
import type { JobOptions } from "./runtime.ts";

interface Job { name: string; every: number; fn: () => void | Promise<void>; heavy: boolean; timeoutMs: number; nextAt: number; running: boolean }
export interface JobState { name: string; every_s: number; heavy: boolean; running: boolean; last_run: string | null; last_error: string | null }

/**
 * One interval wheel for every feature job. A lease row per job (`feature_jobs`) keeps two processes on one database from
 * running the same job twice; an in-process flag keeps one run from overlapping the next; a heavy job also waits for one of
 * `heavyMax` slots. A run past its timeout is recorded as an error and the lease is released, but the job does not start again
 * until the late run actually finishes. Jobs do not run until `start()`.
 *
 * Heavy jobs are serialised here and must reach the engine through the facade (`scanRule`, `scanSigma`): evaluation workers are
 * sandboxed child processes that run only the engine, never feature code.
 */
export class FeatureJobs {
  static readonly DDL = "CREATE TABLE IF NOT EXISTS feature_jobs (name TEXT PRIMARY KEY, leased_until INTEGER NOT NULL DEFAULT 0, holder TEXT, last_run TEXT, last_error TEXT)";
  private readonly jobs = new Map<string, Job>();
  private readonly store: Store;
  private readonly heavyMax: number;
  private readonly log: (o: object, m: string) => void;
  private readonly holder = randomBytes(6).toString("hex");
  private heavyRunning = 0;
  private timer: NodeJS.Timeout | null = null;

  constructor(store: Store, heavyMax: number, log: (o: object, m: string) => void) {
    this.store = store;
    this.heavyMax = Math.max(1, heavyMax);
    this.log = log;
    store.db.exec(FeatureJobs.DDL);
  }

  add(feature: string, name: string, seconds: number, fn: () => void | Promise<void>, opts: JobOptions = {}): void {
    if (!/^[a-z][a-z0-9-]{0,40}$/.test(name)) throw new Error(`Job name ${name} must be lowercase letters, digits and dashes.`);
    if (!(seconds >= 1 && seconds <= 86_400)) throw new Error("A job runs every 1 to 86,400 seconds.");
    const full = `${feature}.${name}`;
    if (this.jobs.has(full)) throw new Error(`Job ${full} is already registered.`);
    this.jobs.set(full, { name: full, every: seconds * 1000, fn, heavy: !!opts.heavy, timeoutMs: opts.timeoutMs ?? 30_000, nextAt: Date.now() + seconds * 1000, running: false });
  }

  start(): void {
    if (this.timer || this.jobs.size === 0) return;
    this.timer = setInterval(() => this.tick(), 1000);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
    this.timer = null;
  }

  state(prefix?: string): JobState[] {
    const out: JobState[] = [];
    for (const j of this.jobs.values()) {
      if (prefix && !j.name.startsWith(`${prefix}.`)) continue;
      const r = this.store.db.prepare("SELECT last_run, last_error FROM feature_jobs WHERE name=?").get(j.name) as { last_run: string | null; last_error: string | null } | undefined;
      out.push({ name: j.name, every_s: j.every / 1000, heavy: j.heavy, running: j.running, last_run: r?.last_run ?? null, last_error: r?.last_error ?? null });
    }
    return out;
  }

  private tick(): void {
    const now = Date.now();
    for (const j of this.jobs.values()) if (j.nextAt <= now && !j.running) void this.run(j);
  }

  /** Test hook: runs a job now, once, if it can be leased. */
  async runNow(name: string): Promise<boolean> {
    const j = this.jobs.get(name);
    if (!j) throw new Error(`No job ${name}.`);
    return this.run(j);
  }

  private lease(j: Job): boolean {
    const now = Date.now();
    return this.store.tx(() => {
      this.store.db.prepare("INSERT OR IGNORE INTO feature_jobs (name, leased_until) VALUES (?, 0)").run(j.name);
      const r = this.store.db.prepare("UPDATE feature_jobs SET leased_until=?, holder=? WHERE name=? AND leased_until < ?").run(now + j.timeoutMs + 5000, this.holder, j.name, now);
      return Number(r.changes) === 1;
    });
  }

  private async run(j: Job): Promise<boolean> {
    if (j.running) return false;
    if (j.heavy && this.heavyRunning >= this.heavyMax) return false;
    j.nextAt = Date.now() + j.every;
    if (!this.lease(j)) return false;
    j.running = true;
    if (j.heavy) this.heavyRunning++;
    let error: string | null = null;
    const work = Promise.resolve().then(() => j.fn());
    let timer: NodeJS.Timeout | undefined;
    try {
      await Promise.race([work, new Promise<never>((_, rej) => { timer = setTimeout(() => rej(new Error(`timed out after ${j.timeoutMs} ms`)), j.timeoutMs); })]);
    } catch (err) {
      error = (err as Error).message.slice(0, 300);
      this.log({ job: j.name, err: error }, "A feature job failed.");
    } finally {
      if (timer) clearTimeout(timer);
    }
    const settle = () => {
      j.running = false;
      if (j.heavy) this.heavyRunning--;
    };
    // The overlap guard and the heavy slot stay held until the work really ends, even after a timeout.
    void work.then(settle, settle);
    try {
      this.store.db.prepare("UPDATE feature_jobs SET leased_until=0, last_run=?, last_error=? WHERE name=?").run(new Date().toISOString(), error, j.name);
    } catch {
      /* the database is closing */
    }
    return true;
  }
}
