/**
 * Retrohunt: every rule that reaches shadow is run over ALL stored history, not a window.
 *
 * Exact by construction. A SQLite FTS5 trigram index narrows the history to events that could match,
 * and the engine's own compiled rule confirms every candidate. The index is only used when the rule
 * yields a NECESSARY condition (an event that matches the rule must satisfy it); the extractor below
 * proves that case by case, and falls back to scanning every stored event whenever it cannot:
 *
 *  - Only literals of 3 or more code points of plain string patterns on the five indexed fields
 *    (Image, CommandLine, ParentImage, ParentCommandLine, OriginalFileName) are used.
 *  - The condition is the rule's own boolean structure: AND over the items of a selection and over
 *    the literal parts of a pattern, OR over alternatives and selections. A negation, a regular
 *    expression, a number, a field reference, an exists test, a field that is not indexed, or a
 *    literal under 3 characters contributes "no condition" (true), which can only widen the candidates.
 *  - The index holds the engine's own folding: `String(field).toLowerCase()` in JavaScript, exactly as
 *    the compiler folds plain patterns and event fields. SQLite's own folding is switched off
 *    (`case_sensitive 1`). For a case-sensitive (`cased`) match the text is not folded by the engine,
 *    but a substring survives JavaScript lower-casing everywhere except at a capital sigma (its
 *    lower case depends on the letters around it), so a cased literal containing U+03A3 is not used.
 *  - Query phrases are quoted MATCH phrases (substring semantics under the trigram tokenizer), never
 *    LIKE, so no wildcard or escape rule can drop an event.
 *
 * Per run it records: events scanned, prefilter candidates, confirmed hits by disposition (self, known,
 * foreign), first and last hit time, duration and the engine version, and it appends a ledger entry.
 * A hit on the customer's own normal activity (disposition self, outside the rule's seed incident)
 * blocks promotion past shadow, the same class of check as negative selection, run on the customer's own history.
 */
import { createHash } from "node:crypto";
import { performance } from "node:perf_hooks";
import type { Config } from "./config.ts";
import { FTS_COLUMNS, hasFts, type Db, type Store } from "./db.ts";
import type { Engine, ProcEvent } from "./engine-adapter.ts";
import type { AuditLedger } from "./ledger.ts";

// ---- necessary-condition extraction ---------------------------------------------------------------------------

export const INDEXED_FIELDS = ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "OriginalFileName"] as const;
const COLUMN_OF: Record<string, (typeof FTS_COLUMNS)[number]> = {
  Image: "image", CommandLine: "commandline", ParentImage: "parentimage", ParentCommandLine: "parentcommandline", OriginalFileName: "originalfilename",
};
/** A prefilter query with more phrases than this is not worth its size: the scan is full instead (still exact). */
export const MAX_PHRASES = 200;

/** null means "no condition": every event satisfies it as far as the prefilter can tell. */
export type Need = { t: "lit"; field: string; text: string } | { t: "and" | "or"; args: Need[] } | null;

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);

function key(n: NonNullable<Need>): string {
  return n.t === "lit" ? `${n.field}\u0001${n.text}` : `${n.t}(${n.args.map((a) => key(a!)).join("\u0002")})`;
}

export function and(args: Need[]): Need {
  const out: NonNullable<Need>[] = [];
  const seen = new Set<string>();
  for (const a of args) {
    if (a === null) continue;
    const parts = a.t === "and" ? a.args : [a];
    for (const p of parts) {
      const k = key(p!);
      if (!seen.has(k)) {
        seen.add(k);
        out.push(p!);
      }
    }
  }
  if (out.length === 0) return null;
  return out.length === 1 ? out[0]! : { t: "and", args: out };
}

export function or(args: Need[]): Need {
  if (args.length === 0 || args.some((a) => a === null)) return null;
  const out: NonNullable<Need>[] = [];
  const seen = new Set<string>();
  for (const a of args) {
    const parts = a!.t === "or" ? a!.args : [a!];
    for (const p of parts) {
      const k = key(p!);
      if (!seen.has(k)) {
        seen.add(k);
        out.push(p!);
      }
    }
  }
  return out.length === 1 ? out[0]! : { t: "or", args: out };
}

/** A literal usable by the trigram index: at least 3 code points, no NUL, and (when cased) no capital sigma. */
function usable(s: string, cased: boolean): boolean {
  if (s.includes("\u0000")) return false;
  if (cased && s.includes("Σ")) return false;
  let n = 0;
  for (const _ of s) if (++n >= 3) return true;
  return false;
}

function valueNeed(v: unknown, field: string, cased: boolean): Need {
  if (!isObj(v) || v.kind !== "str" || !Array.isArray(v.pattern)) return null;
  const lits: Need[] = [];
  for (const part of v.pattern as unknown[]) {
    if (!isObj(part) || part.k !== "lit" || typeof part.s !== "string") continue;
    const text = part.s.toLowerCase();
    if (usable(cased ? part.s : text, cased)) lits.push({ t: "lit", field, text });
  }
  return and(lits);
}

function itemNeed(item: unknown): Need {
  if (!isObj(item) || typeof item.resolved !== "string" || !Array.isArray(item.values)) return null;
  const field = item.resolved;
  if (!(field in COLUMN_OF)) return null;
  const cased = item.cased === true;
  const groups: Need[] = [];
  for (const alts of item.values as unknown[]) {
    if (!Array.isArray(alts)) return null;
    groups.push(or(alts.map((a) => valueNeed(a, field, cased))));
  }
  return item.all === true ? and(groups) : or(groups);
}

function selectionNeed(sel: unknown, depth = 0): Need {
  if (!isObj(sel) || depth > 20) return null;
  if (sel.kind === "map" && Array.isArray(sel.items)) return and((sel.items as unknown[]).map(itemNeed));
  if (sel.kind === "list" && Array.isArray(sel.maps)) return or((sel.maps as unknown[]).map((m) => selectionNeed(m, depth + 1)));
  return null;
}

function condNeed(c: unknown, sels: Record<string, Need>, depth = 0): Need {
  if (!isObj(c) || depth > 50) return null;
  switch (c.op) {
    case "ref":
      return typeof c.name === "string" && c.name in sels ? sels[c.name]! : null;
    case "not":
      return null; // a negation never narrows
    case "and":
      return Array.isArray(c.args) ? and((c.args as unknown[]).map((a) => condNeed(a, sels, depth + 1))) : null;
    case "or":
      return Array.isArray(c.args) ? or((c.args as unknown[]).map((a) => condNeed(a, sels, depth + 1))) : null;
    case "of": {
      if (!Array.isArray(c.names)) return null;
      const args = (c.names as unknown[]).map((n) => (typeof n === "string" && n in sels ? sels[n]! : null));
      return c.quant === "all" ? and(args) : or(args);
    }
    default:
      return null;
  }
}

/**
 * The necessary condition of a parsed rule (the engine's SigmaRule). Anything unrecognised gives null
 * (full scan): a rule shape this code does not understand is never narrowed.
 */
export function necessaryCondition(rule: unknown): Need {
  try {
    if (!isObj(rule) || !isObj(rule.selections)) return null;
    const sels: Record<string, Need> = {};
    for (const [name, sel] of Object.entries(rule.selections)) sels[name] = selectionNeed(sel);
    return condNeed(rule.condition, sels);
  } catch {
    return null;
  }
}

export function countPhrases(n: Need): number {
  return n === null ? 0 : n.t === "lit" ? 1 : n.args.reduce((a, x) => a + countPhrases(x), 0);
}

const quote = (s: string) => `"${s.replace(/"/g, '""')}"`;

function render(n: NonNullable<Need>): string {
  if (n.t === "lit") return `${COLUMN_OF[n.field]} : ${quote(n.text)}`;
  return `(${n.args.map((a) => render(a!)).join(n.t === "and" ? " AND " : " OR ")})`;
}

export interface Prefilter { mode: "fts" | "full"; reason: string; query: string | null; phrases: number }

export function planPrefilter(need: Need, ftsAvailable: boolean): Prefilter {
  if (!ftsAvailable) return { mode: "full", reason: "this SQLite has no FTS5 trigram tokenizer", query: null, phrases: 0 };
  if (need === null) return { mode: "full", reason: "the rule has no literal of 3 or more characters that every match must contain", query: null, phrases: 0 };
  const phrases = countPhrases(need);
  if (phrases > MAX_PHRASES) return { mode: "full", reason: `the necessary condition has ${phrases} phrases (over ${MAX_PHRASES})`, query: null, phrases };
  return { mode: "fts", reason: "necessary condition of the rule over the indexed fields", query: render(need), phrases };
}

// ---- the index ------------------------------------------------------------------------------------------------

/** The engine's own folding of one indexed field of an event (see the header). */
export function indexedText(e: Record<string, unknown>, field: string): string {
  const x = e[field];
  return x === undefined || x === null ? "" : String(x).toLowerCase();
}

export class EventIndex {
  private readonly ins;
  private readonly bump;
  private readonly db: Db;
  constructor(db: Db) {
    this.db = db;
    this.ins = hasFts(db)
      ? db.prepare(`INSERT OR REPLACE INTO events_fts (rowid, ${FTS_COLUMNS.join(", ")}) VALUES (?, ?, ?, ?, ?, ?)`)
      : null;
    this.bump = db.prepare("INSERT INTO retrohunt_meta (k, v) VALUES ('indexed_through', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v WHERE CAST(v AS INTEGER) < CAST(excluded.v AS INTEGER)");
  }
  get enabled(): boolean {
    return this.ins !== null;
  }
  /** Inside the transaction that inserts the event, so the index and the history never disagree after a crash. */
  add(seq: number, e: object): void {
    if (!this.ins) return;
    const r = e as Record<string, unknown>;
    this.ins.run(seq, ...INDEXED_FIELDS.map((f) => indexedText(r, f)));
    this.bump.run(String(seq));
  }
  indexedThrough(): number {
    const r = this.db.prepare("SELECT v FROM retrohunt_meta WHERE k='indexed_through'").get() as { v: string } | undefined;
    return r ? Number(r.v) : 0;
  }
  /** Removes rows for events about to be deleted (retention). */
  forget(whereSql: string, ...args: (string | number)[]): void {
    if (!this.ins) return;
    this.db.prepare(`DELETE FROM events_fts WHERE rowid IN (SELECT seq FROM events WHERE ${whereSql})`).run(...args);
  }
  /** Indexes events that were stored before the index existed. Synchronous, batched; run at boot before ingest. */
  backfill(store: Store, batch = 2000): number {
    if (!this.ins) return 0;
    let done = 0;
    for (;;) {
      const from = this.indexedThrough();
      const rows = this.db.prepare("SELECT seq, json FROM events WHERE seq > ? ORDER BY seq LIMIT ?").all(from, batch) as { seq: number; json: string }[];
      if (rows.length === 0) return done;
      store.tx(() => {
        for (const r of rows) {
          let e: object = {};
          try {
            e = JSON.parse(r.json) as object;
          } catch {
            /* an unreadable row is indexed empty: the engine could not match it either */
          }
          this.add(r.seq, e);
        }
      });
      done += rows.length;
    }
  }
}

// ---- the scan -------------------------------------------------------------------------------------------------

export type HitClass = "self" | "known" | "foreign";
export const classOf = (disposition: string): HitClass => (disposition === "self" ? "self" : disposition === "known" ? "known" : "foreign");

export interface Sample { seq: number; event_id: string; disposition: string; received_at: string; host: string | null; image: string | null; command_line: string | null; seed: boolean }

export interface ScanOptions {
  db: Db;
  test: (e: ProcEvent) => boolean;
  need: Need;
  /** Highest event seq in the snapshot. */
  throughSeq: number;
  /** Scan only events after this seq (default 0: all history). The seam's facade scans a range with it; a retrohunt never sets it. */
  fromSeq?: number;
  /** Highest seq the index covers; below throughSeq the scan is full (never a silent miss). */
  indexedThrough: number;
  seedIds?: ReadonlySet<string>;
  seedSignatures?: ReadonlySet<string>;
  /** Keep every hit's seq (the exactness test); the service keeps samples only. */
  collect?: boolean;
  /** Called about every 20 ms so the event loop keeps serving requests. */
  yieldNow?: () => Promise<void>;
  samplesPerClass?: number;
}

export interface ScanResult {
  prefilter: Prefilter;
  events_scanned: number;
  candidates: number;
  hits: number;
  by_class: Record<HitClass, number>;
  by_disposition: Record<string, number>;
  seed_hits: number;
  self_outside_seed: number;
  first_hit_at: string | null;
  last_hit_at: string | null;
  first_hit_event_time: string | null;
  last_hit_event_time: string | null;
  hosts: { distinct: number; top: { host: string; hits: number }[] };
  samples: { self: Sample[]; other: Sample[] };
  hit_seqs?: number[];
  /** What the run did not or could not check. A row that cannot be read or a matcher that throws is never a miss. */
  coverage: Coverage;
  duration_ms: number;
}

export interface Coverage {
  /** Events in the snapshot (seq at or below through_seq). */
  events_in_snapshot: number;
  /** Events the matcher was run on (every event in a full scan, the prefilter's candidates otherwise). */
  events_examined: number;
  skipped: { unparsable: number };
  errors: { matcher: number };
  samples: { seq: number; event_id: string; reason: string }[];
  complete: boolean;
}

const CHUNK = 512;

export async function scanHistory(o: ScanOptions): Promise<ScanResult> {
  const t0 = performance.now();
  let prefilter = planPrefilter(o.need, hasFts(o.db));
  if (prefilter.mode === "fts" && o.indexedThrough < o.throughSeq) {
    prefilter = { mode: "full", reason: "the index does not cover every stored event yet", query: null, phrases: prefilter.phrases };
  }
  const sql = prefilter.mode === "fts"
    ? "SELECT e.seq, e.id, e.json, e.disposition, e.signature, e.received_at FROM events_fts JOIN events e ON e.seq = events_fts.rowid WHERE events_fts MATCH ? AND events_fts.rowid > ? AND events_fts.rowid <= ? ORDER BY events_fts.rowid LIMIT ?"
    : "SELECT seq, id, json, disposition, signature, received_at FROM events WHERE seq > ? AND seq <= ? ORDER BY seq LIMIT ?";
  const stmt = o.db.prepare(sql);
  const from = o.fromSeq ?? 0;
  const scanned = (o.db.prepare("SELECT COUNT(*) c FROM events WHERE seq > ? AND seq <= ?").get(from, o.throughSeq) as { c: number }).c;
  const keep = o.samplesPerClass ?? 25;
  const res: ScanResult = {
    prefilter, events_scanned: scanned, candidates: 0, hits: 0, by_class: { self: 0, known: 0, foreign: 0 }, by_disposition: {}, seed_hits: 0, self_outside_seed: 0,
    first_hit_at: null, last_hit_at: null, first_hit_event_time: null, last_hit_event_time: null,
    hosts: { distinct: 0, top: [] }, samples: { self: [], other: [] }, duration_ms: 0,
    coverage: { events_in_snapshot: scanned, events_examined: 0, skipped: { unparsable: 0 }, errors: { matcher: 0 }, samples: [], complete: true },
  };
  const cov = res.coverage;
  const note = (seq: number, id: string, reason: string) => { if (cov.samples.length < 20) cov.samples.push({ seq, event_id: id, reason }); };
  if (prefilter.mode === "fts") {
    // Rows that are not valid JSON are never candidates (they index as empty), so count them here: a run
    // that cannot read part of the history must say so instead of reporting it as clean.
    const bad = o.db.prepare("SELECT seq, id FROM events WHERE seq > ? AND seq <= ? AND NOT json_valid(json)").all(from, o.throughSeq) as { seq: number; id: string }[];
    cov.skipped.unparsable += bad.length;
    for (const b of bad) note(b.seq, b.id, "stored row is not valid JSON");
  }
  if (o.collect) res.hit_seqs = [];
  const hosts = new Map<string, number>();
  let lastYield = performance.now();
  let after = from;
  for (;;) {
    const rows = (prefilter.mode === "fts"
      ? stmt.all(prefilter.query!, after, o.throughSeq, CHUNK)
      : stmt.all(after, o.throughSeq, CHUNK)) as { seq: number; id: string; json: string; disposition: string; signature: string; received_at: string }[];
    if (rows.length === 0) break;
    for (const row of rows) {
      res.candidates++;
      after = row.seq;
      let e: ProcEvent;
      try {
        e = JSON.parse(row.json) as ProcEvent;
      } catch {
        if (prefilter.mode === "full") { cov.skipped.unparsable++; note(row.seq, row.id, "stored row is not valid JSON"); }
        continue;
      }
      cov.events_examined++;
      let hit = false;
      try {
        hit = o.test(e);
      } catch (err) {
        cov.errors.matcher++; // an error is not a miss: it makes the run incomplete
        note(row.seq, row.id, `matcher error: ${(err as Error).message.split("\n")[0]!.slice(0, 120)}`);
      }
      if (!hit) continue;
      res.hits++;
      res.hit_seqs?.push(row.seq);
      const cls = classOf(row.disposition);
      res.by_class[cls]++;
      res.by_disposition[row.disposition] = (res.by_disposition[row.disposition] ?? 0) + 1;
      const seed = !!(o.seedIds?.has(row.id) || o.seedSignatures?.has(row.signature));
      if (seed) res.seed_hits++;
      else if (cls === "self") res.self_outside_seed++;
      if (res.first_hit_at === null || row.received_at < res.first_hit_at) res.first_hit_at = row.received_at;
      if (res.last_hit_at === null || row.received_at > res.last_hit_at) res.last_hit_at = row.received_at;
      const et = typeof e.UtcTime === "string" ? e.UtcTime : null;
      if (et !== null) {
        if (res.first_hit_event_time === null || et < res.first_hit_event_time) res.first_hit_event_time = et;
        if (res.last_hit_event_time === null || et > res.last_hit_event_time) res.last_hit_event_time = et;
      }
      const host = typeof e.Computer === "string" && e.Computer.trim() ? e.Computer.trim().toLowerCase() : null;
      if (host && (hosts.has(host) || hosts.size < 10_000)) hosts.set(host, (hosts.get(host) ?? 0) + 1);
      const bucket = !seed && cls === "self" ? res.samples.self : res.samples.other;
      if (bucket.length < keep) {
        bucket.push({
          seq: row.seq, event_id: row.id, disposition: row.disposition, received_at: row.received_at, host,
          image: typeof e.Image === "string" ? e.Image.slice(0, 260) : null, command_line: typeof e.CommandLine === "string" ? e.CommandLine.slice(0, 300) : null, seed,
        });
      }
    }
    if (o.yieldNow && performance.now() - lastYield > 20) {
      await o.yieldNow();
      lastYield = performance.now();
    }
  }
  res.hosts = { distinct: hosts.size, top: [...hosts.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, 10).map(([host, hits]) => ({ host, hits })) };
  cov.complete = cov.skipped.unparsable === 0 && cov.errors.matcher === 0;
  res.duration_ms = performance.now() - t0;
  return res;
}

// ---- the job runner (durable) -----------------------------------------------------------------------------------

export interface RetrohuntRow {
  id: number; rule_id: string; status: "queued" | "running" | "complete" | "failed"; trigger: string; requested_by: string; requested_at: string;
  started_at: string | null; finished_at: string | null; rule_sha256: string | null; engine_version: string | null; through_seq: number | null;
  events_scanned: number | null; candidates: number | null; mode: string | null; hits_total: number | null; hits_self: number | null;
  hits_known: number | null; hits_foreign: number | null; hits_seed: number | null; hits_self_outside_seed: number | null;
  first_hit_at: string | null; last_hit_at: string | null; duration_ms: number | null; detail: string | null; error: string | null; ledger_seq: number | null; attempts: number; result_sha256: string | null;
}

export const MAX_ATTEMPTS = 5;
/**
 * Hash of everything the gate relies on in a result. It goes into the signed ledger entry; the gate recomputes it
 * from the stored row and refuses on any difference, so an edited row cannot clear a promotion.
 */
export function resultDigest(r: { id: number; rule_id: string; rule_sha256: string | null; engine_version: string | null; through_seq: number | null; events_scanned: number | null; candidates: number | null; mode: string | null; hits_total: number | null; hits_self: number | null; hits_known: number | null; hits_foreign: number | null; hits_seed: number | null; hits_self_outside_seed: number | null; first_hit_at: string | null; last_hit_at: string | null }, c: Coverage | undefined): string {
  return createHash("sha256").update(JSON.stringify([
    r.id, r.rule_id, r.rule_sha256, r.engine_version, r.through_seq, r.events_scanned, r.candidates, r.mode, r.hits_total, r.hits_self, r.hits_known, r.hits_foreign,
    r.hits_seed, r.hits_self_outside_seed, r.first_hit_at, r.last_hit_at, c ? [c.events_in_snapshot, c.events_examined, c.skipped.unparsable, c.errors.matcher, c.complete] : null,
  ])).digest("hex");
}
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const nowIso = () => new Date().toISOString();

export interface RetrohunterDeps {
  store: Store;
  cfg: Config;
  engine: () => Engine | null;
  ledger: () => AuditLedger | null;
  log: { warn(o: object, m: string): void; error(o: object, m: string): void };
  closing: () => boolean;
}

export class Retrohunter {
  readonly index: EventIndex;
  private readonly db: Db;
  private busy = false;
  private waiters = new Map<number, ((r: RetrohuntRow) => void)[]>();

  private readonly d: RetrohunterDeps;
  constructor(d: RetrohunterDeps) {
    this.d = d;
    this.db = d.store.db;
    this.index = new EventIndex(this.db);
  }

  get enabled(): boolean {
    return this.d.cfg.retrohunt;
  }

  /** Boot: index events stored before the index existed, and queue again any job a crash interrupted. */
  recover(): void {
    const n = this.index.backfill(this.d.store);
    if (n) this.d.log.warn({ events: n }, "Retrohunt index built for events stored before it existed.");
    this.db.prepare("UPDATE retrohunts SET status='queued', started_at=NULL WHERE status='running'").run();
    this.kick();
  }

  engineVersion(): string {
    const v = (this.d.engine() as unknown as { ENGINE_VERSION?: unknown } | null)?.ENGINE_VERSION;
    return typeof v === "string" ? v : "unknown";
  }

  /** Inside the caller's transaction. One queued or running job per rule: asking again returns it. */
  enqueue(ruleId: string, trigger: string, requestedBy: string): { id: number; deduped: boolean } {
    const open = this.db.prepare("SELECT id FROM retrohunts WHERE rule_id=? AND status IN ('queued','running') ORDER BY id LIMIT 1").get(ruleId) as { id: number } | undefined;
    if (open) return { id: open.id, deduped: true };
    const r = this.db.prepare("INSERT INTO retrohunts (rule_id, status, trigger, requested_by, requested_at) VALUES (?, 'queued', ?, ?, ?)").run(ruleId, trigger, requestedBy, nowIso());
    this.d.store.onCommit(() => this.kick());
    return { id: Number(r.lastInsertRowid), deduped: false };
  }

  get(id: number): RetrohuntRow | undefined {
    return this.db.prepare("SELECT * FROM retrohunts WHERE id=?").get(id) as RetrohuntRow | undefined;
  }

  latest(ruleId: string, status?: string): RetrohuntRow | undefined {
    return (status
      ? this.db.prepare("SELECT * FROM retrohunts WHERE rule_id=? AND status=? ORDER BY id DESC LIMIT 1").get(ruleId, status)
      : this.db.prepare("SELECT * FROM retrohunts WHERE rule_id=? ORDER BY id DESC LIMIT 1").get(ruleId)) as RetrohuntRow | undefined;
  }

  list(ruleId: string, limit = 20): RetrohuntRow[] {
    return this.db.prepare("SELECT * FROM retrohunts WHERE rule_id=? ORDER BY id DESC LIMIT ?").all(ruleId, limit) as unknown as RetrohuntRow[];
  }

  /** Resolves when the job is complete or failed, or at the timeout with the row as it then stands. */
  wait(id: number, timeoutMs: number): Promise<RetrohuntRow> {
    const now = this.get(id);
    if (now && (now.status === "complete" || now.status === "failed")) return Promise.resolve(now);
    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        const list = this.waiters.get(id) ?? [];
        this.waiters.set(id, list.filter((f) => f !== fin));
        resolve(this.get(id)!);
      }, timeoutMs);
      const fin = (r: RetrohuntRow) => {
        clearTimeout(timer);
        resolve(r);
      };
      this.waiters.set(id, [...(this.waiters.get(id) ?? []), fin]);
    });
  }

  private settle(id: number): void {
    const row = this.get(id);
    const fs = this.waiters.get(id);
    this.waiters.delete(id);
    if (row && fs) for (const f of fs) f(row);
  }

  kick(): void {
    if (this.busy || this.d.closing() || !this.enabled || !this.d.engine() || !this.d.ledger()) return;
    const claimed = this.d.store.tx(() => {
      const next = this.db.prepare("SELECT id FROM retrohunts WHERE status='queued' ORDER BY id LIMIT 1").get() as { id: number } | undefined;
      if (!next) return null;
      this.db.prepare("UPDATE retrohunts SET status='running', started_at=?, attempts=attempts+1 WHERE id=?").run(nowIso(), next.id);
      return next.id;
    });
    if (claimed === null) return;
    this.busy = true;
    void this.run(claimed).catch((err) => this.d.log.error({ err: (err as Error).message, retrohunt_id: claimed }, "Retrohunt crashed.")).finally(() => {
      this.busy = false;
      this.settle(claimed);
      setImmediate(() => this.kick());
    });
  }

  private fail(id: number, ruleId: string, error: string): void {
    this.d.store.tx(() => {
      const upd = this.db.prepare("UPDATE retrohunts SET status='failed', finished_at=?, error=? WHERE id=? AND status='running'").run(nowIso(), error.slice(0, 500), id);
      if (upd.changes !== 1) return;
      const e = this.d.ledger()!.append("service", "retrohunt.failed", ruleId, { retrohunt_id: id, error: error.slice(0, 500) });
      this.db.prepare("UPDATE retrohunts SET ledger_seq=? WHERE id=?").run(e.seq, id);
    });
  }

  private async run(id: number): Promise<void> {
    const job = this.get(id)!;
    const engine = this.d.engine()!;
    const rule = this.db.prepare("SELECT id, yaml, response_id FROM rules WHERE id=?").get(job.rule_id) as { id: string; yaml: string; response_id: string } | undefined;
    if (!rule) return this.fail(id, job.rule_id, "No such rule.");
    if (job.attempts > MAX_ATTEMPTS) return this.fail(id, job.rule_id, `Interrupted by ${job.attempts - 1} restarts.`);
    let test: (e: ProcEvent) => boolean;
    let need: Need;
    try {
      const parsed = engine.parseSigma(rule.yaml);
      test = engine.compile(parsed);
      need = necessaryCondition(parsed);
    } catch (err) {
      return this.fail(id, job.rule_id, `The rule does not compile: ${(err as Error).message.split("\n")[0]}`);
    }
    // The seed incident's own events are the attack the rule was bred for, not normal activity.
    const resp = this.db.prepare("SELECT event_ids FROM responses WHERE id=?").get(rule.response_id) as { event_ids: string } | undefined;
    const seedIds = new Set<string>(resp ? (JSON.parse(resp.event_ids) as string[]) : []);
    const seedSigs = new Set<string>();
    for (const sid of seedIds) {
      for (const r of this.db.prepare("SELECT signature FROM events WHERE id=?").all(sid) as { signature: string }[]) seedSigs.add(r.signature);
    }
    const through = (this.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
    const res = await scanHistory({
      db: this.db, test, need, throughSeq: through, indexedThrough: this.index.indexedThrough(), seedIds, seedSignatures: seedSigs,
      yieldNow: () => new Promise<void>((r) => setImmediate(r)),
    });
    if (this.d.closing()) return; // left running in the database; recover() queues it again
    const ruleSha = sha256(rule.yaml);
    const engineVersion = this.engineVersion();
    const detail = {
      prefilter: res.prefilter, coverage: res.coverage, hosts: res.hosts, samples: res.samples, by_disposition: res.by_disposition,
      window: this.windowOf(through), throughput_events_per_s: res.duration_ms > 0 ? Math.round(res.events_scanned / (res.duration_ms / 1000)) : null,
    };
    const digest = resultDigest({
      id, rule_id: job.rule_id, rule_sha256: ruleSha, engine_version: engineVersion, through_seq: through, events_scanned: res.events_scanned, candidates: res.candidates, mode: res.prefilter.mode,
      hits_total: res.hits, hits_self: res.by_class.self, hits_known: res.by_class.known, hits_foreign: res.by_class.foreign, hits_seed: res.seed_hits,
      hits_self_outside_seed: res.self_outside_seed, first_hit_at: res.first_hit_at, last_hit_at: res.last_hit_at,
    }, res.coverage);
    this.d.store.tx(() => {
      const upd = this.db.prepare(
        `UPDATE retrohunts SET status='complete', finished_at=?, rule_sha256=?, engine_version=?, through_seq=?, events_scanned=?, candidates=?, mode=?,
         hits_total=?, hits_self=?, hits_known=?, hits_foreign=?, hits_seed=?, hits_self_outside_seed=?, first_hit_at=?, last_hit_at=?, duration_ms=?, detail=?, result_sha256=?
         WHERE id=? AND status='running'`,
      ).run(
        nowIso(), ruleSha, engineVersion, through, res.events_scanned, res.candidates, res.prefilter.mode, res.hits, res.by_class.self, res.by_class.known, res.by_class.foreign,
        res.seed_hits, res.self_outside_seed, res.first_hit_at, res.last_hit_at, Math.round(res.duration_ms * 100) / 100, JSON.stringify(detail), digest, id,
      );
      if (upd.changes !== 1) return; // another run finished this job first: its ledger entry stands, none is added
      const e = this.d.ledger()!.append("service", "retrohunt.complete", job.rule_id, {
        retrohunt_id: id, result_sha256: digest, trigger: job.trigger, requested_by: job.requested_by, rule_sha256: ruleSha, engine_version: engineVersion, through_seq: through,
        events_scanned: res.events_scanned, coverage: { examined: res.coverage.events_examined, unparsable: res.coverage.skipped.unparsable, matcher_errors: res.coverage.errors.matcher, complete: res.coverage.complete }, prefilter: { mode: res.prefilter.mode, phrases: res.prefilter.phrases }, candidates: res.candidates,
        hits: { total: res.hits, self: res.by_class.self, known: res.by_class.known, foreign: res.by_class.foreign, seed_incident: res.seed_hits, self_outside_seed: res.self_outside_seed },
        first_hit_at: res.first_hit_at, last_hit_at: res.last_hit_at, duration_ms: Math.round(res.duration_ms),
      });
      this.db.prepare("UPDATE retrohunts SET ledger_seq=? WHERE id=?").run(e.seq, id);
    });
  }

  private windowOf(through: number): { first_received_at: string | null; last_received_at: string | null } {
    const r = this.db.prepare("SELECT MIN(received_at) a, MAX(received_at) b FROM events WHERE seq <= ?").get(through) as { a: string | null; b: string | null };
    return { first_received_at: r.a, last_received_at: r.b };
  }

  /** The API shape of one run. */
  view(r: RetrohuntRow, opts: { samples?: boolean } = {}): Record<string, unknown> {
    const detail = r.detail ? (JSON.parse(r.detail) as { prefilter?: Prefilter; coverage?: Coverage; hosts?: unknown; samples?: { self: Sample[]; other: Sample[] }; by_disposition?: Record<string, number>; window?: unknown; throughput_events_per_s?: number | null }) : null;
    const out: Record<string, unknown> = {
      id: r.id, rule_id: r.rule_id, status: r.status, trigger: r.trigger, requested_by: r.requested_by, requested_at: r.requested_at, started_at: r.started_at, finished_at: r.finished_at,
    };
    if (r.status === "failed") out.error = r.error;
    if (r.status === "complete") {
      Object.assign(out, {
        rule_sha256: r.rule_sha256, engine_version: r.engine_version, through_seq: r.through_seq,
        events_scanned: r.events_scanned, coverage: detail?.coverage ?? null, window: detail?.window ?? null,
        prefilter: detail?.prefilter ?? null, prefilter_candidates: r.candidates,
        hits: {
          total: r.hits_total, by_disposition: { self: r.hits_self, known: r.hits_known, foreign: r.hits_foreign }, by_stored_disposition: detail?.by_disposition ?? {},
          seed_incident: r.hits_seed, self_outside_seed: r.hits_self_outside_seed,
        },
        first_hit_at: r.first_hit_at, last_hit_at: r.last_hit_at, hosts: detail?.hosts ?? null,
        duration_ms: r.duration_ms, throughput_events_per_s: detail?.throughput_events_per_s ?? null, ledger_seq: r.ledger_seq,
        blocks_promotion: this.blocks(r),
      });
      if (opts.samples !== false) out.samples = detail?.samples ?? { self: [], other: [] };
    }
    return out;
  }

  /** A run that could not read or evaluate every event it was asked about is incomplete. */
  /** The stored row must match its signed ledger entry (the entry names the result's hash). Null when it does; otherwise why not. */
  unverified(r: RetrohuntRow): string | null {
    const led = r.ledger_seq === null ? undefined : (this.db.prepare("SELECT json, sig FROM ledger WHERE seq=?").get(r.ledger_seq + 1) /* table row = entry seq + 1; the entry is checked below */ as { json: string; sig: string | null } | undefined);
    if (!led) return "its ledger entry is missing";
    // Security pass 5, F11: the entry must be one this deployment wrote (hash recomputes, signature verifies), not just JSON in the table.
    const authentic = this.d.ledger()?.authentic(led.json, led.sig) ?? null;
    if (!authentic) return "its ledger entry is not an entry this deployment signed";
    const e = authentic as unknown as { seq?: number; kind?: string; data?: Record<string, unknown> };
    if (e.seq !== r.ledger_seq || e.kind !== "retrohunt.complete" || e.data?.retrohunt_id !== r.id || e.data?.target !== r.rule_id) return "its ledger entry is for a different run";
    const cov = r.detail ? (JSON.parse(r.detail) as { coverage?: Coverage }).coverage : undefined;
    const now = resultDigest(r, cov);
    if (r.result_sha256 !== now || e.data?.result_sha256 !== now) return "the stored result no longer matches the hash in its ledger entry";
    return null;
  }

  incomplete(r: RetrohuntRow): boolean {
    const c = r.detail ? (JSON.parse(r.detail) as { coverage?: Coverage }).coverage : undefined;
    return !c || !c.complete;
  }

  blocks(r: RetrohuntRow): boolean {
    return this.enabled && r.status === "complete" && (this.incomplete(r) || this.selfBlocks(r));
  }

  private selfBlocks(r: RetrohuntRow): boolean {
    return this.d.cfg.retrohuntMaxSelfHits >= 0 && (r.hits_self_outside_seed ?? 0) > this.d.cfg.retrohuntMaxSelfHits;
  }

  /**
   * Promotion gate (shadow to canary). Needs a complete retrohunt over every event stored right now for
   * this exact rule text; runs one when there is none, and refuses while one is still running. Self hits
   * over the threshold block with the evidence.
   */
  async gate(rule: { id: string; yaml: string }): Promise<{ ok: true; record: Record<string, unknown> | null } | { ok: false; code: string; message: string; details: Record<string, unknown> }> {
    if (!this.enabled) return { ok: true, record: null };
    const sha = sha256(rule.yaml);
    const max = (this.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
    const open = this.db.prepare("SELECT id FROM retrohunts WHERE rule_id=? AND status IN ('queued','running') ORDER BY id LIMIT 1").get(rule.id) as { id: number } | undefined;
    let row = this.latest(rule.id, "complete");
    const fresh = row && row.rule_sha256 === sha && (row.through_seq ?? 0) >= max;
    if (!fresh) {
      let id: number;
      if (open) id = open.id;
      else id = this.d.store.tx(() => this.enqueue(rule.id, "promotion", "service").id);
      const done = await this.wait(id, 120_000);
      if (done.status === "failed") return { ok: false, code: "retrohunt_failed", message: `The retrohunt over the stored history failed (${done.error ?? "unknown"}), so the rule cannot be shown safe on this organisation's own activity.`, details: { retrohunt: this.view(done) } };
      if (done.status !== "complete") return { ok: false, code: "retrohunt_pending", message: "A retrohunt over the full stored history has not finished. Promote again when it has (GET /v1/rules/:id/retrohunt).", details: { retrohunt: this.view(done) } };
      row = done;
      if (row.rule_sha256 !== sha) return { ok: false, code: "retrohunt_pending", message: "The retrohunt that finished covers different rule text. Promote again.", details: { retrohunt: this.view(row) } };
    }
    const v = this.view(row!);
    const bad = this.unverified(row!);
    if (bad) return { ok: false, code: "retrohunt_unverified", message: `The stored retrohunt result cannot be trusted: ${bad}. Run a new retrohunt (POST /v1/rules/${rule.id}/retrohunt); the rule stays in shadow until a result matches the ledger.`, details: { retrohunt: v } };
    if (this.incomplete(row!)) {
      const c = (v.coverage as Coverage | null);
      return {
        ok: false, code: "retrohunt_incomplete",
        message: `The retrohunt did not check all of the stored history: ${c ? `${c.skipped.unparsable} stored row${c.skipped.unparsable === 1 ? "" : "s"} could not be read and the matcher failed on ${c.errors.matcher} event${c.errors.matcher === 1 ? "" : "s"}` : "its coverage was not recorded"}. An error is never counted as a miss, so the rule cannot leave shadow until a run covers every event (GET /v1/rules/${rule.id}/retrohunt lists the rows).`,
        details: { retrohunt: v },
      };
    }
    if (this.selfBlocks(row!)) {
      const n = row!.hits_self_outside_seed ?? 0;
      const first = (v.samples as { self: Sample[] }).self[0];
      return {
        ok: false, code: "retrohunt_self_hits",
        message: `A retrohunt over all ${row!.events_scanned} stored events found ${n} hit${n === 1 ? "" : "s"} on this organisation's own normal activity (disposition self)${first ? `, first on ${first.host ?? "an unnamed host"} at ${first.received_at}` : ""}; promotion allows at most ${this.d.cfg.retrohuntMaxSelfHits} (MITHRIDATE_RETROHUNT_MAX_SELF_HITS). A rule that fires on normal work would alert on it. The evidence is at GET /v1/rules/${rule.id}/retrohunt.`,
        details: { retrohunt: v },
      };
    }
    return { ok: true, record: { retrohunt_id: row!.id, through_seq: row!.through_seq, events_scanned: row!.events_scanned, candidates: row!.candidates, mode: row!.mode, hits_total: row!.hits_total, hits_self_outside_seed: row!.hits_self_outside_seed, engine_version: row!.engine_version, ledger_seq: row!.ledger_seq } };
  }
}
