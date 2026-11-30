import fs from "node:fs";
import path from "node:path";
import type { Store } from "./db.ts";
import type { Engine, LedgerEntry } from "./engine-adapter.ts";
import { ed25519Verify, keyIdOf, type KeyRing } from "./signing.ts";

const ENTRY_MSG = (seq: number, hash: string) => `mithridate.ledger/1|${seq}|${hash}`;
const CHECKPOINT_MSG = (seq: number, hash: string, time: string) => `mithridate.ledger-checkpoint/1|${seq}|${hash}|${time}`;
const HEAD_MSG = (seq: number, hash: string, time: string) => `mithridate.ledger-head/1|${seq}|${hash}|${time}`;
/** Head format 2 (security pass 4, P4-1, P4-2): also signs the migration anchor and the operator-accepted chain breaks. */
const HEAD_MSG2 = (seq: number, hash: string, time: string, extra: HeadExtra) =>
  `mithridate.ledger-head/2|${seq}|${hash}|${time}|${JSON.stringify({ migration: extra.migration ?? null, accepted_breaks: extra.accepted_breaks ?? [] })}`;

/** Entries that change what is protected or who approved it: each is checkpointed and exported at once (N6). */
export const SECURITY_KINDS = new Set([
  "approval.issued", "rule.promote", "rule.rollback", "rule.retire", "rule.restore", "rule.pause", "rule.resume", "rule.pin", "rule.unpin",
  "integrity.mismatch", "integrity.restored", "ledger.head_reset", "signing_key.created", "rule.state_countersigned",
  "service.migration", "rule.state", "key.created", "key.revoked", "rule.reattest", "rule.reattested", "rule.recertify", "signing_key.legacy_window", "feature.migration", "service.sandbox_started",
]);

/** The one-time migration record: legacy entries countersigned up to a seq, legacy rule states sealed, every rule's state recorded. */
export const MIGRATION_KIND = "service.migration";
/** The operator's recorded acceptance of a database whose migration record is missing or unsigned (P4-1). Never seals anything. */
export const MIGRATION_OVERRIDE_KIND = "ledger.migration_override";
/** The operator's recorded acceptance of a break in the chain (P4-2). */
export const BREAK_ACCEPTED_KIND = "ledger.break_accepted";
/**
 * Kinds introduced with entry signing: a genuine one was signed when written, so an unsigned one is a
 * forgery or a stripped signature and is never countersigned (security pass 4, P4-1).
 */
const NEVER_COUNTERSIGN = new Set([MIGRATION_KIND, MIGRATION_OVERRIDE_KIND, BREAK_ACCEPTED_KIND, "rule.state", "signing_key.created", "rule.state_countersigned", "ledger.head_reset"]);

/** Where the migration is recorded: kept in the signed head on the keys volume, never in the database alone (P4-1). */
export interface MigrationAnchor { seq: number; hash: string; kind: string }
/** A chain break the operator accepted: verification resynchronises at `at` (P4-2). */
export interface AcceptedBreak { at: number; entry_seq: number }
interface HeadExtra { migration?: MigrationAnchor | null; accepted_breaks?: AcceptedBreak[] }

export interface SignedHead extends HeadExtra { v?: number; seq: number; hash: string; time: string; key_id: string; signature: string }

export interface Checkpoint { seq: number; hash: string; time: string; key_id: string; signature: string }

export interface LedgerVerify {
  ok: boolean;
  entries: number;
  reason: string;
  first_bad: number;
  signed: number;
  checkpoints: { count: number; ok: boolean };
  head: { seq: number; hash: string } | null;
  /** The signed head kept on the keys volume, outside the database (null when none is configured). */
  anchor: { seq: number; ok: boolean; reason: string } | null;
  checked_at: string;
}

/**
 * Persisted wrapper over the engine's hash-chained ledger. The database is the system of record:
 * only the head entry is kept in memory, reads page from the database, and `verify` streams the chain
 * from the database in chunks that yield to the event loop. Every entry is also signed with the
 * deployment's ledger key (a purpose key derived from the signing seed), so a rewrite of the chain,
 * however consistent its hashes, fails verification without that key. Signed checkpoints of the head
 * are exported through the webhook outbox so a copy lives outside this database.
 */
export class AuditLedger {
  private head: LedgerEntry | null = null;
  private verifying: Promise<LedgerVerify> | null = null;
  private lastCheckpointSeq = -1;
  private timer: NodeJS.Timeout | null = null;
  private readonly store: Store;
  private readonly engine: Engine;
  private readonly keys: KeyRing | null;
  private readonly checkpointEvery: number;
  private readonly onCheckpoint: ((c: Checkpoint) => void) | null;
  private readonly headFile: string | null;
  /** Why the database ledger cannot be trusted against the signed head (truncation, older copy restored). */
  anchorProblem: string | null = null;
  /**
   * Why the migration the signed head names cannot be trusted (P4-1): its entry is missing, changed or
   * unsigned. Not ready until the operator investigates and sets MITHRIDATE_MIGRATION_OVERRIDE=1 once.
   */
  migrationProblem: string | null = null;
  private anchorSeq = -1;
  /** The migration record the signed head names (null on a head written before format 2, or before the migration). */
  migrationAnchor: MigrationAnchor | null = null;
  private acceptedBreaks: AcceptedBreak[] = [];

  constructor(store: Store, engine: Engine, keys: KeyRing | null, opts: { checkpointEvery?: number; onCheckpoint?: (c: Checkpoint) => void; headFile?: string | null; resetHead?: boolean } = {}) {
    this.store = store;
    this.engine = engine;
    this.keys = keys;
    this.checkpointEvery = opts.checkpointEvery ?? 0;
    this.onCheckpoint = opts.onCheckpoint ?? null;
    this.headFile = keys ? opts.headFile ?? null : null;
    const last = store.db.prepare("SELECT json FROM ledger ORDER BY seq DESC LIMIT 1").get() as { json: string } | undefined;
    if (last) this.head = JSON.parse(last.json) as LedgerEntry;
    const cp = store.db.prepare("SELECT MAX(seq) s FROM ledger_checkpoints").get() as { s: number | null };
    this.lastCheckpointSeq = cp.s ?? -1;
    if (this.headFile) this.checkAnchor(!!opts.resetHead);
  }

  /**
   * Boot check against the signed head on the keys volume (security pass 2, N6). The database must
   * hold the entry the head names, with the same hash. A database that ends earlier (entries cut
   * after the last checkpoint) or holds a different chain (an older copy restored, which would also
   * revive used approval nonces) is refused: the service does not become ready.
   */
  private checkAnchor(reset: boolean): void {
    const f = this.headFile!;
    let h: SignedHead | null = null;
    try {
      if (fs.existsSync(f)) h = JSON.parse(fs.readFileSync(f, "utf8")) as SignedHead;
    } catch {
      this.anchorProblem = `the signed ledger head ${path.basename(f)} is not readable`;
    }
    const keys = this.keys!.ledgerKeys();
    const valid = !!h && (h.v === 2
      ? keys.some((k) => ed25519Verify(k, HEAD_MSG2(h!.seq, h!.hash, h!.time, h!), h!.signature))
      : !h.migration && !h.accepted_breaks?.length && keys.some((k) => ed25519Verify(k, HEAD_MSG(h!.seq, h!.hash, h!.time), h!.signature)));
    // The migration anchor and accepted breaks survive a head reset: a reset accepts the chain, it never forgets the migration.
    if (valid) {
      this.migrationAnchor = h!.migration ?? null;
      this.acceptedBreaks = h!.accepted_breaks ?? [];
    }
    if (reset) {
      this.anchorProblem = null;
      this.writeHead();
      this.checkMigrationAnchor();
      return;
    }
    if (!h) {
      if (!this.anchorProblem) this.writeHead();
      return;
    }
    if (!valid) {
      this.anchorProblem = `the signed ledger head ${path.basename(f)} carries a signature that does not verify`;
      return;
    }
    this.anchorSeq = h.seq;
    const atEntry = this.entryAt(h.seq);
    if (!this.head || this.head.seq < h.seq) {
      this.anchorProblem = `the database ledger ends at entry ${this.head ? this.head.seq : "none"}, but the signed head on the keys volume names entry ${h.seq} (${h.time}): entries were removed or an older database was restored`;
    } else if (!atEntry || atEntry.e.seq !== h.seq || atEntry.e.hash !== h.hash) {
      this.anchorProblem = `entry ${h.seq} in the database does not have the hash the signed head on the keys volume names: the chain was replaced`;
    }
    this.checkMigrationAnchor();
  }

  /** The stored row holding entry `seq` (row ids can be offset from entry numbers). */
  private entryAt(seq: number): { e: LedgerEntry; json: string; sig: string | null } | null {
    const at = this.store.db.prepare("SELECT json, sig FROM ledger WHERE seq=?").get(seq + 1) as { json: string; sig: string | null } | undefined;
    let row = at;
    if (!row || (JSON.parse(row.json) as LedgerEntry).seq !== seq) {
      row = this.store.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json, '$.seq')=?").get(seq) as { json: string; sig: string | null } | undefined;
    }
    return row ? { e: JSON.parse(row.json) as LedgerEntry, json: row.json, sig: row.sig } : null;
  }

  /**
   * P4-1: the migration the signed head names must be in the database, unchanged and signed. A head
   * that says "migrated" over a database whose migration entry is missing or unsigned is an integrity
   * failure, never a reason to migrate again.
   */
  private checkMigrationAnchor(): void {
    const m = this.migrationAnchor;
    if (!m) return;
    const row = this.entryAt(m.seq);
    if (!row) {
      this.migrationProblem = `the signed head on the keys volume records the one-time migration at entry ${m.seq}, and the database has no entry ${m.seq}: the migration record was deleted`;
    } else if (row.e.kind !== m.kind || row.e.hash !== m.hash) {
      this.migrationProblem = `the signed head on the keys volume records the one-time migration at entry ${m.seq}, and entry ${m.seq} in the database is a different entry (${String(row.e.kind).slice(0, 40)}): the migration record was replaced`;
    } else if (!this.authentic(row.json, row.sig)) {
      this.migrationProblem = `the signed head on the keys volume records the one-time migration at entry ${m.seq}, and that entry in the database carries no valid signature: its signature was removed or changed`;
    }
  }

  /** The migration record the signed head names, after `checkMigrationAnchor` passed. */
  anchoredMigration(): LedgerEntry | null {
    if (!this.migrationAnchor || this.migrationProblem) return null;
    const row = this.entryAt(this.migrationAnchor.seq);
    return row ? this.authentic(row.json, row.sig) : null;
  }

  /** Records the migration (or the operator's override) in the signed head; called inside the transaction that appends it. */
  anchorMigration(e: LedgerEntry): void {
    const prev = this.migrationAnchor;
    this.migrationAnchor = { seq: e.seq, hash: e.hash, kind: e.kind };
    this.store.onRollback(() => {
      this.migrationAnchor = prev;
    });
  }

  /** Adopts an authentic migration record written before head format 2 (a round-3 database), and writes the head at once. */
  adoptMigration(e: LedgerEntry): void {
    this.migrationAnchor = { seq: e.seq, hash: e.hash, kind: e.kind };
    try {
      this.writeHead();
    } catch {
      /* written with the next append */
    }
  }

  /** Any row of the migration kind, authentic or not: its presence forbids running the migration again. */
  migrationRowExists(): boolean {
    return !!this.store.db.prepare("SELECT 1 FROM ledger WHERE json_extract(json, '$.kind') IN (?, ?) LIMIT 1").get(MIGRATION_KIND, MIGRATION_OVERRIDE_KIND);
  }

  /** Records an operator-accepted break in the signed head (inside the transaction that appends the acceptance). */
  acceptBreak(at: number, entrySeq: number): void {
    const prev = this.acceptedBreaks;
    this.acceptedBreaks = [...prev.filter((b) => b.at !== at), { at, entry_seq: entrySeq }];
    this.store.onRollback(() => {
      this.acceptedBreaks = prev;
    });
  }

  get breaksAccepted(): AcceptedBreak[] {
    return this.acceptedBreaks;
  }

  /** Writes the signed head atomically (temp file, then rename). After every committed append. */
  private writeHead(): void {
    if (!this.headFile || !this.keys || !this.head || this.anchorProblem || this.migrationProblem) return;
    const time = new Date().toISOString();
    const extra: HeadExtra = { migration: this.migrationAnchor, accepted_breaks: this.acceptedBreaks };
    const h: SignedHead = {
      v: 2, seq: this.head.seq, hash: this.head.hash, time, migration: extra.migration ?? null, accepted_breaks: extra.accepted_breaks ?? [],
      key_id: keyIdOf(this.keys.ledgerPublic), signature: this.keys.signLedger(HEAD_MSG2(this.head.seq, this.head.hash, time, extra)),
    };
    const tmp = `${this.headFile}.${process.pid}.tmp`;
    fs.mkdirSync(path.dirname(this.headFile), { recursive: true, mode: 0o700 });
    fs.writeFileSync(tmp, JSON.stringify(h) + "\n", { mode: 0o600 });
    fs.renameSync(tmp, this.headFile);
    this.anchorSeq = h.seq;
  }

  get size(): number {
    return this.head ? this.head.seq + 1 : 0;
  }

  get headEntry(): LedgerEntry | null {
    return this.head;
  }

  /** Appends one entry inside the caller's transaction (or its own). `actor` and `target` cannot be overwritten by detail keys. */
  append(actor: string, kind: string, target: string | null, detail: Record<string, unknown> = {}): LedgerEntry {
    return this.store.tx(() => {
      const prev = this.head;
      const data = JSON.parse(JSON.stringify({ ...detail, actor, target })) as Record<string, unknown>;
      const entry = this.engine.appendLedger(prev ? [prev] : [], { kind, data });
      const sig = this.keys ? this.keys.signLedger(ENTRY_MSG(entry.seq, entry.hash)) : null;
      this.store.db.prepare("INSERT INTO ledger (json, sig) VALUES (?,?)").run(JSON.stringify(entry), sig);
      this.head = entry;
      this.store.onRollback(() => {
        this.head = prev;
      });
      const security = SECURITY_KINDS.has(kind);
      this.store.onCommit(() => {
        try {
          this.writeHead();
        } catch {
          /* the head lags; the next append writes it, and a lagging head is never a false alarm */
        }
        if (security || (this.checkpointEvery > 0 && (entry.seq + 1) % this.checkpointEvery === 0)) this.checkpoint();
      });
      return entry;
    });
  }

  page(from: number, limit: number): LedgerEntry[] {
    const rows = this.store.db.prepare("SELECT json FROM ledger ORDER BY seq LIMIT ? OFFSET ?").all(limit, from) as { json: string }[];
    return rows.map((r) => JSON.parse(r.json) as LedgerEntry);
  }

  checkpoints(limit = 100): Checkpoint[] {
    return this.store.db.prepare("SELECT seq, hash, time, key_id, signature FROM ledger_checkpoints ORDER BY seq DESC LIMIT ?").all(limit) as unknown as Checkpoint[];
  }

  /** Signs the current head and records it; the webhook outbox exports it. Idempotent per head. */
  checkpoint(): Checkpoint | null {
    if (!this.keys || !this.head || this.head.seq === this.lastCheckpointSeq) return null;
    const time = new Date().toISOString();
    const c: Checkpoint = { seq: this.head.seq, hash: this.head.hash, time, key_id: keyIdOf(this.keys.ledgerPublic), signature: this.keys.signLedger(CHECKPOINT_MSG(this.head.seq, this.head.hash, time)) };
    this.store.tx(() => {
      this.store.db.prepare("INSERT OR IGNORE INTO ledger_checkpoints (seq, hash, time, key_id, signature) VALUES (?,?,?,?,?)").run(c.seq, c.hash, c.time, c.key_id, c.signature);
      this.onCheckpoint?.(c);
    });
    this.lastCheckpointSeq = c.seq;
    return c;
  }

  /** Checkpoints the head every `ms` if it moved. */
  startTimer(ms: number): void {
    this.timer = setInterval(() => {
      try {
        this.checkpoint();
      } catch {
        /* retried next tick */
      }
    }, ms);
    this.timer.unref();
  }

  stop(): void {
    if (this.timer) clearInterval(this.timer);
  }

  /**
   * True when a stored row is an entry this deployment wrote: its hash recomputes from its contents and
   * its signature verifies over (seq, hash) with a ledger key. Used to trust single entries at boot
   * (the migration record, rule state records) without streaming the whole chain first.
   */
  authentic(json: string, sig: string | null): LedgerEntry | null {
    if (!this.keys || !sig) return null;
    let e: LedgerEntry;
    try {
      e = JSON.parse(json) as LedgerEntry;
      const prior = e.seq === 0 ? [] : [{ seq: e.seq - 1, hash: e.prevHash } as LedgerEntry];
      const re = this.engine.appendLedger(prior, { kind: e.kind, data: e.data, time: e.time });
      if (re.hash !== e.hash || re.seq !== e.seq) return null;
    } catch {
      return null;
    }
    return this.keys.ledgerKeys().some((k) => ed25519Verify(k, ENTRY_MSG(e.seq, e.hash), sig)) ? e : null;
  }

  /** Authentic entries of the given kinds, in order (boot reconciliation reads rule state records this way). */
  entriesOfKind(kinds: string[]): LedgerEntry[] {
    const rows = this.store.db.prepare(`SELECT json, sig FROM ledger WHERE json_extract(json, '$.kind') IN (${kinds.map(() => "?").join(",")}) ORDER BY seq`).all(...kinds) as { json: string; sig: string | null }[];
    const out: LedgerEntry[] = [];
    for (const r of rows) {
      const e = this.authentic(r.json, r.sig);
      if (e) out.push(e);
    }
    return out;
  }

  /** Authentic entries at or after entry `seq`, in order (rules named after a chain break are held, P4-2). */
  authenticFrom(seq: number): LedgerEntry[] {
    const rows = this.store.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json, '$.seq') >= ? ORDER BY seq").all(seq) as { json: string; sig: string | null }[];
    const out: LedgerEntry[] = [];
    for (const r of rows) {
      const e = this.authentic(r.json, r.sig);
      if (e) out.push(e);
    }
    return out;
  }

  /**
   * The latest authentic `rule.state` record for a rule, read from the ledger table now (round 5): at or
   * after entry `from`, before entry `limit` (an unverifiable tail after a chain break is not trusted).
   */
  latestRuleState(id: string, from: number, limit: number): LedgerEntry | null {
    // Newest by the entry's own sequence number, never by table order: a copy of an old entry inserted
    // later has a higher row id but still carries its old sequence number (security pass 5, F1).
    const rows = this.store.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json,'$.kind')='rule.state' AND json_extract(json,'$.data.target')=? ORDER BY json_extract(json,'$.seq') DESC, seq DESC").all(id) as { json: string; sig: string | null }[];
    for (const r of rows) {
      const e = this.authentic(r.json, r.sig);
      if (e && e.seq >= from && e.seq < limit) return e;
    }
    return null;
  }

  /** Authentic entries whose data names this approval nonce (issued, revoked, and the promotion that used it). */
  entriesForNonce(nonce: string): LedgerEntry[] {
    const rows = this.store.db.prepare("SELECT json, sig FROM ledger WHERE json_extract(json,'$.data.nonce')=? ORDER BY seq").all(nonce) as { json: string; sig: string | null }[];
    const out: LedgerEntry[] = [];
    for (const r of rows) {
      const e = this.authentic(r.json, r.sig);
      if (e) out.push(e);
    }
    return out;
  }

  /** The one-time migration record (security pass 3, P3-3 and P3-4), if this ledger holds an authentic one. */
  migrationRecord(): LedgerEntry | null {
    const rows = this.entriesOfKind([MIGRATION_KIND]);
    return rows.length ? rows[0]! : null;
  }

  /** Unsigned rows in the database (each one fails verification once the migration is recorded). */
  unsignedEntries(): number[] {
    return (this.store.db.prepare("SELECT json_extract(json, '$.seq') s FROM ledger WHERE sig IS NULL ORDER BY seq").all() as { s: number }[]).map((r) => r.s);
  }

  /**
   * Countersigns entries written before entries were signed: called only by the one-time migration,
   * never after a migration record exists (security pass 3, P3-4). Only a prefix is signed: unsigned
   * entries before the first signed entry, and never past the signed head on the keys volume. An
   * unsigned entry after any signed one is refused (a forged append) and stays unsigned, so
   * verification names it. Returns what was signed and what was refused.
   */
  async countersignLegacy(): Promise<{ signed: number; through: number; refused: number[] }> {
    const none = { signed: 0, through: -1, refused: [] as number[] };
    if (!this.keys) return none;
    const unsigned = this.store.db.prepare("SELECT seq, json FROM ledger WHERE sig IS NULL ORDER BY seq").all() as { seq: number; json: string }[];
    if (unsigned.length === 0) return none;
    const firstSigned = this.store.db.prepare("SELECT json_extract(json, '$.seq') s FROM ledger WHERE sig IS NOT NULL ORDER BY seq LIMIT 1").get() as { s: number } | undefined;
    const limit = Math.min(firstSigned ? firstSigned.s - 1 : Number.MAX_SAFE_INTEGER, this.anchorSeq >= 0 && this.headFile ? this.anchorSeq : Number.MAX_SAFE_INTEGER);
    const ok: { seq: number; e: LedgerEntry }[] = [];
    const refused: number[] = [];
    for (const r of unsigned) {
      const e = JSON.parse(r.json) as LedgerEntry;
      if (e.seq <= limit && !NEVER_COUNTERSIGN.has(e.kind)) ok.push({ seq: r.seq, e });
      else refused.push(e.seq);
    }
    if (!ok.length) return { ...none, refused };
    const v = await this.verify({ allowUnsigned: true });
    if (!v.ok) return { ...none, refused: unsigned.map((r) => (JSON.parse(r.json) as LedgerEntry).seq) };
    this.store.tx(() => {
      const upd = this.store.db.prepare("UPDATE ledger SET sig=? WHERE seq=?");
      for (const r of ok) upd.run(this.keys!.signLedger(ENTRY_MSG(r.e.seq, r.e.hash)), r.seq);
    });
    return { signed: ok.length, through: ok[ok.length - 1]!.e.seq, refused };
  }

  verify(opts: { allowUnsigned?: boolean } = {}): Promise<LedgerVerify> {
    if (opts.allowUnsigned) return this.run(true);
    this.verifying ??= this.run(false).finally(() => {
      this.verifying = null;
    });
    return this.verifying;
  }

  /** Streams the chain from the database, recomputing every hash with the engine and checking every signature. */
  private async run(allowUnsigned: boolean): Promise<LedgerVerify> {
    const db = this.store.db;
    const keys = this.keys?.ledgerKeys() ?? [];
    let expected = 0;
    let prevHash = "0".repeat(64);
    let lastRowSeq = 0;
    let signed = 0;
    const bad = (i: number, reason: string, head: LedgerEntry | null): LedgerVerify => ({
      ok: false, entries: i, reason, first_bad: i, signed, checkpoints: { count: 0, ok: false },
      head: head ? { seq: head.seq, hash: head.hash } : null, anchor: this.anchorView(), checked_at: new Date().toISOString(),
    });
    let last: LedgerEntry | null = null;
    const cps = db.prepare("SELECT seq, hash, time, signature FROM ledger_checkpoints ORDER BY seq").all() as unknown as Checkpoint[];
    const wanted = new Set(cps.map((c) => c.seq));
    const chainAt = new Map<number, string>();
    const accepted = new Set(this.acceptedBreaks.map((b) => b.at));
    const skipped = new Set<number>();
    let acceptedUsed = 0;
    const page = db.prepare("SELECT seq, json, sig FROM ledger WHERE seq > ? ORDER BY seq LIMIT 200");
    for (;;) {
      const rows = page.all(lastRowSeq) as { seq: number; json: string; sig: string | null }[];
      if (rows.length === 0) break;
      for (const r of rows) {
        lastRowSeq = r.seq;
        let e: LedgerEntry;
        try {
          e = JSON.parse(r.json) as LedgerEntry;
        } catch {
          return bad(expected, `entry ${expected} is not readable`, last);
        }
        // An operator-accepted break (P4-2): resynchronise on this row, and skip it if it was itself changed.
        if (accepted.has(expected) && (e.seq !== expected || e.prevHash !== prevHash)) {
          for (let k = expected; k < e.seq; k++) skipped.add(k);
          expected = e.seq;
          prevHash = e.prevHash;
          acceptedUsed++;
        }
        if (e.seq !== expected) return bad(expected, `entry ${expected} has sequence number ${e.seq}`, last);
        if (e.prevHash !== prevHash) return bad(expected, `entry ${expected} does not link to the previous entry`, last);
        let recomputed: LedgerEntry | null = null;
        try {
          const prior = expected === 0 ? [] : [{ seq: expected - 1, hash: prevHash } as LedgerEntry];
          recomputed = this.engine.appendLedger(prior, { kind: e.kind, data: e.data, time: e.time });
        } catch (err) {
          if (!accepted.has(expected)) return bad(expected, `entry ${expected} cannot be hashed: ${(err as Error).message}`, last);
        }
        if (!recomputed || recomputed.hash !== e.hash || recomputed.prevHash !== e.prevHash || recomputed.seq !== e.seq) {
          if (!accepted.has(expected)) return bad(expected, `entry ${expected} was changed after it was written`, last);
          skipped.add(expected);
          acceptedUsed++;
          prevHash = e.hash;
          last = e;
          expected++;
          continue;
        }
        if (r.sig) {
          if (!keys.some((k) => ed25519Verify(k, ENTRY_MSG(e.seq, e.hash), r.sig!))) return bad(expected, `entry ${expected} carries a signature that does not verify`, last);
          signed++;
        } else if (this.keys && !allowUnsigned) {
          return bad(expected, `entry ${expected} is not signed`, last);
        }
        if (wanted.has(e.seq)) chainAt.set(e.seq, e.hash);
        prevHash = e.hash;
        last = e;
        expected++;
      }
      await new Promise((r) => setImmediate(r));
    }
    // Checkpoints: each must be signed by the ledger key and name the hash the chain holds at its sequence number.
    let cpOk = true;
    let cpReason = "";
    const lastCp = cps[cps.length - 1];
    if (lastCp && (!last || lastCp.seq > last.seq)) {
      cpOk = false;
      cpReason = `a checkpoint names entry ${lastCp.seq}, but the chain ends at ${last ? last.seq : "nothing"}: entries were removed`;
    }
    for (const c of cpOk ? cps : []) {
      if (skipped.has(c.seq)) continue;
      if (chainAt.get(c.seq) !== c.hash) {
        cpOk = false;
        cpReason = `checkpoint at entry ${c.seq} names a hash the chain does not hold`;
        break;
      }
      if (!keys.some((k) => ed25519Verify(k, CHECKPOINT_MSG(c.seq, c.hash, c.time), c.signature))) {
        cpOk = false;
        cpReason = `checkpoint at entry ${c.seq} carries a signature that does not verify`;
        break;
      }
    }
    const anchor = this.anchorView();
    if (cpOk && this.migrationProblem) {
      cpOk = false;
      cpReason = this.migrationProblem;
    } else if (cpOk && anchor && !anchor.ok) {
      cpOk = false;
      cpReason = anchor.reason;
    } else if (cpOk && anchor && last && anchor.seq > last.seq) {
      cpOk = false;
      cpReason = `the signed head on the keys volume names entry ${anchor.seq}, but the chain ends at ${last.seq}: entries were removed`;
    }
    return {
      ok: cpOk,
      entries: expected,
      reason: cpOk ? `${expected - skipped.size} entries, chain intact${acceptedUsed ? ` past ${this.acceptedBreaks.length} operator-accepted break${this.acceptedBreaks.length === 1 ? "" : "s"} (at entr${this.acceptedBreaks.length === 1 ? "y" : "ies"} ${this.acceptedBreaks.map((b) => b.at).join(", ")})` : ""}, ${signed} signed, ${cps.length} checkpoint${cps.length === 1 ? "" : "s"} verified${anchor ? `, signed head at entry ${anchor.seq} matches` : ""}` : cpReason,
      first_bad: cpOk ? -1 : expected,
      signed,
      checkpoints: { count: cps.length, ok: cpOk },
      head: last ? { seq: last.seq, hash: last.hash } : null,
      anchor,
      checked_at: new Date().toISOString(),
    };
  }

  private anchorView(): { seq: number; ok: boolean; reason: string } | null {
    if (!this.headFile) return null;
    return { seq: this.anchorSeq, ok: !this.anchorProblem, reason: this.anchorProblem ?? "the database holds the entry the signed head names" };
  }
}
