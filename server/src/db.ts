import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";
import { normalizeHost } from "./canary.ts";

export type Db = DatabaseSync;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS api_keys (
  id TEXT PRIMARY KEY, role TEXT NOT NULL, label TEXT NOT NULL,
  salt TEXT NOT NULL, hash TEXT NOT NULL, created_at TEXT NOT NULL, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS events (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL, received_at TEXT NOT NULL,
  key_id TEXT NOT NULL, signature TEXT NOT NULL, json TEXT NOT NULL,
  disposition TEXT NOT NULL, novelty TEXT, known_by TEXT, injection TEXT, response_id TEXT
);
CREATE INDEX IF NOT EXISTS events_id ON events(id);
CREATE INDEX IF NOT EXISTS events_sig ON events(signature);
CREATE TABLE IF NOT EXISTS responses (
  id TEXT PRIMARY KEY, created_at TEXT NOT NULL, finished_at TEXT, status TEXT NOT NULL,
  event_ids TEXT NOT NULL, rule_id TEXT, verdict TEXT, error TEXT
);
CREATE TABLE IF NOT EXISTS response_events (
  response_id TEXT NOT NULL, seq INTEGER NOT NULL, type TEXT NOT NULL, json TEXT NOT NULL,
  PRIMARY KEY (response_id, seq)
);
CREATE TABLE IF NOT EXISTS rules (
  id TEXT PRIMARY KEY, response_id TEXT NOT NULL, yaml TEXT NOT NULL, title TEXT,
  ring TEXT NOT NULL, paused INTEGER NOT NULL DEFAULT 0, pinned INTEGER NOT NULL DEFAULT 0,
  retired INTEGER NOT NULL DEFAULT 0, certificate_id TEXT, created_at TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS ring_history (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, ts TEXT NOT NULL, action TEXT NOT NULL,
  from_ring TEXT, to_ring TEXT, actor TEXT NOT NULL, reason TEXT, ticket TEXT
);
CREATE TABLE IF NOT EXISTS certificates (id TEXT PRIMARY KEY, rule_id TEXT, json TEXT NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS rule_hits (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, event_id TEXT NOT NULL, ring TEXT NOT NULL, ts TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger (seq INTEGER PRIMARY KEY AUTOINCREMENT, json TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS source_counters (source TEXT PRIMARY KEY, next INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS behaviours (signature TEXT PRIMARY KEY, response_id TEXT NOT NULL, opened_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS findings (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL, event_id TEXT, response_id TEXT, rule_id TEXT,
  kind TEXT NOT NULL, pattern TEXT NOT NULL, field TEXT, excerpt TEXT, detail TEXT, source TEXT
);
CREATE INDEX IF NOT EXISTS findings_kind ON findings(kind, seq);
CREATE INDEX IF NOT EXISTS findings_event ON findings(event_id);
CREATE TABLE IF NOT EXISTS approvals (
  nonce TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_sha256 TEXT NOT NULL, certificate_sha256 TEXT NOT NULL,
  approver TEXT NOT NULL, approver_ref TEXT NOT NULL, ticket TEXT NOT NULL, reason TEXT NOT NULL,
  issued_at TEXT NOT NULL, expires_at TEXT NOT NULL, status TEXT NOT NULL,
  used_at TEXT, used_by TEXT, revoked_at TEXT, revoked_reason TEXT, token TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS approvals_rule ON approvals(rule_id, status);
CREATE TABLE IF NOT EXISTS webhook_outbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT, delivery_id TEXT NOT NULL, kind TEXT NOT NULL, created_at TEXT NOT NULL,
  body TEXT NOT NULL, status TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0, next_attempt_at INTEGER NOT NULL,
  http_status INTEGER, last_error TEXT, finished_at TEXT
);
CREATE INDEX IF NOT EXISTS webhook_outbox_due ON webhook_outbox(status, next_attempt_at);
CREATE TABLE IF NOT EXISTS retrohunts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, rule_id TEXT NOT NULL, status TEXT NOT NULL, trigger TEXT NOT NULL,
  requested_by TEXT NOT NULL, requested_at TEXT NOT NULL, started_at TEXT, finished_at TEXT,
  rule_sha256 TEXT, engine_version TEXT, through_seq INTEGER, events_scanned INTEGER, candidates INTEGER,
  mode TEXT, hits_total INTEGER, hits_self INTEGER, hits_known INTEGER, hits_foreign INTEGER, hits_seed INTEGER, hits_self_outside_seed INTEGER,
  first_hit_at TEXT, last_hit_at TEXT, duration_ms REAL, detail TEXT, error TEXT, ledger_seq INTEGER,
  attempts INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS retrohunt_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS idempotency (
  key_ref TEXT NOT NULL, idem_key TEXT NOT NULL, body_sha256 TEXT NOT NULL, response TEXT NOT NULL, created_at TEXT NOT NULL,
  PRIMARY KEY (key_ref, idem_key)
);
CREATE TABLE IF NOT EXISTS sensor_beats (key_ref TEXT NOT NULL, minute TEXT NOT NULL, PRIMARY KEY (key_ref, minute));
-- Per-rule evaluation counters, kept by the core: events tested against a bred rule, rules that threw on an event, workers stopped
-- for time while testing a rule. Hourly buckets; durable, so a restart loses nothing.
CREATE TABLE IF NOT EXISTS rule_eval_counters (
  rule_id TEXT NOT NULL, hour TEXT NOT NULL, evals INTEGER NOT NULL DEFAULT 0, errors INTEGER NOT NULL DEFAULT 0, timeouts INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (rule_id, hour)
);
CREATE TABLE IF NOT EXISTS ledger_checkpoints (
  seq INTEGER PRIMARY KEY, hash TEXT NOT NULL, time TEXT NOT NULL, key_id TEXT NOT NULL, signature TEXT NOT NULL, exported_at TEXT
);
`;

/** Columns added after the first release. Added in place on older databases. */
const COLUMNS: [table: string, column: string, decl: string][] = [
  ["api_keys", "ref", "TEXT"],
  ["api_keys", "expires_at", "TEXT"],
  ["events", "findings", "TEXT"],
  ["events", "source", "TEXT"],
  ["responses", "kind", "TEXT"],
  ["responses", "attempts", "INTEGER NOT NULL DEFAULT 0"],
  ["responses", "available_at", "INTEGER NOT NULL DEFAULT 0"],
  ["responses", "started_at", "TEXT"],
  ["responses", "reason", "TEXT"],
  ["rules", "yaml_sha256", "TEXT"],
  ["rules", "integrity", "TEXT NOT NULL DEFAULT 'unchecked'"],
  ["rules", "integrity_reason", "TEXT"],
  ["rules", "canary_at", "TEXT"],
  ["rules", "canary_by", "TEXT"],
  ["rules", "canary_group", "TEXT"],
  ["rules", "state_version", "INTEGER NOT NULL DEFAULT 0"],
  ["ring_history", "request_id", "TEXT"],
  ["ring_history", "approver", "TEXT"],
  ["rule_hits", "rule_ring", "TEXT"],
  ["ledger", "sig", "TEXT"],
  ["api_keys", "person", "TEXT"],
  ["rules", "state_sig", "TEXT"],
  ["webhook_outbox", "priority", "INTEGER NOT NULL DEFAULT 1"],
  ["webhook_outbox", "coalesce_key", "TEXT"],
  ["events", "requeues", "INTEGER NOT NULL DEFAULT 0"],
  ["events", "bytes", "INTEGER"],
  ["events", "releases", "INTEGER NOT NULL DEFAULT 0"],
  ["responses", "opened_by", "TEXT"],
  ["responses", "rule_ids", "TEXT"],
  ["responses", "interruptions", "INTEGER NOT NULL DEFAULT 0"],
  ["events", "priority", "INTEGER NOT NULL DEFAULT 1"],
  ["responses", "priority", "INTEGER NOT NULL DEFAULT 1"],
  ["api_keys", "last_used_at", "TEXT"],
  ["retrohunts", "result_sha256", "TEXT"],
  // Security pass 5: keyed seal over a key row's identity (F3), the hosts a sensor key is registered for (F4),
  // and quarantine kept outside the signed state tuple (F6).
  ["api_keys", "seal", "TEXT"],
  ["api_keys", "hosts", "TEXT"],
  ["rules", "quarantined_at", "TEXT"],
  ["rules", "quarantine_reason", "TEXT"],
];

const INDEXES = `
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_label_active ON api_keys(label) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS api_keys_ref ON api_keys(ref);
CREATE INDEX IF NOT EXISTS events_disposition ON events(disposition, seq);
CREATE INDEX IF NOT EXISTS responses_status ON responses(status, available_at);
CREATE INDEX IF NOT EXISTS rule_hits_rule ON rule_hits(rule_id, ring);
CREATE INDEX IF NOT EXISTS api_keys_person ON api_keys(person) WHERE revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS events_received ON events(received_at);
CREATE INDEX IF NOT EXISTS webhook_outbox_lane ON webhook_outbox(status, priority, seq);
CREATE INDEX IF NOT EXISTS webhook_outbox_coalesce ON webhook_outbox(coalesce_key, status);
CREATE INDEX IF NOT EXISTS responses_opened_by ON responses(opened_by, status);
CREATE INDEX IF NOT EXISTS events_deferred ON events(disposition, key_id, priority, seq);
CREATE INDEX IF NOT EXISTS events_key ON events(key_id, seq);
CREATE INDEX IF NOT EXISTS events_received_disposition ON events(received_at, disposition);
CREATE INDEX IF NOT EXISTS retrohunts_rule ON retrohunts(rule_id, id);
CREATE INDEX IF NOT EXISTS retrohunts_status ON retrohunts(status, id);
CREATE INDEX IF NOT EXISTS idempotency_created ON idempotency(created_at);
CREATE INDEX IF NOT EXISTS ledger_rule_state ON ledger(json_extract(json,'$.data.target')) WHERE json_extract(json,'$.kind')='rule.state';
CREATE INDEX IF NOT EXISTS ledger_nonce ON ledger(json_extract(json,'$.data.nonce')) WHERE json_extract(json,'$.data.nonce') IS NOT NULL;
CREATE INDEX IF NOT EXISTS sensor_beats_minute ON sensor_beats(minute);
-- Filtered ledger reads (kind, actor, target, since) walk an index, not the whole table (security pass 7, F8).
CREATE INDEX IF NOT EXISTS ledger_kind ON ledger(json_extract(json,'$.kind'), seq);
CREATE INDEX IF NOT EXISTS ledger_actor ON ledger(json_extract(json,'$.data.actor'), seq);
CREATE INDEX IF NOT EXISTS ledger_target ON ledger(json_extract(json,'$.data.target'), seq);
CREATE INDEX IF NOT EXISTS ledger_time ON ledger(json_extract(json,'$.time'), seq);
`;

/**
 * Retrohunt prefilter: a contentless FTS5 table over the engine's own lower-cased text of five fields,
 * tokenised in trigrams without SQLite's folding (the engine's rules lower-case with JavaScript, so the
 * index holds exactly that). rowid = events.seq. It is only ever a prefilter; every candidate is
 * confirmed by the engine's compiled rule. Returns false when this SQLite has no FTS5 trigram support.
 */
export const FTS_COLUMNS = ["image", "commandline", "parentimage", "parentcommandline", "originalfilename"] as const;
function ensureFts(db: Db): boolean {
  try {
    db.exec(`CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(${FTS_COLUMNS.join(", ")}, content='', contentless_delete=1, tokenize='trigram case_sensitive 1')`);
    return true;
  } catch {
    return false;
  }
}
const FTS_OK = new WeakSet<object>();
export function hasFts(db: Db): boolean {
  return FTS_OK.has(db);
}

function migrate(db: Db): void {
  for (const [table, column, decl] of COLUMNS) {
    const cols = db.prepare(`PRAGMA table_info(${table})`).all() as { name: string }[];
    if (!cols.some((c) => c.name === column)) db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${decl}`);
  }
  // Keys issued before opaque refs existed get one; the ref, never the key id, names a key in audit data.
  db.exec("UPDATE api_keys SET ref = 'k_' || lower(hex(randomblob(6))) WHERE ref IS NULL");
  // Keys issued before person identities: the person is the label, case-folded (sensor keys have none).
  db.exec("UPDATE api_keys SET person = lower(trim(label)) WHERE person IS NULL AND role <> 'sensor'");
  db.exec(INDEXES);
}

/** Owner-only file modes for the database and its WAL files (the directory is created 0700). */
function restrict(file: string): void {
  for (const f of [file, `${file}-wal`, `${file}-shm`]) {
    try {
      if (fs.existsSync(f)) fs.chmodSync(f, 0o600);
    } catch {
      /* a read-only mount keeps its own modes */
    }
  }
}

export function openDb(file: string): Db {
  if (file !== ":memory:") {
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    if (!fs.existsSync(file)) fs.closeSync(fs.openSync(file, "a", 0o600));
  }
  const db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3000; PRAGMA synchronous = NORMAL;");
  // The service's own host normalisation, usable in SQL, so a query and the JavaScript comparison cannot disagree (F8).
  db.function("mth_normhost", { deterministic: true }, (v: unknown) => (typeof v === "string" ? normalizeHost(v) : ""));
  db.exec(SCHEMA);
  migrate(db);
  if (ensureFts(db)) FTS_OK.add(db);
  if (file !== ":memory:") restrict(file);
  return db;
}

/**
 * One SQLite transaction per state change: the state, its history row, its ledger entry and its
 * outbound notifications commit together or not at all. Work inside `tx` must be synchronous.
 * Nested calls join the outer transaction.
 */
export class Store {
  readonly db: Db;
  private depth = 0;
  private commits: (() => void)[] = [];
  private rollbacks: (() => void)[] = [];

  constructor(db: Db) {
    this.db = db;
  }

  tx<T>(fn: () => T): T {
    if (this.depth > 0) {
      this.depth++;
      try {
        return fn();
      } finally {
        this.depth--;
      }
    }
    this.db.exec("BEGIN IMMEDIATE");
    this.depth = 1;
    let result: T;
    try {
      result = fn();
      if (result instanceof Promise) throw new Error("Store.tx callbacks must be synchronous.");
      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {
        /* already rolled back */
      }
      this.depth = 0;
      const undo = this.rollbacks.reverse();
      this.rollbacks = [];
      this.commits = [];
      for (const f of undo) f();
      throw err;
    }
    this.depth = 0;
    const done = this.commits;
    this.commits = [];
    this.rollbacks = [];
    for (const f of done) {
      try {
        f();
      } catch {
        /* after-commit hooks never undo a commit */
      }
    }
    return result;
  }

  /** Runs after the outermost transaction commits (or at once outside a transaction). */
  onCommit(f: () => void): void {
    if (this.depth === 0) f();
    else this.commits.push(f);
  }

  /** Runs if the outermost transaction rolls back. */
  onRollback(f: () => void): void {
    if (this.depth > 0) this.rollbacks.push(f);
  }

  get inTx(): boolean {
    return this.depth > 0;
  }
}
