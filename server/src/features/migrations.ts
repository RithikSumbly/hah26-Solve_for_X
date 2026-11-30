import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { Store } from "../db.ts";
import type { AuditLedger } from "../ledger.ts";
import { lintMigration, statements, tokenize } from "./sql.ts";

export const MIGRATION_LEDGER_KIND = "feature.migration";
const FILE = /^(\d{3})_([a-z0-9_]+)\.sql$/;
export const MIGRATIONS_DDL = "CREATE TABLE IF NOT EXISTS feature_migrations (feature TEXT NOT NULL, id TEXT NOT NULL, sha256 TEXT NOT NULL, applied_at TEXT NOT NULL, ledger_seq INTEGER NOT NULL, PRIMARY KEY (feature, id))";

export interface MigrationFile { id: string; file: string; sql: string; sha256: string }
export type MigrationOutcome = { ok: true; applied: string[]; pending: number } | { ok: false; reason: string; kind: "mismatch" | "lint" | "ledger" | "sql" | "files" };

export function readMigrations(dir: string): MigrationFile[] | { error: string } {
  let names: string[];
  try {
    names = fs.readdirSync(dir).filter((n) => !n.startsWith(".")).sort();
  } catch {
    return { error: `The migrations folder ${path.basename(dir)} cannot be read.` };
  }
  const out: MigrationFile[] = [];
  let last = 0;
  for (const n of names) {
    const m = FILE.exec(n);
    if (!m) return { error: `${n} is not named NNN_name.sql.` };
    const num = Number(m[1]);
    if (num !== last + 1) return { error: `Migration numbers must run 001, 002, ... without a gap or repeat (found ${n} after ${last}).` };
    last = num;
    const sql = fs.readFileSync(path.join(dir, n), "utf8");
    out.push({ id: n.replace(/\.sql$/, ""), file: n, sql, sha256: createHash("sha256").update(sql).digest("hex") });
  }
  return out;
}

/**
 * Runs a feature's migrations at boot, before it registers. Forward-only and fail-closed:
 *  - each applied file's hash is recomputed and compared with `feature_migrations` AND with the authentic ledger entry
 *    (`feature.migration`); a difference, a table row without an authentic entry (an older backup restored, rows edited by hand),
 *    an authentic entry without a table row, or an applied file gone from disk holds the feature. Nothing is repaired, re-run or
 *    re-hashed: the operator ships a new numbered migration;
 *  - each unapplied file is linted, then run in one transaction with its `feature_migrations` row and its ledger entry;
 *  - nothing is applied while the ledger chain does not verify or the ledger cannot sign.
 */
export function runMigrations(feature: string, dir: string, deps: { store: Store; ledger: AuditLedger | null; signing: boolean; chainProblem: string | null }): MigrationOutcome {
  const { store } = deps;
  const files = readMigrations(dir);
  if ("error" in files) return { ok: false, kind: "files", reason: files.error };
  const rows = store.db.prepare("SELECT id, sha256 FROM feature_migrations WHERE feature=? ORDER BY id").all(feature) as { id: string; sha256: string }[];
  const onDisk = new Map(files.map((f) => [f.id, f]));
  const have = new Map(rows.map((r) => [r.id, r.sha256]));
  const entries = deps.ledger && deps.signing
    ? deps.ledger.entriesOfKind([MIGRATION_LEDGER_KIND]).filter((e) => { const d = e.data as { target?: string }; return d.target === feature; })
    : [];
  const recorded = new Map<string, string>();
  for (const e of entries) {
    const d = e.data as { id?: string; sha256?: string };
    if (typeof d.id === "string" && typeof d.sha256 === "string") recorded.set(d.id, d.sha256);
  }
  if (rows.length || recorded.size) {
    if (!deps.ledger || !deps.signing) return { ok: false, kind: "ledger", reason: "Migrations were applied before and the ledger cannot be read here, so they cannot be checked." };
  }
  for (const [id, sha] of have) {
    const f = onDisk.get(id);
    if (!f) return { ok: false, kind: "mismatch", reason: `Applied migration ${id} is no longer in the feature's folder.` };
    if (f.sha256 !== sha) return { ok: false, kind: "mismatch", reason: `Applied migration ${id} was edited: its file no longer matches the hash recorded when it ran.` };
    const rec = recorded.get(id);
    if (!rec) return { ok: false, kind: "mismatch", reason: `Migration ${id} is recorded as applied but the ledger holds no authentic entry for it (a database restored from an older backup, or rows edited by hand).` };
    if (rec !== sha) return { ok: false, kind: "mismatch", reason: `Migration ${id}: the hash in the table differs from the hash in the ledger.` };
  }
  for (const id of recorded.keys()) {
    if (!have.has(id)) return { ok: false, kind: "mismatch", reason: `The ledger records migration ${id} as applied but its table row is missing. It is not run again.` };
  }
  // An applied migration may not follow an unapplied one: numbering is strictly forward.
  const pending = files.filter((f) => !have.has(f.id));
  const firstGap = files.findIndex((f) => !have.has(f.id));
  if (firstGap >= 0 && files.slice(firstGap).some((f) => have.has(f.id))) return { ok: false, kind: "mismatch", reason: "An applied migration follows one that was never applied." };
  const applied: string[] = [];
  if (pending.length) {
    if (!deps.ledger || !deps.signing) return { ok: false, kind: "ledger", reason: "The audit ledger is not available or cannot sign, so a migration cannot be recorded." };
    if (deps.chainProblem) return { ok: false, kind: "ledger", reason: "The audit ledger chain does not verify, so no migration is applied." };
    for (const f of pending) {
      const problems = lintMigration(feature, f.sql);
      if (problems.length) return { ok: false, kind: "lint", reason: `Migration ${f.id} is refused: ${problems[0]}` };
      const count = statements(tokenize(f.sql) ?? []).length;
      try {
        store.tx(() => {
          store.db.exec(f.sql);
          const e = deps.ledger!.append("service", MIGRATION_LEDGER_KIND, feature, { id: f.id, sha256: f.sha256, statements: count });
          store.db.prepare("INSERT INTO feature_migrations (feature, id, sha256, applied_at, ledger_seq) VALUES (?,?,?,?,?)").run(feature, f.id, f.sha256, new Date().toISOString(), e.seq);
        });
      } catch (err) {
        return { ok: false, kind: "sql", reason: `Migration ${f.id} failed and was rolled back: ${(err as Error).message.split("\n")[0]}` };
      }
      applied.push(f.id);
    }
  }
  return { ok: true, applied, pending: 0 };
}
