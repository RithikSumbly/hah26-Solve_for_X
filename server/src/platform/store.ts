/**
 * platform.db: the tenant list, the platform keys, the credential index and the platform ledger. It holds no tenant data. The
 * credential index only says which tenant a credential belongs to (a bearer key's id, a session token's hash); the tenant's own
 * app still checks the credential, so a wrong index row fails closed (the tenant does not know the secret).
 */
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { ed25519Verify, KeyRing, loadSigningSeed } from "../signing.ts";

export const TENANT_ID = /^[a-z][a-z0-9-]{1,31}$/;
export const PLATFORM_TOKEN = /^mthp_([0-9a-f]{10})_([A-Za-z0-9_-]{20,64})$/;
const KEY_LABEL = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/;

export type PlatformDb = DatabaseSync;
export interface TenantRow { id: string; name: string; status: "active" | "suspended"; created_at: string; suspended_at: string | null }

const SCHEMA = `
CREATE TABLE IF NOT EXISTS tenants (
  id TEXT PRIMARY KEY, name TEXT NOT NULL, status TEXT NOT NULL CHECK (status IN ('active','suspended')),
  created_at TEXT NOT NULL, suspended_at TEXT
);
CREATE TABLE IF NOT EXISTS platform_keys (
  id TEXT PRIMARY KEY, ref TEXT NOT NULL UNIQUE, label TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL, seal TEXT NOT NULL,
  created_at TEXT NOT NULL, revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS cred_keys (
  key_id TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES tenants(id), created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cred_keys_tenant ON cred_keys(tenant);
CREATE TABLE IF NOT EXISTS cred_sessions (
  token_hash TEXT PRIMARY KEY, tenant TEXT NOT NULL REFERENCES tenants(id), created_at TEXT NOT NULL, expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS cred_sessions_tenant ON cred_sessions(tenant);
CREATE TABLE IF NOT EXISTS platform_ledger (seq INTEGER PRIMARY KEY, json TEXT NOT NULL, sig TEXT NOT NULL);
`;

export function openPlatformDb(dir: string): { db: PlatformDb; file: string } {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const file = path.join(dir, "platform.db");
  if (!fs.existsSync(file)) fs.closeSync(fs.openSync(file, "a", 0o600));
  const db = new DatabaseSync(file);
  db.exec("PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 3000; PRAGMA synchronous = NORMAL;");
  db.exec(SCHEMA);
  for (const f of [file, `${file}-wal`, `${file}-shm`]) { try { if (fs.existsSync(f)) fs.chmodSync(f, 0o600); } catch { /* read-only mount */ } }
  return { db, file };
}

const sha256hex = (s: string) => createHash("sha256").update(s).digest("hex");
const nowIso = () => new Date().toISOString();
const hmac = (secret: string, salt: Buffer) => createHmac("sha256", salt).update(secret, "utf8").digest();

/** Canonical JSON: keys sorted, so a hash does not depend on insertion order. */
export function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (v && typeof v === "object") return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical((v as Record<string, unknown>)[k])}`).join(",")}}`;
  return JSON.stringify(v) ?? "null";
}

export interface PlatformEntry { seq: number; time: string; kind: string; data: Record<string, unknown>; prevHash: string; hash: string }
const GENESIS = "0".repeat(64);
const entryMsg = (seq: number, hash: string) => `mithridate.platform-ledger/1|${seq}|${hash}`;
const entryHash = (prev: string, seq: number, time: string, kind: string, data: unknown) => sha256hex(`${prev}|${seq}|${time}|${kind}|${canonical(data)}`);

export interface PlatformVerify { ok: boolean; entries: number; reason: string; first_bad: number }

/**
 * The platform's own ledger: the core ledger's mechanism (hash chain, every entry signed with a purpose key derived from the
 * platform seed) on its own table. Appends read the head inside one write transaction, so the service and the CLI may both write.
 */
export class PlatformStore {
  readonly db: PlatformDb;
  readonly keys: KeyRing;
  readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
    this.db = openPlatformDb(dir).db;
    const keyFile = path.join(dir, "keys", "platform.key");
    // A missing platform key is created once, on purpose, here: the platform has no earlier trust root to lose.
    this.keys = new KeyRing(loadSigningSeed(keyFile, { create: true }).seedHex);
  }

  close(): void {
    this.db.close();
  }

  // ---- ledger ----------------------------------------------------------------------------------------------------------
  append(actor: string, kind: string, target: string | null, detail: Record<string, unknown> = {}): PlatformEntry {
    const data = { ...detail, actor, target };
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const last = this.db.prepare("SELECT json FROM platform_ledger ORDER BY seq DESC LIMIT 1").get() as { json: string } | undefined;
      const prev = last ? (JSON.parse(last.json) as PlatformEntry) : null;
      const seq = prev ? prev.seq + 1 : 0;
      const time = nowIso();
      const prevHash = prev ? prev.hash : GENESIS;
      const e: PlatformEntry = { seq, time, kind, data, prevHash, hash: entryHash(prevHash, seq, time, kind, data) };
      this.db.prepare("INSERT INTO platform_ledger (seq, json, sig) VALUES (?,?,?)").run(seq, JSON.stringify(e), this.keys.signLedger(entryMsg(seq, e.hash)));
      this.db.exec("COMMIT");
      return e;
    } catch (err) {
      try { this.db.exec("ROLLBACK"); } catch { /* already rolled back */ }
      throw err;
    }
  }

  entries(limit = 100, offset = 0): PlatformEntry[] {
    return (this.db.prepare("SELECT json FROM platform_ledger ORDER BY seq LIMIT ? OFFSET ?").all(limit, offset) as { json: string }[]).map((r) => JSON.parse(r.json) as PlatformEntry);
  }

  verify(): PlatformVerify {
    let prev = GENESIS;
    let n = 0;
    const ledgerKeys = this.keys.ledgerKeys();
    for (const r of this.db.prepare("SELECT json, sig FROM platform_ledger ORDER BY seq").all() as { json: string; sig: string }[]) {
      const e = JSON.parse(r.json) as PlatformEntry;
      if (e.seq !== n || e.prevHash !== prev) return { ok: false, entries: n, reason: `entry ${n} does not follow the one before it`, first_bad: n };
      if (e.hash !== entryHash(prev, e.seq, e.time, e.kind, e.data)) return { ok: false, entries: n, reason: `entry ${n} was changed`, first_bad: n };
      if (!ledgerKeys.some((k) => ed25519Verify(k, entryMsg(e.seq, e.hash), r.sig))) return { ok: false, entries: n, reason: `entry ${n} has no valid signature`, first_bad: n };
      prev = e.hash;
      n++;
    }
    return { ok: true, entries: n, reason: "ok", first_bad: -1 };
  }

  // ---- tenants ---------------------------------------------------------------------------------------------------------
  tenant(id: string): TenantRow | null {
    return (this.db.prepare("SELECT id, name, status, created_at, suspended_at FROM tenants WHERE id=?").get(id) as TenantRow | undefined) ?? null;
  }

  tenants(): TenantRow[] {
    return this.db.prepare("SELECT id, name, status, created_at, suspended_at FROM tenants ORDER BY created_at, id").all() as unknown as TenantRow[];
  }

  tenantCount(): number {
    return (this.db.prepare("SELECT COUNT(*) c FROM tenants").get() as { c: number }).c;
  }

  // ---- platform keys ---------------------------------------------------------------------------------------------------
  private sealOf(f: { id: string; ref: string; label: string; salt: string; hash: string; created_at: string }): string {
    return this.keys.keyRowMac(`mithridate.platform-key/1|${JSON.stringify([f.id, f.ref, f.label, f.salt, f.hash, f.created_at])}`);
  }

  /** A platform admin key. Shown once, stored as a keyed hash plus a seal made with the platform seed. It never works on a tenant. */
  createPlatformKey(label: string, actor = "cli"): { token: string; ref: string } {
    if (!KEY_LABEL.test(label)) throw new Error("A label is 1 to 64 characters: letters, digits, dot, dash, underscore, @.");
    if (this.db.prepare("SELECT 1 FROM platform_keys WHERE lower(label)=lower(?) AND revoked_at IS NULL").get(label)) throw new Error(`An active platform key is already labelled ${label}.`);
    const id = randomBytes(5).toString("hex");
    const secret = randomBytes(24).toString("base64url");
    const salt = randomBytes(16);
    const f = { id, ref: "pk_" + randomBytes(6).toString("hex"), label, salt: salt.toString("hex"), hash: hmac(secret, salt).toString("hex"), created_at: nowIso() };
    this.db.prepare("INSERT INTO platform_keys (id, ref, label, salt, hash, seal, created_at) VALUES (?,?,?,?,?,?,?)").run(f.id, f.ref, f.label, f.salt, f.hash, this.sealOf(f), f.created_at);
    this.append(actor, "platform.key_created", f.ref, { label });
    return { token: `mthp_${id}_${secret}`, ref: f.ref };
  }

  listPlatformKeys(): { ref: string; label: string; created_at: string; revoked_at: string | null }[] {
    return this.db.prepare("SELECT ref, label, created_at, revoked_at FROM platform_keys ORDER BY created_at, rowid").all() as never;
  }

  revokePlatformKey(which: string, actor = "cli"): number {
    const rows = this.db.prepare("SELECT ref FROM platform_keys WHERE revoked_at IS NULL AND (ref=? OR label=?)").all(which, which) as { ref: string }[];
    for (const r of rows) {
      this.db.prepare("UPDATE platform_keys SET revoked_at=? WHERE ref=?").run(nowIso(), r.ref);
      this.append(actor, "platform.key_revoked", r.ref, {});
    }
    return rows.length;
  }

  /** The platform key behind a presented token, or null. Constant-time compare; the seal and revocation are checked every time. */
  checkPlatformToken(token: string | undefined): { ref: string; label: string } | null {
    const m = token ? PLATFORM_TOKEN.exec(token) : null;
    if (!m) return null;
    const row = this.db.prepare("SELECT id, ref, label, salt, hash, seal, created_at, revoked_at FROM platform_keys WHERE id=?").get(m[1]!) as { id: string; ref: string; label: string; salt: string; hash: string; seal: string; created_at: string; revoked_at: string | null } | undefined;
    const salt = row ? Buffer.from(row.salt, "hex") : Buffer.alloc(16);
    const got = hmac(m[2]!, salt);
    const want = row ? Buffer.from(row.hash, "hex") : Buffer.alloc(32);
    const same = got.length === want.length && timingSafeEqual(got, want);
    if (!row || !same || row.revoked_at) return null;
    const seal = Buffer.from(this.sealOf(row), "hex");
    const have = Buffer.from(row.seal, "hex");
    if (seal.length !== have.length || !timingSafeEqual(seal, have)) return null;
    return { ref: row.ref, label: row.label };
  }

  // ---- credential index ------------------------------------------------------------------------------------------------
  /** Records that a bearer key id belongs to a tenant. A key id already held by another tenant is not moved. Returns false then. */
  indexKey(keyId: string, tenant: string): boolean {
    const have = this.db.prepare("SELECT tenant FROM cred_keys WHERE key_id=?").get(keyId) as { tenant: string } | undefined;
    if (have) return have.tenant === tenant;
    this.db.prepare("INSERT INTO cred_keys (key_id, tenant, created_at) VALUES (?,?,?)").run(keyId, tenant, nowIso());
    return true;
  }

  tenantOfKey(keyId: string): string | null {
    return (this.db.prepare("SELECT tenant FROM cred_keys WHERE key_id=?").get(keyId) as { tenant: string } | undefined)?.tenant ?? null;
  }

  indexSession(tokenHash: string, tenant: string, ttlS: number): void {
    const now = Date.now();
    this.db.prepare("INSERT OR REPLACE INTO cred_sessions (token_hash, tenant, created_at, expires_at) VALUES (?,?,?,?)").run(tokenHash, tenant, new Date(now).toISOString(), new Date(now + ttlS * 1000).toISOString());
    // Keep the table small: expired rows go.
    this.db.prepare("DELETE FROM cred_sessions WHERE expires_at<=?").run(new Date(now).toISOString());
  }

  dropSession(tokenHash: string): void {
    this.db.prepare("DELETE FROM cred_sessions WHERE token_hash=?").run(tokenHash);
  }

  tenantOfSession(tokenHash: string): string | null {
    const r = this.db.prepare("SELECT tenant, expires_at FROM cred_sessions WHERE token_hash=?").get(tokenHash) as { tenant: string; expires_at: string } | undefined;
    if (!r) return null;
    if (Date.parse(r.expires_at) <= Date.now()) { this.dropSession(tokenHash); return null; }
    return r.tenant;
  }
}

export { sha256hex };
