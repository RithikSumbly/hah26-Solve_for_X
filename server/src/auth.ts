import { createHash, createHmac, randomBytes, scrypt, timingSafeEqual } from "node:crypto";
import type { Db } from "./db.ts";
import { isComparableHost, normalizeHost } from "./canary.ts";
import { BusyError, Lru, RateLimiter, Semaphore } from "./limits.ts";

export const ROLES = ["sensor", "viewer", "analyst", "approver", "admin"] as const;
export type Role = (typeof ROLES)[number];
const RANK: Record<Role, number> = { sensor: -1, viewer: 0, analyst: 1, approver: 2, admin: 3 };

/**
 * An authenticated caller. `keyId` is internal (it is part of the bearer token) and never leaves the
 * server: audit data, events and webhooks name the caller by role and label, plus the opaque `ref`.
 */
export interface Principal {
  keyId: string; ref: string; role: Role; label: string;
  /** Person identity (separation of duties); null for sensor keys. */
  person: string | null;
  /** Which credential acted. Bearer keys are "key"; a session provider (feature `identity`) sets "session". */
  kind: "key" | "session";
  sessionId?: string;
  /** When the person last proved presence (step-up), ISO time; set by a session provider. */
  stepUpAt?: string;
  tenant: string;
}

export function actorOf(p: Principal): string {
  return `${p.role}:${p.label}`;
}

export function roleAtLeast(have: Role, need: Role): boolean {
  // sensor is least privilege: it may only do what needs "sensor" (POST /v1/events), nothing else.
  if (have === "sensor") return need === "sensor";
  if (need === "sensor") return have !== "viewer";
  return RANK[have] >= RANK[need];
}

const SCRYPT = { N: 16384, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const TOKEN = /^mth_([0-9a-f]{10})_([A-Za-z0-9_-]{20,64})$/;
const PERSON = /^[a-z0-9][a-z0-9._@-]*$/;
export const LABEL = /^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$/;
/** Hash scheme marker for keys stored as HMAC-SHA256(salt, secret). Older rows hold a bare scrypt hash. */
const H2 = "h2$";

/**
 * Secrets are 192 random bits, so a slow password hash adds nothing: no dictionary applies, and a
 * stolen hash cannot be reversed either way. A keyed SHA-256 costs microseconds, so every presented
 * token is checked in full before any failure budget is consulted, and an unauthenticated client can
 * never spend a budget a valid key needs (the H1 fix's lockout, security pass 2 N3).
 */
function hashFast(secret: string, salt: Buffer): Buffer {
  return createHmac("sha256", salt).update(secret, "utf8").digest();
}

/** Legacy rows only (keys created before the fast hash). Runs on the libuv pool, never on the event loop. */
function deriveScrypt(secret: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => scrypt(secret, salt, 32, SCRYPT, (err, key) => (err ? reject(err) : resolve(key))));
}

/** Person identity: NFKC, case-folded, trimmed. Separation of duties compares these, never labels. */
export function normalizePerson(s: string): string {
  return s.normalize("NFKC").trim().toLowerCase();
}

/**
 * Keyed seal over a key row's identity (security pass 5, F3). A privileged key (approver, admin) is accepted only
 * with a seal made by someone holding the signing seed (the operator's CLI, the service), so a row inserted or
 * edited by someone who can only write the database is refused: the hash alone proves nothing, because the writer
 * chooses the salt. What the seal covers: the secret's hash and salt, role, label, person, ref, id and dates.
 */
export interface SealFields { id: string; ref: string; role: string; label: string; person: string | null; salt: string; hash: string; created_at: string; expires_at: string | null }
export type KeySealer = (message: string) => string;
export const SEALED_ROLES: readonly Role[] = ["approver", "admin"];
const sealers = new WeakMap<object, KeySealer>();
/** Registers the sealer a process uses for keys it creates in this database (the service at build, the CLI after loading the seed). */
export function registerKeySealer(db: Db, fn: KeySealer | null): void {
  if (fn) sealers.set(db, fn);
  else sealers.delete(db);
}
export const sealMessage = (f: SealFields) =>
  `mithridate.key-row/1|${JSON.stringify([f.id, f.ref, f.role, f.label, f.person, f.salt, f.hash, f.created_at, f.expires_at])}`;
export const keyNeedsSeal = (role: string) => (SEALED_ROLES as readonly string[]).includes(role);

export interface CreatedKey { token: string; ref: string; label: string; role: Role; expiresAt: string | null; person: string | null }

/** Creates a key, stores only the scrypt hash, returns the plaintext token once. Labels are unique among active keys. */
export function createApiKey(db: Db, role: Role, label: string, opts: { expiresAt?: string | null; person?: string | null } = {}): string {
  return createKey(db, role, label, opts).token;
}

/**
 * Creates a key, stores only a keyed hash, returns the plaintext token once.
 * People: every key except a sensor key belongs to a person (`person`, default the label), and one
 * person holds at most one active key, so two keys can never let one person act as two. Labels are
 * unique among active keys without regard to case. Sensor keys are machine identities with no person.
 */
export function createKey(db: Db, role: Role, label: string, opts: { expiresAt?: string | null; person?: string | null; hosts?: string[] } = {}): CreatedKey {
  if (!ROLES.includes(role)) throw new Error(`Unknown role ${role}. Roles: ${ROLES.join(", ")}.`);
  const sealer = sealers.get(db);
  if (keyNeedsSeal(role) && !sealer) throw new Error(`An ${role} key is sealed with the signing key, and none is available here. Create the signing key first (keys init-signing) and run this where its file is readable.`);
  if (opts.hosts && role !== "sensor") throw new Error("Only a sensor key is registered for hosts.");
  if (!LABEL.test(label)) throw new Error("A label is 1 to 64 characters: letters, digits, dot, dash, underscore, @.");
  const taken = db.prepare("SELECT 1 FROM api_keys WHERE lower(label)=lower(?) AND revoked_at IS NULL").get(label);
  if (taken) throw new Error(`An active key is already labelled ${label} (labels ignore case). Revoke it first or pick another label.`);
  const person = role === "sensor" ? null : normalizePerson(opts.person ?? label);
  if (person !== null) {
    // F10: letters, digits, dot, dash, underscore and @ only. Confusable characters (Cyrillic "а" for "a") cannot make a second person out of one.
    if (!person || person.length > 128 || !PERSON.test(person)) throw new Error("A person identity is 1 to 128 characters: lower-case letters, digits, dot, dash, underscore, @ (after NFKC folding).");
    const held = db.prepare("SELECT label, role FROM api_keys WHERE person=? AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?)").get(person, new Date().toISOString()) as { label: string; role: string } | undefined;
    if (held) throw new Error(`Person ${person} already holds an active ${held.role} key (${held.label}). One person holds one key; revoke it first.`);
  }
  const id = randomBytes(5).toString("hex");
  const secret = randomBytes(24).toString("base64url");
  const salt = randomBytes(16);
  const ref = "k_" + randomBytes(6).toString("hex");
  const expiresAt = opts.expiresAt ?? null;
  const hosts = role === "sensor" && opts.hosts ? JSON.stringify(normalizeHosts(opts.hosts)) : null;
  const fields: SealFields = { id, ref, role, label, person, salt: salt.toString("hex"), hash: H2 + hashFast(secret, salt).toString("hex"), created_at: new Date().toISOString(), expires_at: expiresAt };
  db.prepare("INSERT INTO api_keys (id, role, label, salt, hash, created_at, ref, expires_at, person, seal, hosts) VALUES (?,?,?,?,?,?,?,?,?,?,?)").run(
    id, role, label, fields.salt, fields.hash, fields.created_at, ref, expiresAt, person, sealer ? sealer(sealMessage(fields)) : null, hosts,
  );
  return { token: `mth_${id}_${secret}`, ref, label, role, expiresAt, person };
}

/** Host names a sensor key is registered for (F4): normalised, de-duplicated, at most 256, each a comparable host name. */
export function normalizeHosts(list: string[]): string[] {
  const out = [...new Set(list.map((h) => normalizeHost(h)).filter(Boolean))].sort();
  if (out.length > 256) throw new Error("A sensor key is registered for at most 256 hosts.");
  for (const h of out) if (!isComparableHost(h)) throw new Error(`${h.slice(0, 80)} is not a host name.`);
  return out;
}

/** The hosts a sensor key row is registered for (empty: none; its events do not count as canary traffic). */
export function hostsOf(row: { hosts?: string | null }): string[] {
  try {
    const v = row.hosts ? (JSON.parse(row.hosts) as unknown) : [];
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

/** Registers (replaces) the hosts of one active sensor key. */
export function bindHosts(db: Db, which: string, hosts: string[]): number {
  const list = normalizeHosts(hosts);
  return Number(db.prepare("UPDATE api_keys SET hosts=? WHERE role='sensor' AND revoked_at IS NULL AND (ref=? OR label=?)").run(JSON.stringify(list), which, which).changes);
}

/** Seals an existing privileged key row after the operator reviewed it (keys seal). Legacy scrypt rows are refused: rotate those. */
export function sealExisting(db: Db, which: string): number {
  const sealer = sealers.get(db);
  if (!sealer) throw new Error("No signing key is available to seal with.");
  const rows = db.prepare("SELECT * FROM api_keys WHERE revoked_at IS NULL AND (ref=? OR label=?)").all(which, which) as unknown as (SealFields & { seal: string | null })[];
  let n = 0;
  for (const r of rows) {
    if (!r.hash.startsWith(H2)) throw new Error(`Key ${r.ref} still has a legacy hash. Create a new key and revoke this one instead of sealing it.`);
    db.prepare("UPDATE api_keys SET seal=? WHERE ref=?").run(sealer(sealMessage(r)), r.ref);
    n++;
  }
  return n;
}

export interface KeyListing { ref: string; role: string; label: string; person: string | null; created_at: string; expires_at: string | null; revoked_at: string | null; sealed: number; hosts: string | null }

export function listKeys(db: Db): KeyListing[] {
  return db.prepare("SELECT ref, role, label, person, created_at, expires_at, revoked_at, seal IS NOT NULL sealed, hosts FROM api_keys ORDER BY created_at, rowid").all() as unknown as KeyListing[];
}

/**
 * Revokes one key by its ref or its active label. Returns how many keys were revoked. Every approval the
 * key issued and that is still open is withdrawn in the same transaction (round 5): a revoked approver's
 * token does not outlive the key. (The ledger entry for each is written by the running service at its next
 * sweep: this runs in the CLI process, which must not append to a chain the service holds the head of.)
 */
export function revokeKey(db: Db, which: string): number {
  const now = new Date().toISOString();
  db.exec("SAVEPOINT revoke_key");
  try {
    const refs = (db.prepare("SELECT ref FROM api_keys WHERE revoked_at IS NULL AND (ref=? OR label=?)").all(which, which) as { ref: string }[]).map((r) => r.ref);
    const n = Number(db.prepare("UPDATE api_keys SET revoked_at=? WHERE revoked_at IS NULL AND (ref=? OR label=?)").run(now, which, which).changes);
    for (const ref of refs) withdrawApprovalsOf(db, ref, now);
    db.exec("RELEASE revoke_key");
    return n;
  } catch (err) {
    db.exec("ROLLBACK TO revoke_key; RELEASE revoke_key");
    throw err;
  }
}

/** Revokes every active key (seed --rotate), withdrawing every open approval the same way. */
export function revokeAllKeys(db: Db): number {
  const now = new Date().toISOString();
  db.exec("SAVEPOINT revoke_all");
  try {
    const refs = (db.prepare("SELECT ref FROM api_keys WHERE revoked_at IS NULL").all() as { ref: string }[]).map((r) => r.ref);
    const n = Number(db.prepare("UPDATE api_keys SET revoked_at=? WHERE revoked_at IS NULL").run(now).changes);
    for (const ref of refs) withdrawApprovalsOf(db, ref, now);
    db.exec("RELEASE revoke_all");
    return n;
  } catch (err) {
    db.exec("ROLLBACK TO revoke_all; RELEASE revoke_all");
    throw err;
  }
}

export const APPROVER_KEY_REVOKED = "approver key revoked";

function withdrawApprovalsOf(db: Db, ref: string, now: string): void {
  db.prepare("UPDATE approvals SET status='revoked', revoked_at=?, revoked_reason=? WHERE approver_ref=? AND status='issued'").run(now, APPROVER_KEY_REVOKED, ref);
}

/** A key row is usable now: not revoked, not expired. */
export function keyIsActive(row: { revoked_at: string | null; expires_at: string | null } | undefined, now = Date.now()): boolean {
  return !!row && !row.revoked_at && !(row.expires_at && Date.parse(row.expires_at) <= now);
}

export interface KeyRow { id: string; role: string; label: string; salt: string; hash: string; created_at: string; revoked_at: string | null; expires_at: string | null; ref: string; person: string | null; seal: string | null; hosts: string | null }

export type AuthResult =
  | { ok: true; principal: Principal }
  | { ok: false; status: 401 | 429 | 503; retryAfter?: number; message: string };

export interface AuthOptions {
  failPerMinutePerIp: number;
  failPerMinutePerKey: number;
  kdfConcurrency: number;
  kdfQueue: number;
  cacheTtlMs?: number;
  /** F3: true when the service refuses this key row whatever its flags say (a privileged row without a valid seal, or a key it saw revoked). */
  denied?: (row: KeyRow) => boolean;
}

const active = (row: { revoked_at: string | null; expires_at: string | null } | undefined, now: number) =>
  !!row && !row.revoked_at && !(row.expires_at && Date.parse(row.expires_at) <= now);

/**
 * Admission (security pass 2, N3):
 *   1. a well-formed token is checked in full first: one primary-key lookup and a keyed SHA-256
 *      (microseconds), constant-time compare, revocation and expiry on every request. A valid key is
 *      admitted whatever its address or key id has suffered, so nobody can lock it out;
 *   2. a malformed token is refused at once and costs nothing;
 *   3. failures are counted afterwards, per address and per key id, and only failures are refused
 *      with 429 (a brute-force signal, not a gate valid keys pass through);
 *   4. keys created before the fast hash keep their scrypt hash until first use, which rehashes them.
 *      Only that legacy path spends a derivation, behind a bounded semaphore and a per-key-id budget;
 *      unknown key ids never reach it.
 */
export class Authenticator {
  private cache: Lru<string, { keyId: string; p: Principal; until: number }>;
  private failIp: RateLimiter;
  private failKey: RateLimiter;
  private kdf: Semaphore;
  private dummySalt = randomBytes(16);
  private dummyHash: Buffer;
  private readonly db: Db;
  private readonly ttl: number;
  private readonly denied: (row: KeyRow) => boolean;

  constructor(db: Db, o: AuthOptions) {
    this.db = db;
    this.denied = o.denied ?? (() => false);
    this.ttl = o.cacheTtlMs ?? 300_000;
    this.cache = new Lru(2048);
    this.failIp = new RateLimiter(o.failPerMinutePerIp, { maxIds: 50_000 });
    this.failKey = new RateLimiter(o.failPerMinutePerKey, { maxIds: 50_000 });
    this.kdf = new Semaphore(o.kdfConcurrency, o.kdfQueue);
    this.dummyHash = hashFast(randomBytes(24).toString("base64url"), this.dummySalt);
  }

  /** A failed check: counted against the address and the key id; refused with 429 once either is over its budget. */
  private failed(ip: string, keyId: string | null): AuthResult {
    const wIp = this.failIp.take(ip);
    const wKey = keyId ? this.failKey.take(keyId) : 0;
    const w = Math.max(wIp, wKey);
    if (w) return { ok: false, status: 429, retryAfter: w, message: `Too many failed attempts${wIp ? " from this address" : " for this key"}. Wait ${w} s.` };
    return { ok: false, status: 401, message: "No valid key. Not admitted." };
  }

  async verify(token: string | undefined, ip: string): Promise<AuthResult> {
    const now = Date.now();
    const m = token ? TOKEN.exec(token) : null;
    // Malformed: refused for free, and never charged to the address (it costs the server nothing).
    if (!m) return { ok: false, status: 401, message: "No valid key. Not admitted." };
    const keyId = m[1]!;
    const cacheKey = createHash("sha256").update(token!).digest("hex");
    const hit = this.cache.get(cacheKey);
    const row = this.db.prepare("SELECT * FROM api_keys WHERE id = ?").get(hit?.keyId ?? keyId) as KeyRow | undefined;
    if (hit && hit.until > now) {
      if (active(row, now) && !this.denied(row!)) return { ok: true, principal: hit.p };
      this.cache.delete(cacheKey);
      return this.failed(ip, keyId);
    }
    const salt = row ? Buffer.from(row.salt, "hex") : this.dummySalt;
    let same: boolean;
    if (!row || row.hash.startsWith(H2)) {
      const want = row ? Buffer.from(row.hash.slice(H2.length), "hex") : this.dummyHash;
      const got = hashFast(m[2]!, salt);
      same = !!row && got.length === want.length && timingSafeEqual(got, want);
    } else {
      // Legacy scrypt row: bounded, and limited per key id before the derivation (an unknown id never gets here).
      const waitKey = this.failKey.peek(keyId);
      if (waitKey) return { ok: false, status: 429, retryAfter: waitKey, message: `Too many failed attempts for this key. Wait ${waitKey} s.` };
      let release: () => void;
      try {
        release = await this.kdf.acquire();
      } catch (err) {
        if (err instanceof BusyError) return { ok: false, status: 503, retryAfter: 1, message: "Busy. Too many key checks at once. Retry in 1 s." };
        throw err;
      }
      try {
        const want = Buffer.from(row.hash, "hex");
        const got = await deriveScrypt(m[2]!, salt);
        same = got.length === want.length && timingSafeEqual(got, want);
        if (same && !row.seal) this.db.prepare("UPDATE api_keys SET hash=? WHERE id=? AND hash=?").run(H2 + hashFast(m[2]!, salt).toString("hex"), row.id, row.hash);
      } finally {
        release();
      }
    }
    if (!same || !row || !active(row, Date.now()) || this.denied(row)) return this.failed(ip, keyId);
    const p: Principal = { keyId: row.id, ref: row.ref, role: row.role as Role, label: row.label, person: row.person ?? (row.role === "sensor" ? null : normalizePerson(row.label)), kind: "key", tenant: "default" };
    this.cache.set(cacheKey, { keyId: row.id, p, until: Date.now() + this.ttl });
    return { ok: true, principal: p };
  }

  get stats(): { cached: number; kdf: { active: number; waiting: number }; failBuckets: number } {
    return { cached: this.cache.size, kdf: this.kdf.load, failBuckets: this.failIp.size + this.failKey.size };
  }
}
