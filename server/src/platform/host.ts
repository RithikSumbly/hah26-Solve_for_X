/**
 * The tenant host: one complete app per tenant (its own SQLite file, signing key, ledger head, features, engine and workers).
 * Nothing in an app knows about the others, so a bug in a route cannot reach another tenant's rows, and a certificate or approval
 * made in one tenant never verifies in another (separate keys). The front server (front.ts) picks the app for a request.
 */
import fs from "node:fs";
import path from "node:path";
import type { FastifyInstance } from "fastify";
import { buildApp, type AppOptions } from "../app.ts";
import { createKey, normalizePerson, revokeKey, ROLES, type Role } from "../auth.ts";
import { loadConfig, type Config } from "../config.ts";
import { openDb, type Db } from "../db.ts";
import { createSigningSeed, keyIdOf, loadLegacyWindow, loadSigningSeed, publicKeyHexOf } from "../signing.ts";
import type { Service } from "../service.ts";
import { PlatformStore, TENANT_ID, type TenantRow } from "./store.ts";

export class PlatformError extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

export interface HostOptions {
  /** MITHRIDATE_TENANTS_DIR. */
  dir: string;
  /** Most tenants (default MITHRIDATE_TENANTS_MAX). */
  max?: number;
  /** Settings applied to every tenant app on top of the environment (tests). Paths and the tenant id are always the host's own. */
  cfg?: Partial<Config>;
  /** Passed to every tenant's buildApp (tests pass the fixture engine and source; production leaves them out). */
  engineEntry?: string | null;
  source?: AppOptions["source"];
  featuresDir?: string;
  fetchImpl?: typeof fetch;
  logger?: boolean;
  /** Logger for the host's own lines. */
  log?: { info(o: object, m: string): void; warn(o: object, m: string): void; error(o: object, m: string): void };
}

export interface Running { id: string; app: FastifyInstance; svc: Service; db: Db; cfg: Config; startedAt: number }
export type TenantState = "running" | "stopped" | "failed";

/** Roles the platform plane may put on a key it creates. Approver and admin keys need the tenant's own authority (its admin, or its CLI). */
export const PLATFORM_KEY_ROLES: readonly Role[] = ["sensor", "viewer", "analyst"];

export class TenantHost {
  readonly store: PlatformStore;
  readonly o: HostOptions;
  readonly max: number;
  private readonly running = new Map<string, Running>();
  private readonly failed = new Map<string, string>();
  private readonly log: NonNullable<HostOptions["log"]>;

  constructor(o: HostOptions) {
    this.o = o;
    this.store = new PlatformStore(o.dir);
    this.max = o.max ?? loadConfig().tenantsMax;
    const none = () => undefined;
    this.log = o.log ?? { info: none, warn: none, error: none };
  }

  tenantDir(id: string): string {
    if (!TENANT_ID.test(id)) throw new PlatformError(400, "rejected", "Rejected. A tenant id is 2 to 32 characters: lower-case letters, digits and dashes, starting with a letter.");
    return path.join(this.o.dir, "tenants", id);
  }

  private tenantCfg(id: string): Config {
    const d = this.tenantDir(id);
    return loadConfig({
      ...(this.o.cfg ?? {}),
      dbPath: path.join(d, "mithridate.db"),
      signingKeyFile: path.join(d, "keys", "signing.key"),
      ledgerHeadFile: path.join(d, "keys", "ledger-head.json"),
      trustedKeysFile: null,
      requireSigningKey: true,
      tenantId: id,
      consoleDir: null, // the front server serves the console once for every tenant
      tenantsDir: null,
    });
  }

  get(id: string): Running | undefined {
    return this.running.get(id);
  }

  state(id: string): TenantState {
    return this.running.has(id) ? "running" : this.failed.has(id) ? "failed" : "stopped";
  }

  failure(id: string): string | null {
    return this.failed.get(id) ?? null;
  }

  runningCount(): number {
    return this.running.size;
  }

  /** Starts an existing tenant's app (never creates a key). Errors are recorded as the tenant's state, not thrown. */
  async start(id: string): Promise<void> {
    if (this.running.has(id)) return;
    let db: Db | null = null;
    try {
      const cfg = this.tenantCfg(id);
      const { seedHex } = loadSigningSeed(cfg.signingKeyFile, { create: false });
      db = openDb(cfg.dbPath);
      const recorded = !!db.prepare("SELECT 1 FROM ledger WHERE json_extract(json,'$.kind')='signing_key.legacy_window' LIMIT 1").get();
      const hasCerts = (db.prepare("SELECT COUNT(*) c FROM certificates").get() as { c: number }).c > 0 && !recorded;
      const legacy = loadLegacyWindow(path.join(path.dirname(cfg.signingKeyFile), "legacy-certificate-key.json"), seedHex, hasCerts, cfg.legacyCertKeyDays);
      const { app, svc } = await buildApp({
        db, cfg, signingKey: seedHex, trustedKeys: [], ...(legacy ? { legacyCertKey: { notAfter: legacy.notAfter } } : {}),
        ...(this.o.engineEntry !== undefined ? { engineEntry: this.o.engineEntry } : {}),
        ...(this.o.source ? { source: this.o.source } : {}),
        ...(this.o.featuresDir ? { featuresDir: this.o.featuresDir } : {}),
        ...(this.o.fetchImpl ? { fetchImpl: this.o.fetchImpl } : {}),
        ...(this.o.logger === false ? { logger: false } : {}),
      });
      svc.reconcileLegacyWindow(legacy ? { notAfter: legacy.notAfter } : null);
      this.running.set(id, { id, app, svc, db, cfg, startedAt: Date.now() });
      this.failed.delete(id);
      this.reindex(id, db);
      this.log.info({ tenant: id }, "Tenant started.");
    } catch (err) {
      try { db?.close(); } catch { /* not open */ }
      this.failed.set(id, (err as Error).message.split("\n")[0] ?? "start failed");
      this.log.error({ tenant: id, reason: this.failed.get(id) }, "Tenant did not start.");
    }
  }

  async stop(id: string): Promise<void> {
    const r = this.running.get(id);
    if (!r) return;
    this.running.delete(id);
    try { await r.app.close(); } finally { try { r.db.close(); } catch { /* closed */ } }
  }

  /** Starts every active tenant, one after the other (each boots an engine and workers). */
  async startAll(): Promise<void> {
    for (const t of this.store.tenants()) if (t.status === "active") await this.start(t.id);
  }

  async stopAll(): Promise<void> {
    for (const id of [...this.running.keys()]) await this.stop(id);
  }

  async close(): Promise<void> {
    await this.stopAll();
    this.store.close();
  }

  /** Every key id in a tenant's database into the credential index (keys made by the tenant's own CLI included). A clash with another tenant's id is logged and not moved. */
  reindex(id: string, db: Db): void {
    for (const k of db.prepare("SELECT id FROM api_keys").all() as { id: string }[]) {
      if (!this.store.indexKey(k.id, id)) this.log.warn({ tenant: id }, "A key id in this tenant is already indexed for another tenant. The key will not work.");
    }
  }

  /** Key ids looked up in the running tenants and not found in exactly one: not looked up again for a minute. */
  private readonly keyMisses = new Map<string, number>();
  static readonly KEY_MISS_MS = 60_000;

  /**
   * The tenant a bearer key id belongs to. The credential index answers first. A key id the index does not know may have been made
   * by a tenant's own CLI while the platform runs: it is looked up once in the running tenants' databases (at most the tenant cap),
   * indexed when exactly one has it, and refused when none or several do. A miss is remembered for 60 s per key id, so a stream of
   * unknown ids cannot make the host read every tenant database again and again.
   */
  tenantOfKey(keyId: string): string | null {
    const known = this.store.tenantOfKey(keyId);
    if (known) return known;
    const now = Date.now();
    const until = this.keyMisses.get(keyId);
    if (until !== undefined && until > now) return null;
    const found: string[] = [];
    let seen = 0;
    for (const r of this.running.values()) {
      if (++seen > this.max) break;
      try { if (r.db.prepare("SELECT 1 FROM api_keys WHERE id=?").get(keyId)) found.push(r.id); } catch { /* a database that cannot be read has no answer */ }
    }
    if (found.length === 1 && this.store.indexKey(keyId, found[0]!)) { this.keyMisses.delete(keyId); return found[0]!; }
    if (found.length > 1) this.log.warn({ tenants: found.length }, "A key id is held by more than one running tenant. It is refused.");
    if (this.keyMisses.size >= 10_000) for (const [k, t] of this.keyMisses) { if (t <= now) this.keyMisses.delete(k); }
    if (this.keyMisses.size >= 10_000) this.keyMisses.clear();
    this.keyMisses.set(keyId, now + TenantHost.KEY_MISS_MS);
    return null;
  }

  // ---- the platform plane's operations ---------------------------------------------------------------------------------
  async createTenant(id: string, name: string, actor: string): Promise<TenantRow> {
    const dir = this.tenantDir(id);
    if (this.store.tenant(id)) throw new PlatformError(409, "conflict", "Refused. A tenant with that id exists.");
    if (this.store.tenantCount() >= this.max) throw new PlatformError(409, "tenant_cap", `Refused. This process holds at most ${this.max} tenants (MITHRIDATE_TENANTS_MAX), and each runs its own engine and workers.`);
    if (fs.existsSync(dir)) throw new PlatformError(409, "conflict", "Refused. A folder for that tenant id already exists on disk. It is not reused.");
    const seed = createSigningSeed(path.join(dir, "keys", "signing.key"));
    this.store.db.prepare("INSERT INTO tenants (id, name, status, created_at) VALUES (?,?,?,?)").run(id, name, "active", new Date().toISOString());
    this.store.append(actor, "platform.tenant_created", id, { name, key_id: keyIdOf(publicKeyHexOf(seed)) });
    await this.start(id);
    const r = this.running.get(id);
    if (r?.svc.ledger) {
      const pub = publicKeyHexOf(seed);
      r.svc.ledger.append("service", "signing_key.created", null, { key_id: keyIdOf(pub), public_key_hex: pub });
    }
    return this.store.tenant(id)!;
  }

  async setStatus(id: string, status: "active" | "suspended", actor: string): Promise<TenantRow> {
    const t = this.store.tenant(id);
    if (!t) throw new PlatformError(404, "not_found", "Not found.");
    if (t.status === status) throw new PlatformError(409, "conflict", `Refused. The tenant is already ${status}.`);
    this.store.db.prepare("UPDATE tenants SET status=?, suspended_at=? WHERE id=?").run(status, status === "suspended" ? new Date().toISOString() : null, id);
    this.store.append(actor, status === "suspended" ? "platform.tenant_suspended" : "platform.tenant_resumed", id, {});
    if (status === "suspended") await this.stop(id);
    else {
      await this.start(id);
      if (this.state(id) === "failed") throw new PlatformError(503, "tenant_unavailable", `The tenant is resumed but did not start: ${this.failure(id)}`);
    }
    return this.store.tenant(id)!;
  }

  /**
   * True while the tenant is in its bootstrap phase: no person exists in it yet (and, where the identity feature is off, no active
   * admin key). Only then may the platform plane make keys or the first admin's invite. After that the tenant's own admins mint keys.
   */
  inBootstrap(db: Db): boolean {
    try {
      if ((db.prepare("SELECT COUNT(*) c FROM identity_people").get() as { c: number }).c > 0) return false;
    } catch {
      // No identity table: the tenant has no people. An active admin key then ends the bootstrap phase.
      const now = new Date().toISOString();
      const admins = db.prepare("SELECT COUNT(*) c FROM api_keys WHERE role='admin' AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) AND label NOT LIKE 'platform-invite-%'").get(now) as { c: number };
      if (admins.c > 0) return false;
    }
    return true;
  }

  private bootstrapOnly(db: Db): void {
    if (!this.inBootstrap(db)) throw new PlatformError(409, "bootstrap_over", "Refused. This tenant already has people, so the platform plane no longer makes keys or invites for it. The tenant's own admins make their keys, and the host operator can use the tenant CLI (main.ts platform tenant-key).");
  }

  /** A tenant-scoped key, only while the tenant is in its bootstrap phase. Role limited to sensor, viewer, analyst. The token is returned once and never written to a log or the ledger. */
  createKey(id: string, role: string, label: string, actor: string, opts: { expiresDays?: number | undefined } = {}): { token: string; ref: string; role: Role; label: string; expires_at: string | null } {
    const t = this.store.tenant(id);
    const r = this.running.get(id);
    if (!t) throw new PlatformError(404, "not_found", "Not found.");
    if (!r) throw new PlatformError(409, "tenant_not_running", t.status === "suspended" ? "Refused. The tenant is suspended." : "Refused. The tenant is not running.");
    if (!(ROLES as readonly string[]).includes(role)) throw new PlatformError(400, "rejected", `Rejected. The role is one of ${PLATFORM_KEY_ROLES.join(", ")}.`);
    if (!PLATFORM_KEY_ROLES.includes(role as Role)) throw new PlatformError(403, "role_not_allowed", "Refused. The platform plane makes sensor, viewer and analyst keys. Approver and admin keys come from the tenant's own admin, or from the tenant CLI on the host.");
    this.bootstrapOnly(r.db);
    const expiresAt = opts.expiresDays ? new Date(Date.now() + opts.expiresDays * 86_400_000).toISOString() : null;
    let k;
    try {
      // The person is always a reserved name made from the label, never one the caller chooses, and never an existing person.
      const person = role === "sensor" ? undefined : normalizePerson(`platform-${label}`);
      if (person && this.personExists(r.db, person)) throw new Error(`The name ${person} belongs to an existing person.`);
      k = createKey(r.db, role as Role, label, { expiresAt, ...(person ? { person } : {}) });
    } catch (err) {
      throw new PlatformError(400, "rejected", `Rejected. ${(err as Error).message}`);
    }
    r.svc.recordPlatformKey(k.ref, actor);
    const keyId = /^mth_([0-9a-f]{10})_/.exec(k.token)![1]!;
    this.store.indexKey(keyId, id);
    this.store.append(actor, "platform.tenant_key_created", id, { ref: k.ref, role, label });
    return { token: k.token, ref: k.ref, role: k.role, label: k.label, expires_at: expiresAt };
  }

  private personExists(db: Db, person: string): boolean {
    try {
      return !!db.prepare("SELECT 1 FROM identity_people WHERE lower(person)=?").get(person);
    } catch {
      return false; // no identity table, so no people
    }
  }

  /**
   * An invite for the tenant's first admin, made through the tenant's own admin route with a short-lived admin key that exists for
   * this one call. The tenant's rule applies unchanged: the first person made with a key is an admin, and nothing else.
   */
  async inviteFirstAdmin(id: string, person: string, display: string | undefined, actor: string): Promise<{ person: string; invite: unknown }> {
    const t = this.store.tenant(id);
    const r = this.running.get(id);
    if (!t) throw new PlatformError(404, "not_found", "Not found.");
    if (!r) throw new PlatformError(409, "tenant_not_running", "Refused. The tenant is not running.");
    this.bootstrapOnly(r.db);
    const label = `platform-invite-${Date.now().toString(36)}`;
    let tmp;
    try {
      tmp = createKey(r.db, "admin", label, { person: label });
    } catch (err) {
      throw new PlatformError(503, "tenant_unavailable", `Refused. ${(err as Error).message}`);
    }
    const ref = tmp.ref;
    r.svc.recordPlatformKey(ref, actor, "platform.invite_key");
    try {
      const res = await r.app.inject({
        method: "POST", url: "/v1/admin/people", headers: { authorization: `Bearer ${tmp.token}`, "content-type": "application/json" },
        payload: JSON.stringify({ person, role: "admin", ...(display ? { display } : {}) }),
      });
      const body = res.json() as { invite?: unknown; person?: string; error?: { code: string; message: string } };
      if (res.statusCode !== 201) {
        if (res.statusCode === 404) throw new PlatformError(409, "identity_off", "Refused. This tenant does not run the identity feature, so it has no people to invite.");
        throw new PlatformError(res.statusCode === 403 || res.statusCode === 409 ? 409 : 400, body.error?.code ?? "rejected", body.error?.message ?? "Refused. The tenant did not accept the invite.");
      }
      this.store.append(actor, "platform.tenant_invite_issued", id, { person: body.person ?? person });
      // The console in platform mode needs the tenant to redeem the invite: the link carries it.
      const inv = body.invite as { link?: string } | null | undefined;
      if (inv && typeof inv.link === "string" && inv.link.includes("#/invite?")) inv.link += `&tenant=${id}`;
      return { person: body.person ?? person, invite: inv ?? null };
    } finally {
      // The tenant's own revocation (also withdraws what the key issued); the running tenant then ledgers it as `key.revoked` at once.
      revokeKey(r.db, ref);
      r.svc.observeKeys();
    }
  }
}
