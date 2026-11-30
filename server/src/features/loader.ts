import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import { actorOf, roleAtLeast, type Principal, type Role } from "../auth.ts";
import type { AuthSeam } from "../auth-seam.ts";
import type { Config } from "../config.ts";
import type { Db, Store } from "../db.ts";
import { SECURITY_KINDS } from "../ledger.ts";
import { ServiceError, type Service } from "../service.ts";
import type { FeatureBus } from "./bus.ts";
import { ServiceFacade } from "./facade.ts";
import { FeatureJobs } from "./jobs.ts";
import { MIGRATIONS_DDL, MIGRATION_LEDGER_KIND, runMigrations } from "./migrations.ts";
import type { ConfigSchema, FeatureContext, FeatureDef, JobOptions, OverviewTileDef, OverviewTileValue, RouteSpec } from "./runtime.ts";
import { guardedDb } from "./sql.ts";

export const FEATURES_DIR = path.dirname(fileURLToPath(import.meta.url));
const NAME = /^[a-z][a-z0-9]{0,30}$/;

export interface FeatureStatus {
  name: string;
  version: string;
  state: "active" | "held" | "off";
  reason: string | null;
  requires: string[];
  migrations: string[];
  jobs: { name: string; every_s: number; heavy: boolean; running: boolean; last_run: string | null; last_error: string | null }[];
  routes: number;
  /** What the feature chooses to show next to its state (its `api().statusDetail()`), for example a standing warning. */
  detail?: Record<string, unknown>;
}

interface Entry { def: FeatureDef; dir: string; state: "active" | "held"; reason: string | null; api: unknown; migrations: string[]; routes: number }
export interface TileOut { id: string; feature: string; title: string; role: Role; value: number | string | null; unit: string | null; detail: string; href: string; state: "ok" | "attention" | "unavailable" }
const TILE_ID = /^[a-z][a-z0-9_]{0,40}$/;
interface ReqState { recorded: number; requestId: string }

/** Everything the loaded features add to the process. Created once by buildApp; closed with the app. */
export class FeatureRuntime {
  readonly entries = new Map<string, Entry>();
  private readonly off = new Map<string, string>();
  readonly als = new AsyncLocalStorage<ReqState>();
  readonly jobs: FeatureJobs;
  readonly facade: ServiceFacade;
  private chain: Promise<unknown> | null = null;
  /** Overview tiles by feature, kept even when the feature is held so the page can say so. */
  private readonly tiles = new Map<string, OverviewTileDef[]>();
  /** The time one tile read may take before it is shown as unavailable (milliseconds). */
  tileTimeoutMs = 1500;
  /** Names of ledger kinds every feature declared, for the generated list. */
  readonly kinds = new Map<string, { feature: string; security: boolean }>();
  /** Every kind declared by a feature that imported, held or not (the generated ledger-kinds list reads this). */
  readonly declared = new Map<string, { feature: string; security: boolean }>();

  readonly o: { app: FastifyInstance; svc: Service; store: Store; db: Db; cfg: Config; bus: FeatureBus; auth: AuthSeam; log: (lvl: "info" | "warn" | "error", o: object, m: string) => void; dir?: string };

  constructor(o: FeatureRuntime["o"]) {
    this.o = o;
    this.jobs = new FeatureJobs(o.store, o.cfg.featuresHeavyMax, (x, m) => o.log("warn", x, m));
    this.facade = new ServiceFacade(o.svc);
  }

  status(): FeatureStatus[] {
    const out: FeatureStatus[] = [];
    for (const [name, e] of this.entries) {
      let detail: Record<string, unknown> | undefined;
      const sd = e.state === "active" ? (e.api as { statusDetail?: () => Record<string, unknown> } | undefined)?.statusDetail : undefined;
      if (typeof sd === "function") { try { detail = sd(); } catch { detail = undefined; } }
      out.push({ name, version: e.def.version, state: e.state, reason: e.reason, requires: e.def.requires, migrations: e.migrations, jobs: this.jobs.state(name), routes: e.routes, ...(detail ? { detail } : {}) });
    }
    for (const [name, reason] of this.off) out.push({ name, version: "", state: "off", reason, requires: [], migrations: [], jobs: [], routes: 0 });
    return out.sort((a, b) => (a.name < b.name ? -1 : 1));
  }

  active(name: string): boolean {
    return this.entries.get(name)?.state === "active";
  }

  start(): void {
    this.jobs.start();
  }

  stop(): void {
    this.jobs.stop();
  }

  async load(): Promise<void> {
    const { cfg } = this.o;
    this.o.db.exec(MIGRATIONS_DDL);
    const dir = this.o.dir ?? FEATURES_DIR;
    const found: { folder: string; def: FeatureDef }[] = [];
    const folders = fs.readdirSync(dir, { withFileTypes: true }).filter((d) => d.isDirectory()).map((d) => d.name).sort();
    for (const folder of folders) {
      const bare = folder.replace(/^_/, "");
      if (folder.startsWith("_") && !cfg.featuresExample) continue;
      if (cfg.featuresOff.includes(bare) || cfg.featuresOff.includes(folder)) { this.off.set(bare, "Turned off by MITHRIDATE_FEATURES_OFF."); continue; }
      if (cfg.features && !cfg.features.includes(bare)) { this.off.set(bare, "Not in MITHRIDATE_FEATURES."); continue; }
      const index = path.join(dir, folder, "index.ts");
      if (!fs.existsSync(index)) continue;
      try {
        const mod = (await import(pathToFileURL(index).href)) as { default?: FeatureDef };
        const def = mod.default;
        if (!def || typeof def.register !== "function") throw new Error("index.ts does not default-export defineFeature({...}).");
        if (!NAME.test(def.name) || def.name !== bare) throw new Error(`The feature name ${def.name} must be lowercase letters and digits and equal its folder name.`);
        found.push({ folder, def });
        for (const k of def.ledgerKinds ?? []) if (!this.declared.has(k)) this.declared.set(k, { feature: def.name, security: !!def.securityKinds?.includes(k) });
      } catch (err) {
        this.hold({ name: bare, version: "", requires: [], ledgerKinds: [], register() {} } as FeatureDef, path.join(dir, folder), `Could not load: ${(err as Error).message.split("\n")[0]}`);
      }
    }
    // Dependency order: a feature registers after everything it requires. A cycle holds its members.
    const byName = new Map(found.map((f) => [f.def.name, f]));
    const done = new Set<string>();
    const visiting = new Set<string>();
    const order: { folder: string; def: FeatureDef }[] = [];
    const visit = (f: { folder: string; def: FeatureDef }): void => {
      if (done.has(f.def.name) || visiting.has(f.def.name)) return;
      visiting.add(f.def.name);
      for (const r of f.def.requires) { const d = byName.get(r); if (d) visit(d); }
      visiting.delete(f.def.name);
      done.add(f.def.name);
      order.push(f);
    };
    for (const f of found) visit(f);
    for (const f of order) await this.bring(f.folder, f.def, path.join(dir, f.folder), found.map((x) => x.def.name));
    this.mountTiles();
  }

  /** GET /v1/overview/tiles: what the caller's role may see, each read under a time limit, in parallel. */
  private mountTiles(): void {
    this.o.app.route({
      method: "GET", url: "/v1/overview/tiles", config: { role: "viewer" as Role },
      schema: {
        tags: ["system"], summary: "Overview tiles from the features, for the caller's role (a tile that fails or times out is unavailable, with the reason)",
        response: { 200: { type: "object", additionalProperties: false, required: ["tiles"], properties: { tiles: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "feature", "title", "role", "value", "unit", "detail", "href", "state"], properties: {
          id: { type: "string" }, feature: { type: "string" }, title: { type: "string" }, role: { type: "string" }, value: { type: ["number", "string", "null"] }, unit: { type: ["string", "null"] },
          detail: { type: "string" }, href: { type: "string" }, state: { type: "string", enum: ["ok", "attention", "unavailable"] } } } } } } },
      } as never,
      handler: async (req: FastifyRequest) => {
        const role = req.principal!.role;
        const tenant = this.o.cfg.tenantId ?? req.principal?.tenant ?? "default";
        return { tiles: await this.readTiles(role, tenant) };
      },
    });
  }

  async readTiles(role: Role, tenant: string): Promise<TileOut[]> {
    const jobs: Promise<TileOut>[] = [];
    for (const [feature, defs] of [...this.tiles].sort((a, b) => (a[0] < b[0] ? -1 : 1))) {
      const entry = this.entries.get(feature);
      for (const d of defs) {
        if (!roleAtLeast(role, d.role)) continue;
        const base = { id: `${feature}.${d.id}`, feature, title: d.title, role: d.role };
        const down = (why: string): TileOut => ({ ...base, value: null, unit: null, detail: why, href: `#/`, state: "unavailable" });
        if (!entry || entry.state !== "active") { jobs.push(Promise.resolve(down(`The ${feature} feature is held. ${entry?.reason ?? ""}`.trim()))); continue; }
        jobs.push(new Promise<TileOut>((resolve) => {
          const timer = setTimeout(() => resolve(down(`Not read. The ${feature} feature did not answer within ${this.tileTimeoutMs} ms.`)), this.tileTimeoutMs);
          Promise.resolve().then(() => d.read(tenant)).then((v: OverviewTileValue) => {
            clearTimeout(timer);
            const ok = v && (v.state === "ok" || v.state === "attention" || v.state === "unavailable") && typeof v.detail === "string" && typeof v.href === "string";
            resolve(ok ? { ...base, value: v.value ?? null, unit: v.unit ?? null, detail: v.detail, href: v.href, state: v.state } : down("Not read. The feature returned a tile this service could not use."));
          }, (err: unknown) => {
            clearTimeout(timer);
            this.o.log("warn", { feature, tile: d.id, err: (err as Error)?.message }, "An overview tile failed to read.");
            resolve(down(err instanceof ServiceError ? `Not read. ${err.message}` : `Not read. The ${feature} feature failed to read this figure; the service log has the reason.`));
          });
        }));
      }
    }
    return Promise.all(jobs);
  }

  private hold(def: FeatureDef, dir: string, reason: string, prefixes = true): void {
    this.o.log("warn", { feature: def.name, reason }, "A feature is held. The core stays up.");
    this.entries.set(def.name, { def, dir, state: "held", reason, api: undefined, migrations: [], routes: this.entries.get(def.name)?.routes ?? 0 });
    if (prefixes) this.stub(def);
  }

  /** Routes of a feature held before it could register answer 503 `feature_held`, under its declared prefixes. */
  private stub(def: FeatureDef): void {
    const prefixes = def.routePrefixes ?? [`/v1/${def.name}`];
    for (const p of prefixes) {
      for (const url of [p, `${p}/*`]) {
        try {
          this.o.app.route({
            method: ["GET", "POST", "PUT", "PATCH", "DELETE"], url, schema: { hide: true },
            handler: async () => { throw this.heldError(def.name); },
          });
        } catch {
          /* a route of that exact shape exists: the feature's own held check already answers */
        }
      }
    }
  }

  private heldError(name: string): ServiceError {
    return new ServiceError(503, "feature_held", `Held. The ${name} feature is not running. A viewer reads the reason at GET /v1/status (features).`, 30);
  }

  private async bring(folder: string, def: FeatureDef, dir: string, all: string[]): Promise<void> {
    const { svc, store, cfg } = this.o;
    for (const r of def.requires) {
      if (!all.includes(r)) return this.hold(def, dir, `It requires ${r}, which is not installed.`);
      const dep = this.entries.get(r);
      if (!dep || dep.state !== "active") return this.hold(def, dir, `It requires ${r}, which is not running.`);
    }
    const problems: string[] = [];
    for (const k of def.ledgerKinds) if (!k.startsWith(`${def.name}.`)) problems.push(`ledger kind ${k} must start ${def.name}.`);
    for (const k of def.securityKinds ?? []) if (!def.ledgerKinds.includes(k)) problems.push(`security kind ${k} is not in ledgerKinds`);
    for (const k of def.ledgerKinds) { const o = this.kinds.get(k); if (o) problems.push(`ledger kind ${k} is also declared by ${o.feature}`); }
    if (problems.length) return this.hold(def, dir, `Not valid: ${problems[0]}.`);
    let values: Record<string, unknown>;
    try {
      values = parseConfig(def.name, def.config ?? {});
    } catch (err) {
      return this.hold(def, dir, (err as Error).message);
    }
    let applied: string[] = [];
    if (def.migrations) {
      // The chain is verified once per boot before any migration is applied: a migration is ledgered, and nothing is appended to a chain that does not verify.
      if (svc.ledger && svc.keys) {
        try {
          await (this.chain ??= svc.checkChain());
        } catch (err) {
          return this.hold(def, dir, `The audit ledger chain could not be checked: ${(err as Error).message.split("\n")[0]}`);
        }
      }
      const out = runMigrations(def.name, path.join(dir, def.migrations), { store, ledger: svc.ledger, signing: !!svc.keys, chainProblem: svc.chainProblem ? svc.chainProblem.reason : svc.ledger?.migrationProblem ?? svc.ledger?.anchorProblem ?? null });
      if (!out.ok) {
        if (out.kind === "mismatch") {
          try { svc.raiseIntegrity("feature-migration", `Feature ${def.name} is held: ${out.reason}`, { feature: def.name }); } catch { /* the finding is best effort; the hold is what matters */ }
        }
        return this.hold(def, dir, out.reason);
      }
      applied = (store.db.prepare("SELECT id FROM feature_migrations WHERE feature=? ORDER BY id").all(def.name) as { id: string }[]).map((r) => r.id);
    }
    const staged = { routes: [] as RouteSpec[], on: [] as [string, (e: never) => void | Promise<void>][], jobs: [] as [string, number, () => void | Promise<void>, JobOptions | undefined][], tiles: [] as OverviewTileDef[], providers: [] as Parameters<FeatureContext["auth"]["registerProvider"]>[0][], policy: null as Parameters<FeatureContext["auth"]["setStepUpPolicy"]>[0] | null, checks: [] as Parameters<FeatureContext["auth"]["addUnsafeMethodCheck"]>[0][], approver: null as Parameters<FeatureContext["auth"]["setApproverCheck"]>[0] | null };
    const ctx = this.context(def, values, staged);
    try {
      this.entries.set(def.name, { def, dir, state: "held", reason: "Registering.", api: undefined, migrations: applied, routes: 0 });
      await def.register(ctx as never);
      if (staged.tiles.length) this.tiles.set(def.name, staged.tiles);
      for (const r of staged.routes) this.mount(def, r);
      const entry = this.entries.get(def.name)!;
      entry.routes = staged.routes.length;
      for (const [t, h] of staged.on) this.o.bus.on(t, h as never);
      for (const [n, s, fn, opts] of staged.jobs) this.jobs.add(def.name, n, s, fn, opts);
      for (const p of staged.providers) this.o.auth.registerProvider(p);
      if (staged.policy) this.o.auth.setStepUpPolicy(staged.policy);
      for (const c of staged.checks) this.o.auth.unsafeChecks.push(c);
      if (staged.approver) this.o.auth.setApproverCheck(staged.approver);
      for (const k of def.ledgerKinds) this.kinds.set(k, { feature: def.name, security: !!def.securityKinds?.includes(k) });
      for (const k of def.securityKinds ?? []) SECURITY_KINDS.add(k);
      entry.api = def.api ? def.api(ctx as never) : undefined;
      entry.state = "active";
      entry.reason = null;
    } catch (err) {
      // What was staged is dropped, except the routes: they are mounted as far as they got and answer 503.
      const entry = this.entries.get(def.name)!;
      entry.state = "held";
      entry.reason = `Could not start: ${(err as Error).message.split("\n")[0]}`;
      if (staged.tiles.length) this.tiles.set(def.name, staged.tiles);
      for (const r of staged.routes) { try { this.mount(def, r); } catch { /* duplicate: the core or another feature owns it */ } }
      entry.routes = staged.routes.length;
      this.stub(def);
      this.o.log("error", { feature: def.name, err: (err as Error).message }, "A feature failed to start and is held.");
    }
    void folder;
    void cfg;
  }

  private mount(def: FeatureDef, r: RouteSpec): void {
    const name = def.name;
    const mutating = r.method !== "GET";
    const publicRoute = r.role === "public";
    const strict = this.o.cfg.featuresStrict;
    this.o.app.route({
      method: r.method,
      url: r.url,
      ...(publicRoute && !r.rawBody ? {} : { config: { ...(publicRoute ? {} : { role: r.role as Role }), ...(r.rawBody ? { rawBody: true } : {}) } }),
      ...(r.bodyLimit ? { bodyLimit: r.bodyLimit } : {}),
      schema: { ...r.schema, tags: [name], ...(publicRoute ? { security: [] } : {}) } as never,
      preValidation: async () => {
        if (this.entries.get(name)?.state !== "active") throw this.heldError(name);
      },
      handler: async (req: FastifyRequest, reply: FastifyReply) => {
        const st: ReqState = { recorded: 0, requestId: req.id };
        const out = await this.als.run(st, () => r.handler(req, reply));
        if (mutating && !r.noLedger && reply.statusCode < 300 && st.recorded === 0) {
          const msg = `${r.method} ${r.url} of feature ${name} changed state and appended no ledger entry.`;
          this.o.log("error", { feature: name, route: r.url }, msg);
          if (strict) throw new ServiceError(500, "feature_no_ledger", `Failed. ${msg}`);
        }
        return out;
      },
    });
  }

  private context(def: FeatureDef, values: Record<string, unknown>, staged: { routes: RouteSpec[]; on: [string, (e: never) => void | Promise<void>][]; jobs: [string, number, () => void | Promise<void>, JobOptions | undefined][]; tiles: OverviewTileDef[]; providers: unknown[]; policy: unknown; checks: unknown[]; approver: unknown }): FeatureContext {
    const { svc, store, bus, cfg, app } = this.o;
    const name = def.name;
    const declared = new Set(def.ledgerKinds);
    const self = this;
    // Platform mode: this whole instance serves one tenant, named by the host. Otherwise the credential's own tenant ("default").
    const tenantOf = (req: FastifyRequest): string => cfg.tenantId ?? req.principal?.tenant ?? "default";
    const lvl = (l: "info" | "warn" | "error") => (o: object, m: string) => this.o.log(l, { feature: name, ...o }, m);
    return {
      name,
      route(spec) {
        if (!spec.url.startsWith("/v1/")) throw new Error(`Route ${spec.url} must start with /v1/.`);
        checkResponseSchema(spec);
        if (spec.bodyLimit !== undefined && (!Number.isInteger(spec.bodyLimit) || spec.bodyLimit < 1)) throw new Error(`Route ${spec.url} has a body limit that is not a positive integer.`);
        if (spec.rawBody && !["POST", "PUT", "PATCH"].includes(spec.method)) throw new Error(`Route ${spec.url} takes a raw body but its method is ${spec.method}.`);
        if (spec.role !== "public" && !["viewer", "analyst", "approver", "admin", "sensor"].includes(spec.role)) throw new Error(`Route ${spec.url} has the role ${spec.role}.`);
        staged.routes.push(spec);
      },
      principal(req: FastifyRequest): Principal {
        if (!req.principal) throw new ServiceError(401, "unauthorized", "Not signed in.");
        return req.principal;
      },
      tenant: tenantOf,
      tenantId: cfg.tenantId ?? "default",
      store: { tx: (fn) => store.tx(fn), onCommit: (f) => store.onCommit(f), onRollback: (f) => store.onRollback(f), get inTx() { return store.inTx; } },
      db: guardedDb(this.o.db, name),
      record(who, kind, target, detail = {}) {
        if (!declared.has(kind) || !kind.startsWith(`${name}.`)) throw new Error(`Feature ${name} may only write the ledger kinds it declares with the prefix ${name}. (not ${kind}).`);
        if (!svc.ledger) throw new ServiceError(503, "not_ready", "Not ready. The audit ledger is not available.", 5);
        const st = self.als.getStore();
        const p = typeof who === "string" ? null : who;
        const entry = svc.ledger.append(p ? actorOf(p) : who as string, kind, target, { ...detail, tenant: p ? tenantOf({ principal: p } as FastifyRequest) : (cfg.tenantId ?? "default"), request_id: st?.requestId ?? null, person: p?.person ?? null, credential: p ? p.kind : "service" });
        if (st) st.recorded++;
        return entry;
      },
      bus: {
        emit: (type: string, data: unknown) => bus.emit(type, data),
        on: (type: string, h: (e: never) => void | Promise<void>) => { staged.on.push([type, h]); },
      } as FeatureContext["bus"],
      jobs: { every: (n, s, fn, opts) => { staged.jobs.push([n, s, fn, opts]); } },
      overview: {
        tile: (t) => {
          if (!TILE_ID.test(t.id)) throw new Error(`Overview tile id ${t.id} must be lowercase letters, digits and _.`);
          if (staged.tiles.some((x) => x.id === t.id)) throw new Error(`Overview tile ${t.id} is declared twice.`);
          if (!["viewer", "analyst", "approver", "admin"].includes(t.role)) throw new Error(`Overview tile ${t.id} has the role ${t.role}.`);
          if (!t.title || typeof t.read !== "function") throw new Error(`Overview tile ${t.id} needs a title and a read function.`);
          staged.tiles.push(t);
        },
      },
      facade: this.facade,
      features: { get: <T,>(n: string) => (this.entries.get(n)?.state === "active" ? (this.entries.get(n)!.api as T | undefined) : undefined) },
      cfg: Object.freeze(values) as never,
      coreConfig: Object.freeze({ ...cfg }),
      auth: {
        registerProvider: (p) => { staged.providers.push(p); },
        setStepUpPolicy: (p) => { staged.policy = p; },
        stepUp: (action, p, info) => this.o.auth.stepUp(action, p, info),
        addUnsafeMethodCheck: (f) => { staged.checks.push(f); },
        setApproverCheck: (f) => { staged.approver = f; },
      },
      log: { info: lvl("info"), warn: lvl("warn"), error: lvl("error") },
    } as FeatureContext;
    void app;
  }
}

/** Refuses a route without a response schema, or with the catch-all `{type:"object", additionalProperties:true}` (no `okObj`). */
export function checkResponseSchema(spec: RouteSpec): void {
  const res = spec.schema?.response;
  if (!res || typeof res !== "object" || Object.keys(res).length === 0) throw new Error(`Route ${spec.method} ${spec.url} has no response schema.`);
  for (const [code, s] of Object.entries(res)) {
    const sc = s as Record<string, unknown>;
    if (!sc || typeof sc !== "object") throw new Error(`Route ${spec.url}: response ${code} is not a schema.`);
    if (sc.type === "object" && !(sc.properties && Object.keys(sc.properties as object).length) && !sc.patternProperties) throw new Error(`Route ${spec.url}: response ${code} must list its properties (a bare object schema would let any field through).`);
    if (sc.type === "array" && !sc.items) throw new Error(`Route ${spec.url}: response ${code} is an array without items.`);
    if (!sc.type && !sc.oneOf && !sc.anyOf) throw new Error(`Route ${spec.url}: response ${code} has no type.`);
  }
  if (!spec.schema.summary) throw new Error(`Route ${spec.method} ${spec.url} needs a summary.`);
}

/** `MITHRIDATE_F_<NAME>_<KEY>`; camelCase keys become SNAKE_CASE. A bad value holds the feature, it never falls back silently. */
export function parseConfig(feature: string, schema: ConfigSchema, env: NodeJS.ProcessEnv = process.env): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [key, f] of Object.entries(schema)) {
    const envName = `MITHRIDATE_F_${feature.toUpperCase()}_${key.replace(/([a-z0-9])([A-Z])/g, "$1_$2").toUpperCase()}`;
    const raw = env[envName];
    if (raw === undefined || raw === "") { out[key] = f.default; continue; }
    if (f.type === "int") {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < (f.min ?? 0) || n > (f.max ?? Number.MAX_SAFE_INTEGER)) throw new Error(`${envName} must be an integer from ${f.min ?? 0} to ${f.max ?? Number.MAX_SAFE_INTEGER}.`);
      out[key] = n;
    } else if (f.type === "bool") {
      if (/^(1|true|yes|on)$/i.test(raw)) out[key] = true;
      else if (/^(0|false|no|off)$/i.test(raw)) out[key] = false;
      else throw new Error(`${envName} must be 1 or 0.`);
    } else if (f.type === "list") out[key] = raw.split(",").map((s) => s.trim()).filter(Boolean);
    else out[key] = raw;
  }
  return out;
}

export { MIGRATION_LEDGER_KIND, MIGRATIONS_DDL };
