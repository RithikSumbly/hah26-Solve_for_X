/**
 * The only module a feature imports from the core (plus the types it re-exports). A feature is a folder
 * `server/src/features/<name>/` with an `index.ts` whose default export is `defineFeature({...})`.
 * See notes/SEAM.md for the contract.
 */
import type { FastifyReply, FastifyRequest } from "fastify";
import type { Principal, Role } from "../auth.ts";
import type { Config } from "../config.ts";
import type { Store } from "../db.ts";
import type { LedgerEntry } from "../engine-adapter.ts";
import type { BusEvent } from "./bus.ts";
import type { ServiceFacade } from "./facade.ts";
import type { FeatureDb } from "./sql.ts";

export { ServiceError } from "../service.ts";
export type { Principal, Role, Store, LedgerEntry, BusEvent, ServiceFacade, FeatureDb, FastifyRequest, FastifyReply };

/** Events the core emits on the bus. Features add their own types (any string) with `ctx.bus.emit`. */
export interface CoreEvents {
  /** One per rule, ring and host per ingest request. `event_ids` holds at most 200; `count` is the true number. Read `rule_hits` for all of them. */
  "detection.hit": { rule_id: string; event_ids: string[]; count: number; host: string | null; ring: string; ts: string; source: "rule" | "correlation" | "hunt" };
  "ingest.rejected": { key_ref: string; reason: string; count: number };
  "events.ingested": { key_ref: string; count: number; max_seq: number; source: string };
  "response.completed": { response_id: string; status: "complete" | "failed"; rule_ids: string[] };
  "rule.ring_changed": { rule_id: string; from: string; to: string; actor: string; action: string };
  "rule.promoted": { rule_id: string; from: string; to: string; actor: string; approver: string | null };
}

/** What a feature may do with the store: run a synchronous transaction, and hook its commit and rollback. */
export type FeatureStore = Pick<Store, "tx" | "onCommit" | "onRollback" | "inTx">;

export type JsonSchema = Record<string, unknown>;

export interface RouteSpec {
  method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  /** Must start with /v1/. Fastify syntax for parameters (`/v1/x/:id`). */
  url: string;
  /** Minimum role; `"public"` for an unauthenticated route (rate limited per address). */
  role: Role | "public";
  /** Body limit in bytes for this route only (default: the core's `bodyLimit`). Must be a positive integer. */
  bodyLimit?: number;
  /** Opt in to `application/octet-stream` bodies: the handler gets `req.body` as a Buffer, read up to this route's body limit. Other routes refuse octet-stream. POST, PUT and PATCH only. */
  rawBody?: true;
  /** The reason this state-changing route writes no ledger entry of its own (for example a staged upload chunk that the import's own entries account for). Without it, a 2xx that appends no entry is an error. */
  noLedger?: string;
  schema: {
    summary: string;
    description?: string;
    params?: JsonSchema;
    querystring?: JsonSchema;
    body?: JsonSchema;
    headers?: JsonSchema;
    /** Required. Every status the route can return with a body must be described; a bare `{type:"object", additionalProperties:true}` is refused. */
    response: Record<number, JsonSchema>;
  };
  handler: (req: FastifyRequest, reply: FastifyReply) => unknown | Promise<unknown>;
}

/** A feature's own settings, read from `MITHRIDATE_F_<NAME>_<KEY>`. Parsed by this table; a bad value holds the feature. */
export type ConfigField =
  | { type: "int"; default: number; min?: number; max?: number }
  | { type: "string"; default: string | null }
  | { type: "bool"; default: boolean }
  | { type: "list"; default: string[] };
export type ConfigSchema = Record<string, ConfigField>;
export type ConfigValues<S extends ConfigSchema> = { [K in keyof S]: S[K] extends { type: "int" } ? number : S[K] extends { type: "bool" } ? boolean : S[K] extends { type: "list" } ? string[] : string | null };

export interface JobOptions {
  /** Runs one at a time across the process (and the lease keeps two processes from double-running). */
  heavy?: boolean;
  /** Milliseconds before the run is recorded as timed out. Default 30,000. */
  timeoutMs?: number;
}

export type StepUpResult = { ok: true; evidence?: Record<string, unknown> } | { ok: false; status: number; code: string; message: string };
export type StepUpPolicy = (action: StepUpAction, p: Principal, info: { ruleId: string; req: FastifyRequest }) => StepUpResult | Promise<StepUpResult>;
export type StepUpAction = "approval.issue" | "rule.enforce" | "rule.restore" | "correlation.approve" | "correlation.activate" | "library.severity" | "automation.contain" | "automation.release" | "automation.resume";

/** A way to turn a request into a Principal besides the bearer key. Return null when the request is not yours to judge. */
export interface AuthProvider {
  name: string;
  authenticate(req: FastifyRequest): Promise<{ ok: true; principal: Principal } | { ok: false; status: number; code: string; message: string } | null>;
}

/** What a tile reads: one figure for the Overview page. `href` is a console route (for example `#/alerts?urgency=critical`). */
export interface OverviewTileValue {
  value: number | string | null;
  unit?: string;
  detail: string;
  href: string;
  state: "ok" | "attention" | "unavailable";
}
/** A tile a feature puts on the Overview page. `id` is lowercase letters, digits and `_`; it is served as `<feature>.<id>`. `role` is the lowest role that sees it. `read` may be async; it has a short time limit. */
export interface OverviewTileDef {
  id: string;
  title: string;
  role: Role;
  read(tenant: string): OverviewTileValue | Promise<OverviewTileValue>;
}

export interface FeatureContext<C = Record<string, never>> {
  readonly name: string;
  /** Registers a route. Staged until `register` returns; if it throws, the feature is held and its routes answer 503. */
  route(spec: RouteSpec): void;
  principal(req: FastifyRequest): Principal;
  /** The tenant of the request. "default" until the tenants feature. Every feature query goes through it. */
  tenant(req: FastifyRequest): string;
  /** The tenant this instance serves: the platform host's tenant id, otherwise "default". Jobs and cursors that run outside a request use this, so they write the rows the routes read. */
  readonly tenantId: string;
  /** Transactions only: the handle on the database is not exposed (use `ctx.db`). */
  readonly store: FeatureStore;
  /** Read anything (not key secrets); write only tables named `<feature>_*`; no schema changes; no manual transactions. */
  readonly db: FeatureDb;
  /**
   * Appends a ledger entry in the caller's transaction. The kind must be declared in `ledgerKinds` and start with `<name>.`.
   * Adds tenant, request_id, person, credential. Pass the Principal for a person's action, or an actor string for the feature itself.
   */
  record(who: Principal | string, kind: string, target: string | null, detail?: Record<string, unknown>): LedgerEntry;
  readonly bus: {
    emit<K extends keyof CoreEvents>(type: K, data: CoreEvents[K]): void;
    emit(type: string, data: unknown): void;
    on<K extends keyof CoreEvents>(type: K, h: (e: BusEvent<CoreEvents[K]>) => void | Promise<void>): void;
    on(type: string, h: (e: BusEvent) => void | Promise<void>): void;
  };
  /** Declares an Overview tile (during `register`). Served by GET /v1/overview/tiles to callers whose role is at least `role`. */
  readonly overview: { tile(def: OverviewTileDef): void };
  readonly jobs: { every(name: string, seconds: number, fn: () => void | Promise<void>, opts?: JobOptions): void };
  readonly facade: ServiceFacade;
  readonly features: { get<T = unknown>(name: string): T | undefined };
  /** This feature's settings (`config` in defineFeature). */
  readonly cfg: Readonly<C>;
  /** The core configuration, read-only. */
  readonly coreConfig: Readonly<Config>;
  readonly auth: {
    registerProvider(p: AuthProvider): void;
    setStepUpPolicy(p: StepUpPolicy): void;
    /**
     * Asks the identity policy for a bound, single-use step-up token for `action` on the rule `info.ruleId`: the same check the core
     * makes for approvals (the `x-stepup` header of `info.req`, bound to the session, the person, the action and the rule's text hash,
     * spent once). Refused as `{ok:false,status,code,message}`; throw it as a ServiceError. With no identity feature and no people the
     * answer is ok (a fresh service), and once people exist a missing policy is a refusal, as for the core.
     */
    stepUp(action: StepUpAction, p: Principal, info: { ruleId: string; req: FastifyRequest }): Promise<StepUpResult>;
    /** Called in preValidation for every POST, PUT, PATCH and DELETE (the CSRF hook point). Throw a ServiceError to refuse. */
    addUnsafeMethodCheck(f: (req: FastifyRequest) => void | Promise<void>): void;
    /** Whether the credential that issued an approval (a reference this feature minted) is still good when the approval is presented. */
    setApproverCheck(f: (approverRef: string, approverPerson: string | null) => { ok: true } | { ok: false; message: string } | null): void;
  };
  readonly log: { info(o: object, m: string): void; warn(o: object, m: string): void; error(o: object, m: string): void };
}

export interface FeatureDef<S extends ConfigSchema = ConfigSchema> {
  name: string;
  version: string;
  /** Names of features that must be active first. A missing or held dependency holds this feature. */
  requires: string[];
  /** Every ledger kind the feature writes, each prefixed `<name>.`. */
  ledgerKinds: string[];
  /** Subset of `ledgerKinds` checkpointed and exported at once. */
  securityKinds?: string[];
  /** Folder (relative to the feature) holding `NNN_name.sql`. Omit when the feature has no tables. */
  migrations?: string;
  config?: S;
  /** URL prefixes that answer 503 `feature_held` while the feature is held before it could register. Default `/v1/<name>`. */
  routePrefixes?: string[];
  register(ctx: FeatureContext<ConfigValues<S>>): void | Promise<void>;
  /** The typed API other features read with `ctx.features.get(name)`. Called once, after `register`. */
  api?(ctx: FeatureContext<ConfigValues<S>>): unknown;
}

export function defineFeature<S extends ConfigSchema = Record<string, never>>(d: FeatureDef<S>): FeatureDef<S> {
  return d;
}
