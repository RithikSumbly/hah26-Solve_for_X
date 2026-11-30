/**
 * Thin adapter over the Mithridate engine (CONTRACT.md section 4), and the trust boundary to it.
 * The service never reimplements engine logic. Types here are the minimal shapes the service reads;
 * every value that crosses from the engine (or a worker running it) is checked by the validators
 * below and fails closed: a malformed novelty is never read as "self", unknown event types are
 * never streamed, a malformed certificate never verifies.
 */
import { pathToFileURL } from "node:url";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface ProcEvent {
  id: string;
  UtcTime: string;
  Computer?: string;
  ProcessGuid?: string;
  ProcessId?: number;
  Image: string;
  OriginalFileName?: string;
  Product?: string;
  Company?: string;
  Description?: string;
  FileVersion?: string;
  CommandLine: string;
  CurrentDirectory?: string;
  User?: string;
  IntegrityLevel?: string;
  Hashes?: string;
  LogonId?: string;
  ParentProcessGuid?: string;
  ParentProcessId?: number;
  ParentImage?: string;
  ParentCommandLine?: string;
  ParentUser?: string;
  _source: string;
  _label: "benign" | "attack" | "unknown";
  _technique?: string | null;
  _split?: "train" | "holdout";
}

export interface Novelty {
  score: number;
  threshold?: number;
  novel: boolean;
  reasons: string[];
}
export interface InjectionFinding { eventId?: string; field: string; excerpt: string; pattern: string; [k: string]: unknown }
export interface SigmaRule { id: string; title: string; [k: string]: unknown }
export interface CompiledRule { id: string; title: string; rule: SigmaRule; test(e: ProcEvent): boolean }
export interface CertificateRuleBody { id?: string; title?: string; sha256: string; yaml?: string; [k: string]: unknown }
export interface Certificate { body: { rule: CertificateRuleBody; [k: string]: unknown }; bodySha256: string; publicKey: string; keyId?: string; signature: string; alg?: string; [k: string]: unknown }
export interface LedgerEntry { seq: number; time: string; kind: string; data: unknown; prevHash: string; hash: string }
export interface Baseline { [k: string]: unknown }

export type ImmuneEvent = { type: string; t: number; [k: string]: unknown };

export interface Ruleset { rules: CompiledRule[]; issues: unknown[]; total: number; [k: string]: unknown }
/** Opaque to the service except for the fields it reads. Built only by engine.createContext. */
export interface ImmuneContext { seed: number; baseline: Baseline; ruleset: Ruleset; signingKey?: string | null; [k: string]: unknown }
export type SigningKey = string; // 64-hex Ed25519 secret key

export interface ContextInputs {
  seed?: number;
  benignTrain: readonly ProcEvent[];
  benignHoldout: readonly ProcEvent[];
  rules: { path: string; text: string }[];
  signingKey?: string | null;
  [k: string]: unknown;
}

/** The engine's signed approval token (engine/src/cert/rings.ts). Extra fields are covered by the signature. */
export interface ApprovalToken {
  approver: string;
  ticket: string;
  ruleId: string;
  ruleSha256: string;
  ring: "enforce";
  issuedAt: string;
  expiresAt: string;
  signature: string;
  approverKey: string;
  [k: string]: unknown;
}
export interface RingStateLike { ruleId: string; ring: string; current: { sha256: string; yaml: string; certificateSha256: string | null }; versions: unknown[]; paused: boolean; pinned: string | null; history: unknown[] }

export interface Engine {
  parseSigma(yaml: string): SigmaRule;
  compile(rule: SigmaRule): (e: ProcEvent) => boolean;
  noveltyScore(b: Baseline, e: ProcEvent): Novelty;
  knownBy(rules: readonly CompiledRule[], e: ProcEvent): string[];
  respond(incident: readonly ProcEvent[], ctx: ImmuneContext): AsyncGenerator<ImmuneEvent, unknown>;
  createContext(inp: ContextInputs): ImmuneContext;
  publicKeyFor(secretKey: string): string;
  verifyCertificate(c: Certificate, pub: string): boolean;
  appendLedger(log: LedgerEntry[], entry: { kind: string; data: unknown; time?: string }): LedgerEntry;
  verifyLedger(log: readonly LedgerEntry[]): boolean;
  scanInjection(e: ProcEvent): InjectionFinding[];
  toADS(ruleYaml: string, cert: Certificate): string;
  issueApproval(secretKey: string, t: Record<string, unknown>): ApprovalToken;
  checkApproval(tok: ApprovalToken | undefined, s: RingStateLike, now: Date, trustedApprovers: readonly string[]): string | null;
  verifyCertificateDetailed?(c: Certificate, pub: string): { ok: boolean; reason: string };
  /** Signs a certificate body (re-certification of a rule certified under the legacy key, security pass 5, F7). */
  signCertificate?(body: Certificate["body"], secretKey: string): Certificate;
  keyId?(publicKey: string): string;
  /** Engine 0.4.1: the one program identity the engine groups seeds by (security pass 3, P3-11). */
  programIdentity?(e: { OriginalFileName?: unknown; Image?: unknown }): string;
  /** The engine's relatedness: is `variant` still the incident event `source`'s attack (same binary, defining tokens kept)? Used to classify shadow hits (P4-5). */
  /** The engine's base-rate projection (engine/src/baserate.ts): the 95% upper bound on false alerts per day from a holdout result. */
  projectBaseRate?(hits: number, events: number, eventsPerDay: number): { eventsPerDay: number; falseAlertsPerDayUpper: number | null; upper95: number | null; upper95Method: string };
  relatedness?(source: ProcEvent, variant: ProcEvent): { related: boolean; reason: string };
}

export interface EngineLoad { engine: Engine | null; reason: string | null }

const REQUIRED: (keyof Engine)[] = [
  "parseSigma", "compile", "noveltyScore", "knownBy", "respond", "createContext", "publicKeyFor",
  "verifyCertificate", "appendLedger", "verifyLedger", "scanInjection", "toADS", "issueApproval", "checkApproval",
];

export function defaultEngineEntry(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  return process.env.MITHRIDATE_ENGINE_ENTRY ?? path.resolve(here, "..", "..", "engine", "src", "index.ts");
}

export async function loadEngine(entry?: string): Promise<EngineLoad> {
  const target = entry ?? defaultEngineEntry();
  try {
    const mod = (await import(pathToFileURL(target).href)) as Record<string, unknown>;
    const missing = REQUIRED.filter((k) => typeof mod[k] !== "function");
    if (missing.length) return { engine: null, reason: `Engine is missing exports: ${missing.join(", ")}.` };
    return { engine: mod as unknown as Engine, reason: null };
  } catch (err) {
    return { engine: null, reason: `Engine not loaded: ${(err as Error).message.split("\n")[0]}` };
  }
}

/**
 * Strips directory parts of absolute paths (user names, folder names, spaces included) from a reason
 * before it is shown to a caller; the file name stays so the reason still says what is missing.
 * The full reason goes to the server log and to admin keys only.
 */
export function publicReason(reason: string | null | undefined): string {
  if (!reason) return "Unknown reason.";
  return reason
    .replace(/file:\/\/\S+?([^\\/\s'"]+)(?=['"\s]|$)/g, "<path>/$1")
    .replace(/(?:[A-Za-z]:)?[\\/](?:[^\\/'"\n]*[\\/])+/g, "<path>/");
}

// ---- validators (fail closed) -------------------------------------------------------------------------------

const isObj = (x: unknown): x is Record<string, unknown> => typeof x === "object" && x !== null && !Array.isArray(x);
const HEX64 = /^[0-9a-f]{64}$/;
const cap = (s: string, n: number) => (s.length > n ? s.slice(0, n) : s);

export function asNovelty(x: unknown): Novelty | null {
  if (!isObj(x)) return null;
  if (typeof x.score !== "number" || !Number.isFinite(x.score)) return null;
  if (typeof x.novel !== "boolean") return null;
  if (!Array.isArray(x.reasons) || x.reasons.length > 64 || !x.reasons.every((r) => typeof r === "string")) return null;
  const out: Novelty = { score: x.score, novel: x.novel, reasons: (x.reasons as string[]).map((r) => cap(r, 500)) };
  if (typeof x.threshold === "number" && Number.isFinite(x.threshold)) out.threshold = x.threshold;
  return out;
}

export function asIdList(x: unknown, maxItems = 5000, maxLen = 200): string[] | null {
  if (!Array.isArray(x) || x.length > maxItems) return null;
  if (!x.every((v) => typeof v === "string" && v.length > 0 && v.length <= maxLen)) return null;
  return x as string[];
}

export function asFindings(x: unknown): InjectionFinding[] | null {
  if (!Array.isArray(x) || x.length > 500) return null;
  const out: InjectionFinding[] = [];
  for (const f of x) {
    if (!isObj(f) || typeof f.field !== "string" || typeof f.pattern !== "string") return null;
    const v: InjectionFinding = {
      field: cap(f.field, 64),
      pattern: cap(f.pattern, 64),
      excerpt: typeof f.excerpt === "string" ? cap(f.excerpt, 300) : "",
    };
    if (typeof f.eventId === "string") v.eventId = cap(f.eventId, 64);
    if (typeof f.kind === "string") v.kind = cap(f.kind, 32);
    if (typeof f.description === "string") v.description = cap(f.description, 200);
    out.push(v);
  }
  return out;
}

/** ImmuneEvent types the service stores and streams (CONTRACT section 4 plus the engine's documented extensions). */
export const IMMUNE_EVENT_TYPES = new Set([
  "detected", "injection_found", "antigen", "candidate_born", "candidate_destroyed", "dose_round", "generation",
  "winner", "experiment", "certificate", "gate", "ring", "bound", "trace", "memory_recall", "memory_matured",
]);
const MAX_EVENT_BYTES = 2_000_000;

export function asImmuneEvent(x: unknown): { ev: ImmuneEvent; json: string } | { error: string } {
  if (!isObj(x)) return { error: "not an object" };
  if (typeof x.type !== "string" || !IMMUNE_EVENT_TYPES.has(x.type)) return { error: `unknown type ${typeof x.type === "string" ? cap(x.type, 40) : typeof x.type}` };
  if (typeof x.t !== "number" || !Number.isFinite(x.t)) return { error: "missing t" };
  let json: string;
  try {
    json = JSON.stringify(x);
  } catch {
    return { error: "not serialisable" };
  }
  if (json.length > MAX_EVENT_BYTES) return { error: `${json.length} bytes, over the ${MAX_EVENT_BYTES} limit` };
  return { ev: x as ImmuneEvent, json };
}

export function asCertificate(x: unknown): Certificate | null {
  if (!isObj(x) || !isObj(x.body) || !isObj(x.body.rule)) return null;
  const rule = x.body.rule;
  if (typeof rule.sha256 !== "string" || !HEX64.test(rule.sha256)) return null;
  if (rule.yaml !== undefined && typeof rule.yaml !== "string") return null;
  if (typeof x.bodySha256 !== "string" || !HEX64.test(x.bodySha256)) return null;
  if (typeof x.publicKey !== "string" || !HEX64.test(x.publicKey.toLowerCase())) return null;
  if (typeof x.signature !== "string" || !/^[0-9a-f]{128}$/i.test(x.signature)) return null;
  return x as unknown as Certificate;
}
