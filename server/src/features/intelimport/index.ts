/**
 * Intel import: a rule bred from a threat report (engine `intel`) enters shadow here, and only here, after its certificate is
 * checked. The feature reads engine/out/intel/<run>/ read-only (list and detail routes for the console's Intel page) and
 * imports one bred rule at a time.
 *
 * What it checks, in this order, and refuses on the first failure (fail closed):
 *   1. the certificate is signed (a rule the gate rejected has an unsigned stub, never a body);
 *   2. its key is one this deployment trusts (the trusted keys file of the core, or MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS);
 *   3. the Ed25519 signature covers the canonical body, and the body's own hashes agree;
 *   4. the certificate is bound to this rule text (sha256 and the yaml inside the certificate);
 *   5. the gate's verdict in the body is `shadow` (a `reject` or `known` verdict is refused);
 *   6. it names a report it was seeded from, which becomes the provenance "synthetic seed from <report url>".
 * The rule is then handed to the core through the facade (`importCertifiedRule`), which verifies again with the deployment's
 * own key ring and puts it in shadow, never higher. See the BUILD_LOG entry for the facade method this needs.
 *
 * POST /v1/intel/run runs the engine's intel command on uploaded report text as a seam job (array arguments, a timeout, one job at
 * a time). Measured on the saved text of one CISA advisory: 7 s wall for 23 behaviours and 4 bred rules; it is not a heavy job.
 * Its output goes to a service-owned folder (beside the database), never into engine/out, and signs with the engine's lab key,
 * so its certificates import only where that key is trusted (see checkCertificate).
 */
import { createHash, createPublicKey, verify } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";
import { ServiceError, defineFeature, type FeatureContext, type Principal } from "../runtime.ts";
import { JobError, admit, runJob } from "./run.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const ENGINE = path.join(ROOT, "engine");
const INTEL_DIR = path.join(ENGINE, "out", "intel");
const SPKI = Buffer.from("302a300506032b6570032100", "hex");
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const RUN_ID = /^[a-z0-9][a-z0-9._-]{0,63}$/i;
const RULE_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HEX64 = /^[0-9a-f]{64}$/i;

/** The engine's canonical JSON (engine/src/util/hash.ts): sorted keys, undefined dropped, finite numbers only. */
function canon(v: unknown): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean": return v ? "true" : "false";
    case "number": if (!Number.isFinite(v)) throw new Error("non-finite number"); return JSON.stringify(v);
    case "string": return JSON.stringify(v);
    case "object": {
      if (Array.isArray(v)) return "[" + v.map((x) => { if (x === undefined) throw new Error("undefined in array"); return canon(x); }).join(",") + "]";
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new Error("unsupported object");
      const o = v as Record<string, unknown>;
      return "{" + Object.keys(o).filter((k) => o[k] !== undefined).sort().map((k) => JSON.stringify(k) + ":" + canon(o[k])).join(",") + "}";
    }
    default: throw new Error("unsupported type");
  }
}

interface Cert { body: { rule: { sha256: string; yaml: string; title?: string }; gate?: { verdict?: string }; incident?: { source?: string } } & Record<string, unknown>; bodySha256: string; alg: string; publicKey: string; keyId?: string; signature: string }

type Refusal = { code: string; message: string };

/** The reason a certificate is not good enough to import, or the facts the import records. */
export function checkCertificate(raw: unknown, yaml: string, trusted: string[]): { ok: false; refusal: Refusal } | { ok: true; cert: Cert; verdict: string; reportUrl: string; ruleSha: string } {
  const no = (code: string, message: string) => ({ ok: false as const, refusal: { code, message: `Not imported. ${message}` } });
  const c = raw as Partial<Cert> & { unsigned?: boolean; note?: string } | null;
  if (!c || typeof c !== "object" || c.unsigned || !c.body || typeof c.signature !== "string") return no("unverified", `This is not a signed certificate${c && typeof c === "object" && c.note ? ` (${String(c.note).slice(0, 120)})` : ""}. The engine writes an unsigned stub for a rule its gate rejected; such a rule is never imported.`);
  const cert = c as Cert;
  const pub = String(cert.publicKey ?? "").toLowerCase();
  if (cert.alg !== "Ed25519" || !HEX64.test(pub) || !HEX64.test(String(cert.signature).slice(0, 64)) || String(cert.signature).length !== 128) return no("certificate_invalid", "The certificate is malformed (algorithm, key or signature).");
  if (!trusted.includes(pub)) return no("untrusted_key", `The certificate is signed by a key this deployment does not trust (key ${pub.slice(0, 16)}). An admin adds its public key to the trusted keys file or to MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS.`);
  let canonical: string;
  try { canonical = canon(cert.body); } catch (e) { return no("certificate_invalid", `The certificate body cannot be read: ${(e as Error).message}.`); }
  if (sha256(canonical) !== cert.bodySha256) return no("certificate_invalid", "The certificate body does not match its hash: it was changed after signing.");
  let sigOk = false;
  try { sigOk = verify(null, Buffer.from(canonical, "utf8"), createPublicKey({ key: Buffer.concat([SPKI, Buffer.from(pub, "hex")]), format: "der", type: "spki" }), Buffer.from(cert.signature, "hex")); } catch { sigOk = false; }
  if (!sigOk) return no("certificate_invalid", "The certificate's signature does not verify.");
  const ruleSha = sha256(yaml);
  if (cert.body.rule?.sha256 !== ruleSha || cert.body.rule?.yaml !== yaml) return no("not_bound", "The certificate is not bound to this rule: the rule text differs from the text it signs.");
  const verdict = String(cert.body.gate?.verdict ?? "");
  if (verdict !== "shadow") return no("verdict_not_shadow", `The gate's verdict is ${JSON.stringify(verdict || "missing")}; only a rule released to shadow is imported.`);
  const m = String(cert.body.incident?.source ?? "").match(/^synthetic:intel:(https?:\/\/\S{1,500})$/);
  if (!m) return no("no_provenance", "The certificate names no threat report it was seeded from, so there is no provenance to record.");
  return { ok: true, cert, verdict, reportUrl: m[1]!, ruleSha };
}

function readJson(file: string): unknown {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}
/** Where uploaded runs are written: beside the database, or the temp folder for an in-memory one. */
const RUNS_NAME = "intel-runs";

interface Tdo { id: string; title: string; exe: string; techniques: string[]; priority: string; source?: { url?: string }; coverage?: { class: string; events: number; eventsCaught: number; coveringRules?: { ruleId?: string; title?: string }[] }; robustness?: { recallCovering: number | null; tested: number }; bred?: { ruleId: string | null; group: number; verdict: string; reasons: string[]; certificateSigned: boolean; realBenignHoldout?: { events: number; hits: number; upper95: number } | null }[] }

type FacadeImport = { importCertifiedRule?: (cert: unknown, yaml: string, p: Principal, provenance: string, requestId: string) => { rule_id: string; created: boolean } };

/** What a finished run reports. */
export interface IntelRunResult { id: string; report_url: string; tdos: number; covered: number; brittle: number; gaps: number; rules_bred: number }
/** The typed API other features read with `ctx.features.get("intelimport")`. */
export interface IntelImportApi {
  /**
   * Starts a run exactly as POST /v1/intel/run does: the same role (analyst or above), the same body checks, the same refusals,
   * the same job queue and the same ledger entry. Everything that can be refused before the job starts throws a ServiceError
   * at once (a 400 body, a 403 role, a 409 `run_exists`, a 429 `busy`). `done` settles when the engine step ends: a result, or
   * a ServiceError for what only the job can tell (`intel_timeout`, `intel_unavailable`, `intel_failed`).
   */
  run(principal: Principal, body: unknown): { id: string; done: Promise<IntelRunResult> };
}

type IntelCtx = FeatureContext<{ trustedKeys: string[]; runTimeoutMs: number }>;
const runsRootOf = (ctx: IntelCtx) => ctx.coreConfig.dbPath === ":memory:" ? path.join(os.tmpdir(), `mithridate-${RUNS_NAME}-${process.pid}`) : path.join(path.dirname(ctx.coreConfig.dbPath), RUNS_NAME);
const RUN_ID_NEW = /^[a-z0-9][a-z0-9._-]{1,63}$/;
const RUN_URL = /^https?:\/\/\S{4,500}$/;

/** The one implementation of the intel run: the route and the typed API both call it. */
function makeRunner(ctx: IntelCtx) {
  const runsRoot = runsRootOf(ctx);
  const roots = [INTEL_DIR, runsRoot];
  const bad = (m: string) => new ServiceError(400, "rejected", `Rejected. ${m}.`);
  const check = (raw: unknown): { text: string; url: string; id: string } => {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw bad("body must be object");
    const o = raw as Record<string, unknown>;
    for (const k of ["text", "url", "id"]) if (typeof o[k] !== "string") throw bad(`body must have required property '${k}'`);
    for (const k of Object.keys(o)) if (!["text", "url", "id"].includes(k)) throw bad("body must NOT have additional properties");
    const { text, url, id } = o as { text: string; url: string; id: string };
    if (text.length < 200) throw bad("body/text must NOT have fewer than 200 characters");
    if (text.length > 2_000_000) throw bad("body/text must NOT have more than 2000000 characters");
    if (!RUN_URL.test(url)) throw bad('body/url must match pattern "^https?://\\S{4,500}$"');
    if (!RUN_ID_NEW.test(id)) throw bad('body/id must match pattern "^[a-z0-9][a-z0-9._-]{1,63}$"');
    return { text, url, id };
  };
  return {
    start(p: Principal, raw: unknown): { id: string; done: Promise<IntelRunResult> } {
      if (p.role !== "analyst" && p.role !== "approver" && p.role !== "admin") throw new ServiceError(403, "forbidden", `Not allowed. This needs analyst, the key is ${p.role}.`);
      const b = check(raw);
      if (roots.some((r) => fs.existsSync(path.join(r, b.id)))) throw new ServiceError(409, "run_exists", `Not run. A run called ${b.id} exists. Choose another id.`);
      const actor = p.person ?? p.ref;
      const busy = admit(actor, ctx.tenantId);
      if (busy) throw new ServiceError(429, "busy", `Not run. ${busy.message[0]!.toUpperCase()}${busy.message.slice(1)}. Try again in a little while.`, 30);
      // The id is claimed before the long job, by creating its folder (no `recursive`: a second creator gets EEXIST), so two requests
      // with one id cannot both run and cannot overwrite each other's certificates and rules.
      const dest = path.join(runsRoot, b.id);
      fs.mkdirSync(runsRoot, { recursive: true });
      try { fs.mkdirSync(dest); } catch (e) {
        if ((e as NodeJS.ErrnoException).code === "EEXIST") throw new ServiceError(409, "run_exists", `Not run. A run called ${b.id} exists or is being made. Choose another id.`);
        throw e;
      }
      const work = fs.mkdtempSync(path.join(os.tmpdir(), "mith-intel-"));
      const finish = async (): Promise<IntelRunResult> => {
        let done = false;
        try {
          const file = path.join(work, `${b.id}.txt`);
          fs.writeFileSync(file, b.text);
          const out = path.join(work, "out");
          const r = await runJob("node", ["src/cli/main.ts", "intel", "--report", file, "--out", out, "--url", b.url, "--id", b.id, "--no-model"], { cwd: ENGINE, timeoutMs: ctx.cfg.runTimeoutMs, actor, tenant: ctx.tenantId })
            .catch((e) => { if (e instanceof JobError && e.kind === "busy") throw new ServiceError(429, "busy", `Not run. ${e.message[0]!.toUpperCase()}${e.message.slice(1)}. Try again in a little while.`, 30); if (e instanceof JobError) throw new ServiceError(e.kind === "timeout" ? 504 : 503, e.kind === "timeout" ? "intel_timeout" : "intel_unavailable", `Not run. ${e.message}. An operator checks the engine install.`); throw e; });
          if (r.code !== 0 || !fs.existsSync(path.join(out, "tdo.json"))) throw new ServiceError(502, "intel_failed", `Not run. The engine's intel command exited ${r.code}: ${r.stderr.trim().split("\n").pop()?.slice(0, 200) ?? ""}.`);
          fs.cpSync(out, dest, { recursive: true });
          done = true;
        } finally {
          fs.rmSync(work, { recursive: true, force: true });
          if (!done) fs.rmSync(dest, { recursive: true, force: true });
        }
        const d = readJson(path.join(dest, "tdo.json")) as { summary?: Record<string, number> };
        const s = d.summary ?? {};
        ctx.store.tx(() => { ctx.record(p, "intelimport.run", b.id, { report_url: b.url, text_sha256: sha256(b.text), tdos: s["tdos"] ?? 0, rules_bred: s["rulesBred"] ?? 0 }); });
        return { id: b.id, report_url: b.url, tdos: s["tdos"] ?? 0, covered: s["covered"] ?? 0, brittle: s["brittle"] ?? 0, gaps: s["gaps"] ?? 0, rules_bred: s["rulesBred"] ?? 0 };
      };
      return { id: b.id, done: finish() };
    },
  };
}

export default defineFeature({
  name: "intelimport",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["intelimport.imported", "intelimport.run"],
  securityKinds: ["intelimport.imported"],
  config: { trustedKeys: { type: "list", default: [] }, runTimeoutMs: { type: "int", default: 300_000, min: 1000, max: 900_000 } },
  routePrefixes: ["/v1/intel"],
  register(ctx) {
    const trustedKeys = (): string[] => {
      const out = new Set(ctx.cfg.trustedKeys.map((k) => k.toLowerCase()).filter((k) => HEX64.test(k)));
      const f = ctx.coreConfig.trustedKeysFile;
      if (f) {
        try {
          const now = Date.now();
          for (const k of readJson(f) as { publicKey?: string; notBefore?: string; notAfter?: string; purpose?: string }[]) {
            if (typeof k.publicKey !== "string" || !HEX64.test(k.publicKey)) continue;
            if (k.purpose && k.purpose !== "certificate") continue;
            if ((k.notBefore && Date.parse(k.notBefore) > now) || (k.notAfter && Date.parse(k.notAfter) <= now)) continue;
            out.add(k.publicKey.toLowerCase());
          }
        } catch { /* an unreadable trusted keys file adds no key: fail closed */ }
      }
      return [...out];
    };
    const runsRoot = runsRootOf(ctx);
    const roots = [INTEL_DIR, runsRoot];
    const runner = makeRunner(ctx);
    const safeRun = (id: string): string => {
      for (const r of roots) if (RUN_ID.test(id) && fs.existsSync(path.join(r, id, "tdo.json"))) return path.join(r, id);
      throw new ServiceError(404, "not_found", "No such intel run.");
    };
    const ruleIdOf = (yaml: string) => "mth-" + sha256(yaml).slice(0, 12);
    const exists = (id: string) => !!ctx.db.prepare("SELECT 1 x FROM rules WHERE id=?").get(id);

    ctx.route({
      method: "GET", url: "/v1/intel/runs", role: "viewer",
      schema: {
        summary: "Threat-report runs the engine has written (engine/out/intel)",
        response: { 200: { type: "object", additionalProperties: false, required: ["runs"], properties: { runs: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "report_url", "generated_at", "tdos", "covered", "brittle", "gaps", "rules_bred", "shadow", "reject"], properties: { id: { type: "string" }, report_url: { type: ["string", "null"] }, generated_at: { type: ["string", "null"] }, tdos: { type: "integer" }, covered: { type: "integer" }, brittle: { type: "integer" }, gaps: { type: "integer" }, rules_bred: { type: "integer" }, shadow: { type: "integer" }, reject: { type: "integer" } } } } } } },
      },
      handler() {
        const runs: Record<string, unknown>[] = [];
        const names: { id: string; dir: string }[] = [];
        for (const r of roots) { try { for (const n of fs.readdirSync(r).filter((x) => RUN_ID.test(x)).sort()) names.push({ id: n, dir: path.join(r, n) }); } catch { /* no such folder yet */ } }
        for (const { id, dir } of names) {
          try {
            const d = readJson(path.join(dir, "tdo.json")) as { generatedAt?: string; report?: { url?: string }; summary?: Record<string, any> };
            const s = d.summary ?? {};
            runs.push({ id, report_url: d.report?.url ?? null, generated_at: d.generatedAt ?? null, tdos: s.tdos ?? 0, covered: s.covered ?? 0, brittle: s.brittle ?? 0, gaps: s.gaps ?? 0, rules_bred: s.rulesBred ?? 0, shadow: s.verdicts?.shadow ?? 0, reject: s.verdicts?.reject ?? 0 });
          } catch { /* a run folder without a readable tdo.json is not listed */ }
        }
        return { runs };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/intel/runs/:id", role: "viewer",
      schema: {
        summary: "One run's opportunities: each behaviour in the report as covered, brittle or a gap, with the rule bred for it",
        description: "Read from engine/out/intel/<id>/tdo.json. `covered`: existing rules catch every synthetic event of the behaviour. `brittle`: they catch some. `gap`: they catch none. A bred rule is importable when its gate verdict is shadow and its certificate is signed; `imported` says whether the service already holds it. The events are synthetic, simulated from the report, not telemetry.",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", maxLength: 64 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["id", "report_url", "generated_at", "summary", "opportunities"],
            properties: {
              id: { type: "string" }, report_url: { type: ["string", "null"] }, generated_at: { type: ["string", "null"] },
              summary: { type: "object", additionalProperties: false, required: ["observables", "tdos", "covered", "brittle", "gaps", "rules_bred"], properties: { observables: { type: "integer" }, tdos: { type: "integer" }, covered: { type: "integer" }, brittle: { type: "integer" }, gaps: { type: "integer" }, rules_bred: { type: "integer" } } },
              opportunities: {
                type: "array",
                items: {
                  type: "object", additionalProperties: false, required: ["id", "title", "exe", "techniques", "priority", "class", "events", "events_caught", "covered_by", "bred"],
                  properties: {
                    id: { type: "string" }, title: { type: "string" }, exe: { type: "string" }, techniques: { type: "array", items: { type: "string" } }, priority: { type: "string" },
                    class: { type: "string", enum: ["covered", "brittle", "gap"] }, events: { type: "integer" }, events_caught: { type: "integer" },
                    covered_by: { type: "array", items: { type: "object", additionalProperties: false, required: ["rule_id", "title"], properties: { rule_id: { type: "string" }, title: { type: "string" } } } },
                    bred: {
                      type: "array",
                      items: {
                        type: "object", additionalProperties: false, required: ["rule_id", "verdict", "reasons", "signed", "importable", "imported", "service_rule_id", "holdout_events", "holdout_hits"],
                        properties: {
                          rule_id: { type: ["string", "null"] }, verdict: { type: "string" }, reasons: { type: "array", items: { type: "string" } }, signed: { type: "boolean" },
                          importable: { type: "boolean" }, imported: { type: "boolean" }, service_rule_id: { type: ["string", "null"], description: "The id the service gives the rule once imported." },
                          holdout_events: { type: ["integer", "null"] }, holdout_hits: { type: ["integer", "null"] },
                        },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
      handler(req) {
        const dir = safeRun((req.params as { id: string }).id);
        const d = readJson(path.join(dir, "tdo.json")) as { generatedAt?: string; report?: { url?: string }; summary?: Record<string, number>; tdos?: Tdo[] };
        const s = d.summary ?? {};
        return {
          id: path.basename(dir), report_url: d.report?.url ?? null, generated_at: d.generatedAt ?? null,
          summary: { observables: s["observables"] ?? 0, tdos: s["tdos"] ?? 0, covered: s["covered"] ?? 0, brittle: s["brittle"] ?? 0, gaps: s["gaps"] ?? 0, rules_bred: s["rulesBred"] ?? 0 },
          opportunities: (d.tdos ?? []).map((t) => ({
            id: t.id, title: t.title, exe: t.exe, techniques: t.techniques ?? [], priority: t.priority ?? "", class: (["covered", "brittle", "gap"].includes(t.coverage?.class ?? "") ? t.coverage!.class : "gap") as string,
            events: t.coverage?.events ?? 0, events_caught: t.coverage?.eventsCaught ?? 0,
            covered_by: (t.coverage?.coveringRules ?? []).slice(0, 5).map((r) => ({ rule_id: String(r.ruleId ?? ""), title: String(r.title ?? "") })),
            bred: (t.bred ?? []).map((b) => {
              let yaml: string | null = null;
              if (b.ruleId && RULE_ID.test(b.ruleId)) { try { yaml = fs.readFileSync(path.join(dir, "rules", `${b.ruleId}.yml`), "utf8"); } catch { yaml = null; } }
              const svcId = yaml ? ruleIdOf(yaml) : null;
              return {
                rule_id: b.ruleId, verdict: b.verdict, reasons: b.reasons ?? [], signed: !!b.certificateSigned,
                importable: b.verdict === "shadow" && !!b.certificateSigned && !!b.ruleId, imported: !!svcId && exists(svcId), service_rule_id: svcId,
                holdout_events: b.realBenignHoldout?.events ?? null, holdout_hits: b.realBenignHoldout?.hits ?? null,
              };
            }),
          })),
        };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/intel/run", role: "analyst",
      schema: {
        summary: "Run the engine's intel pipeline on report text (analyst)",
        description: "Reads the report text, extracts the commands it names, simulates events, scores each behaviour against the installed ruleset as covered, brittle or a gap, and breeds a rule for each gap or brittle one (no model step). Synchronous: the answer comes when the run ends, in seconds for an advisory. The run is stored as `id` and listed with GET /v1/intel/runs. The events are simulated from the text: not telemetry. `url` is where the text came from and becomes the provenance of anything imported from the run.",
        body: { type: "object", additionalProperties: false, required: ["text", "url", "id"], properties: { text: { type: "string", minLength: 200, maxLength: 2_000_000 }, url: { type: "string", pattern: "^https?://\\S{4,500}$" }, id: { type: "string", pattern: "^[a-z0-9][a-z0-9._-]{1,63}$" } } },
        response: { 201: { type: "object", additionalProperties: false, required: ["id", "report_url", "tdos", "covered", "brittle", "gaps", "rules_bred"], properties: { id: { type: "string" }, report_url: { type: "string" }, tdos: { type: "integer" }, covered: { type: "integer" }, brittle: { type: "integer" }, gaps: { type: "integer" }, rules_bred: { type: "integer" } } } },
      },
      async handler(req, reply) {
        const r = runner.start(ctx.principal(req), req.body);
        const out = await r.done;
        reply.status(201);
        return out;
      },
    });

    ctx.route({
      method: "POST", url: "/v1/intel/import", role: "analyst",
      schema: {
        summary: "Import a bred rule into shadow after verifying its certificate (analyst)",
        description: "Give either `run` and `rule_id` (the certificate and rule are read from engine/out/intel/<run>/certificates/ and rules/), or `certificate` and `rule` (the certificate JSON and the rule's YAML text). The service verifies the signature against a key it trusts, that the certificate is bound to exactly that rule text, and that the gate's verdict is shadow; it refuses an unsigned stub, a rejected rule, a changed certificate or rule, and a key it does not trust. The rule enters shadow only (alerting off) and the ledger records `intelimport.imported` with the provenance \"synthetic seed from <report url>\". Reaching canary and enforce still takes the two-person approval.",
        body: {
          type: "object", additionalProperties: false,
          properties: {
            run: { type: "string", maxLength: 64 }, rule_id: { type: "string", maxLength: 40 },
            certificate: { type: "object", additionalProperties: true, description: "A signed certificate as the engine writes it." }, rule: { type: "string", maxLength: 200_000 },
          },
        },
        response: {
          201: { type: "object", additionalProperties: false, required: ["rule_id", "ring", "provenance", "certificate_sha256"], properties: { rule_id: { type: "string" }, ring: { type: "string" }, provenance: { type: "string" }, certificate_sha256: { type: "string" } } },
        },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        const b = req.body as { run?: string; rule_id?: string; certificate?: unknown; rule?: string };
        let raw: unknown;
        let yaml: string;
        if (b.run !== undefined || b.rule_id !== undefined) {
          if (!b.run || !b.rule_id || b.certificate !== undefined || b.rule !== undefined) throw new ServiceError(400, "rejected", "Rejected. Give run and rule_id together, or certificate and rule together.");
          if (!RULE_ID.test(b.rule_id)) throw new ServiceError(400, "rejected", "Rejected. rule_id is not a rule id of the engine (a UUID).");
          const dir = safeRun(b.run);
          try {
            raw = readJson(path.join(dir, "certificates", `${b.rule_id}.json`));
            yaml = fs.readFileSync(path.join(dir, "rules", `${b.rule_id}.yml`), "utf8");
          } catch {
            throw new ServiceError(404, "not_found", "No certificate and rule of that id in that run.");
          }
        } else {
          if (!b.certificate || typeof b.rule !== "string") throw new ServiceError(400, "rejected", "Rejected. Give run and rule_id, or certificate and rule.");
          raw = b.certificate;
          yaml = b.rule;
        }
        const checked = checkCertificate(raw, yaml, trustedKeys());
        if (!checked.ok) throw new ServiceError(422, checked.refusal.code, checked.refusal.message);
        const ruleId = ruleIdOf(yaml);
        if (exists(ruleId)) throw new ServiceError(409, "already_imported", `Not imported. The service already holds this rule as ${ruleId}.`);
        const door = (ctx.facade as unknown as FacadeImport).importCertifiedRule;
        if (typeof door !== "function") {
          throw new ServiceError(501, "import_unavailable", "Not imported. The certificate verifies, but this build of the service has no door in the core for a feature to create a rule (facade.importCertifiedRule). The lead adds it; until then nothing is imported.");
        }
        const provenance = `synthetic seed from ${checked.reportUrl}`;
        const made = ctx.store.tx(() => {
          const r = door.call(ctx.facade, checked.cert, yaml, p, provenance, req.id);
          ctx.record(p, "intelimport.imported", r.rule_id, { provenance, report_url: checked.reportUrl, certificate_sha256: checked.cert.bodySha256, rule_sha256: checked.ruleSha, verdict: checked.verdict, key_id: checked.cert.keyId ?? null });
          return r;
        });
        reply.status(201);
        return { rule_id: made.rule_id, ring: "shadow", provenance, certificate_sha256: checked.cert.bodySha256 };
      },
    });
  },
  api(ctx): IntelImportApi {
    const runner = makeRunner(ctx);
    return { run: (principal, body) => runner.start(principal, body) };
  },
});
