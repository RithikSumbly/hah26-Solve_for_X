/**
 * Rule algebra for a stored rule: is it already covered by the installed SigmaHQ ruleset, or does it add coverage? Runs the
 * engine's own `algebra` command (prepareRule, relateToRuleset, reportJson) as a seam job against the rules directory this
 * service loads, and caches the answer by the rule's sha256 and a fingerprint of that directory. Every "new" or "overlap" answer
 * carries a witness event that the engine's compiled rules were run on (engine/src/algebra), so it is an example, not a claim.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ServiceError, defineFeature } from "../runtime.ts";
import { JobError, runJob } from "./run.ts";

const ENGINE = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..", "engine");
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

type Fields = Record<string, string | number>;
interface WitnessJ { fields: Fields; fires?: { a: boolean; b: boolean } }
type QueryJ = { result: "unsat" } | { result: "sat"; witness: WitnessJ } | { result: "undecided"; code: string; reason: string };
interface PairJ { rule: { id: string; title: string; level?: string }; relation: string; candidateOnly?: QueryJ; ruleOnly?: QueryJ; both?: QueryJ }
interface ReportJ {
  compared: number; unmodelled: unknown[]; counts: Record<string, number>;
  subsumedBy: PairJ[]; equivalent: PairJ[]; subsumes: PairJ[]; overlaps: PairJ[]; undecided: PairJ[];
  coverage: { status: string; witness?: WitnessJ; by?: { id: string; title: string }[]; rounds: number; code?: string; reason?: string } | null;
  narrowings: { rule: { id: string; title: string }; exclusion: string; size: number; related: string; benignWitness: WitnessJ; removesOverlap: boolean; narrowedCondition: string }[];
  ms: number; faults: number;
}

const MAX_OVERLAPS = 20;
const ref = { type: "object", additionalProperties: false, required: ["id", "title"], properties: { id: { type: "string" }, title: { type: "string" } } } as const;
const witness = {
  type: ["object", "null"], additionalProperties: false, required: ["fields", "engine_checked"],
  properties: {
    fields: { type: "array", items: { type: "object", additionalProperties: false, required: ["field", "value"], properties: { field: { type: "string" }, value: { type: ["string", "number"] } } }, description: "The Sysmon process-creation fields the example event sets; every other field is absent." },
    engine_checked: { type: "boolean", description: "The engine's compiled rules were run on this event and agree with the claim." },
  },
} as const;
const pair = {
  type: "object", additionalProperties: false, required: ["rule", "relation", "candidate_only", "rule_only", "both"],
  properties: {
    rule: ref, relation: { type: "string", description: "subsumed-by, equivalent, subsumes, overlaps or undecided, from this rule's side." },
    candidate_only: witness, rule_only: witness, both: witness,
  },
} as const;

const wj = (w: WitnessJ | undefined | null) => (w ? { fields: Object.entries(w.fields).map(([field, value]) => ({ field, value })), engine_checked: true } : null);
const qj = (q: QueryJ | undefined) => (q && q.result === "sat" ? wj(q.witness) : null);
const pj = (p: PairJ) => ({ rule: { id: p.rule.id, title: p.rule.title }, relation: p.relation, candidate_only: qj(p.candidateOnly), rule_only: qj(p.ruleOnly), both: qj(p.both) });

/**
 * A cheap fingerprint of the rules directory: names, sizes and modification times. A change invalidates the cache. The walk stats
 * every rule file on the event loop, so the answer is kept for `fingerprintTtlMs` (30 s) per directory: a viewer's repeated calls do no walk.
 */
const fpCache = new Map<string, { at: number; key: string }>();
function fingerprint(dir: string, ttlMs: number): string {
  const hit = fpCache.get(dir);
  if (hit && Date.now() - hit.at < ttlMs) return hit.key;
  const key = walkFingerprint(dir);
  fpCache.set(dir, { at: Date.now(), key });
  return key;
}
function walkFingerprint(dir: string): string {
  const h = createHash("sha256");
  const walk = (d: string) => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : 1))) {
      const p = path.join(d, e.name);
      if (e.isDirectory()) walk(p);
      else if (/\.ya?ml$/.test(e.name)) { const s = fs.statSync(p); h.update(`${path.relative(dir, p)}|${s.size}|${s.mtimeMs}\n`); }
    }
  };
  walk(dir);
  return h.digest("hex").slice(0, 32);
}

export default defineFeature({
  name: "algebra",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [],
  migrations: "migrations",
  config: { timeoutMs: { type: "int", default: 120_000, min: 1000, max: 900_000 }, fingerprintTtlMs: { type: "int", default: 30_000, min: 0, max: 600_000 } },
  register(ctx) {
    ctx.route({
      method: "GET", url: "/v1/rules/:id/algebra", role: "viewer",
      schema: {
        summary: "Is this rule already covered by the installed SigmaHQ ruleset? Subsumption, equivalence, overlaps, a witness event and narrowings",
        description: "Runs the engine's rule algebra (relateToRuleset) against the rules directory this service loads and caches the answer by the rule's sha256 and the ruleset's fingerprint. `verdict` is `covered` when another rule, or a minimal union of rules, fires on every event this rule fires, `new` when the example event in `coverage.witness` is fired by this rule and by no rule of the set (checked by the engine), and `undecided` when the solver could not decide, with its reason. Scope: Sysmon process creation (event ID 1).",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", maxLength: 80 } } },
        response: {
          200: {
            type: "object", additionalProperties: false,
            required: ["rule_id", "rule_sha256", "cached", "verdict", "covered_by", "compared", "counts", "coverage", "subsumed_by", "equivalent", "subsumes", "overlaps", "narrowings", "faults", "ms", "scope"],
            properties: {
              rule_id: { type: "string" }, rule_sha256: { type: "string" }, cached: { type: "boolean" },
              verdict: { type: "string", enum: ["covered", "new", "undecided"] },
              covered_by: { type: "array", items: ref, description: "The rules that already cover it: a rule that subsumes or equals it, else the minimal union." },
              compared: { type: "integer", description: "Rules of the set the candidate was compared with." },
              counts: { type: "object", additionalProperties: false, required: ["subsumedBy", "equivalent", "subsumes", "overlaps", "disjoint", "undecided"], properties: { subsumedBy: { type: "integer" }, equivalent: { type: "integer" }, subsumes: { type: "integer" }, overlaps: { type: "integer" }, disjoint: { type: "integer" }, undecided: { type: "integer" } } },
              coverage: { type: "object", additionalProperties: false, required: ["status", "witness", "reason"], properties: { status: { type: "string" }, witness: witness, reason: { type: ["string", "null"] } } },
              subsumed_by: { type: "array", items: pair }, equivalent: { type: "array", items: pair }, subsumes: { type: "array", items: pair },
              overlaps: { type: "array", items: pair, description: `At most ${MAX_OVERLAPS}; the count is in counts.overlaps.` },
              narrowings: { type: "array", items: { type: "object", additionalProperties: false, required: ["rule", "exclusion", "size", "related", "benign_witness", "removes_overlap", "narrowed_condition"], properties: { rule: ref, exclusion: { type: "string" }, size: { type: "integer" }, related: { type: "string" }, benign_witness: witness, removes_overlap: { type: "boolean" }, narrowed_condition: { type: "string" } } } },
              faults: { type: "integer", description: "Engine checks that disagreed with the solver. Not zero means do not rely on this answer." },
              ms: { type: "integer" }, scope: { type: "string" },
            },
          },
        },
      },
      async handler(req) {
        const id = (req.params as { id: string }).id;
        const tenant = ctx.tenant(req);
        const view = ctx.facade.ruleView(id, ctx.principal(req).role) as { certificate_verified?: boolean };
        void view; // existence (404) is the check; the algebra reads rule text only and carries no trust claim
        const row = ctx.db.prepare("SELECT yaml FROM rules WHERE id=?").get(id) as { yaml: string };
        const sha = sha256(row.yaml);
        const rulesDir = ctx.coreConfig.rulesDir;
        if (!fs.existsSync(rulesDir)) throw new ServiceError(503, "ruleset_missing", "Not answered. The installed ruleset directory is missing. An operator sets MITHRIDATE_RULES_DIR.");
        const key = fingerprint(rulesDir, ctx.cfg.fingerprintTtlMs);
        const hit = ctx.db.prepare("SELECT json FROM algebra_cache WHERE tenant_id=? AND rule_sha256=? AND ruleset_key=?").get(tenant, sha, key) as { json: string } | undefined;
        let rep: ReportJ;
        let cached = true;
        if (hit) rep = JSON.parse(hit.json) as ReportJ;
        else {
          cached = false;
          const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mith-algebra-"));
          try {
            const file = path.join(dir, "rule.yml");
            const out = path.join(dir, "report.json");
            fs.writeFileSync(file, row.yaml);
            const r = await runJob("node", ["src/cli/main.ts", "algebra", "--rule", file, "--against", rulesDir, "--json", out], { cwd: ENGINE, timeoutMs: ctx.cfg.timeoutMs, actor: ctx.principal(req).person ?? ctx.principal(req).ref, tenant: ctx.tenantId })
              .catch((e) => { if (e instanceof JobError && e.kind === "busy") throw new ServiceError(429, "busy", `Not answered. ${e.message[0]!.toUpperCase()}${e.message.slice(1)}. Try again in a little while.`, 30); if (e instanceof JobError) throw new ServiceError(e.kind === "timeout" ? 504 : 503, e.kind === "timeout" ? "algebra_timeout" : "algebra_unavailable", `Not answered. ${e.message}. An operator checks the engine install.`); throw e; });
            if (!fs.existsSync(out) || (r.code !== 0 && r.code !== 1)) throw new ServiceError(502, "algebra_failed", `Not answered. The engine's algebra command exited ${r.code}: ${r.stderr.trim().split("\n").pop()?.slice(0, 200) ?? ""}. The rule may be one the engine refuses.`);
            rep = JSON.parse(fs.readFileSync(out, "utf8")) as ReportJ;
          } finally {
            fs.rmSync(dir, { recursive: true, force: true });
          }
          ctx.db.prepare("INSERT OR REPLACE INTO algebra_cache (tenant_id, rule_sha256, ruleset_key, json, created_at) VALUES (?,?,?,?,?)").run(tenant, sha, key, JSON.stringify(rep), new Date().toISOString());
        }
        const covered = [...rep.equivalent, ...rep.subsumedBy].map((p) => ({ id: p.rule.id, title: p.rule.title }));
        const byUnion = rep.coverage?.status === "covered" ? (rep.coverage.by ?? []).map((b) => ({ id: b.id, title: b.title })) : [];
        const verdict = covered.length || rep.coverage?.status === "covered" ? "covered" : rep.coverage?.status === "new" ? "new" : "undecided";
        return {
          rule_id: id, rule_sha256: sha, cached, verdict, covered_by: covered.length ? covered : byUnion, compared: rep.compared, counts: rep.counts,
          coverage: { status: rep.coverage?.status ?? "undecided", witness: wj(rep.coverage?.witness), reason: rep.coverage?.reason ?? null },
          subsumed_by: rep.subsumedBy.map(pj), equivalent: rep.equivalent.map(pj), subsumes: rep.subsumes.map(pj), overlaps: rep.overlaps.slice(0, MAX_OVERLAPS).map(pj),
          narrowings: rep.narrowings.map((n) => ({ rule: { id: n.rule.id, title: n.rule.title }, exclusion: n.exclusion, size: n.size, related: n.related, benign_witness: wj(n.benignWitness), removes_overlap: n.removesOverlap, narrowed_condition: n.narrowedCondition })),
          faults: rep.faults, ms: rep.ms, scope: "Sysmon process creation (event ID 1)",
        };
      },
    });
  },
});
