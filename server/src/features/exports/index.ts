/**
 * Rule export: one stored rule as Splunk SPL, Defender XDR KQL, Sentinel ASIM KQL and Elastic (Lucene, ES|QL, EQL) through
 * harness/export (real pySigma backends), each with a round-trip parity status. A seam job: the harness runs as a child
 * process with array arguments and a timeout, one at a time, and the answer is cached by the rule's sha256.
 *
 * Parity is read from harness/export/out/parity.json when the rule is in it (the lab corpus, all SigmaHQ rules and the bench's
 * bred rules); a rule that is not (an intel-bred rule, an imported one) is checked on demand with `export.py parity` against
 * the events this service has stored. No vendor product runs in either case: the harness evaluates each query offline.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ServiceError, defineFeature } from "../runtime.ts";
import { JobError, runJob } from "./run.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const HARNESS = path.join(ROOT, "harness", "export");
const ENGINE = path.join(ROOT, "engine");
const PARITY_JSON = path.join(HARNESS, "out", "parity.json");

export const TARGETS = ["splunk_spl", "kql_xdr", "kql_sentinel_asim", "es_lucene", "es_esql", "es_eql"] as const;
type Target = (typeof TARGETS)[number];
/** Names a caller may use: the harness targets, and the product names that stand for one or more of them. */
const ALIASES: Record<string, Target[]> = {
  splunk: ["splunk_spl"], elastic: ["es_lucene", "es_esql", "es_eql"], sentinel: ["kql_sentinel_asim"], defender: ["kql_xdr"], xdr: ["kql_xdr"],
  ...Object.fromEntries(TARGETS.map((t) => [t, [t]])),
};
/**
 * The body of `export.py parity` (rules, engine match, run_parity) without its report writer: that command currently fails in its
 * path-recording helper when given a list of rule paths (harness/export/export.py, `_rel(a.rules)`). Same functions, same result.
 */
const PARITY_SCRIPT = [
  "import sys, json",
  "from pathlib import Path",
  "from mithexport.parity import load_rules, run_engine, run_parity",
  "from mithexport.targets import TARGETS",
  "rules_dir, engine_dir, corpus, targets = sys.argv[1:5]",
  "rules = load_rules(rules_dir)",
  "eng = run_engine(engine_dir, rules_dir, corpus)['matches']",
  "res = run_parity(rules, eng, corpus, targets.split(','), progress=None)",
  "print(json.dumps({'events': res['events'], 'rows': res['rows']}))",
].join("\n");
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
/** How long a computed parity answer stands before it is computed again on newer events. */
const PARITY_TTL_MS = 10 * 60_000;

interface ExportCell { status: "exported" | "not_expressible" | "failed"; query: string | null; sha256: string | null; reason: string | null }
interface ExportDoc { language: Record<string, string>; versions: Record<string, string>; cells: Record<string, ExportCell> }
interface ParityCell { status: string; source: string; engine_hits: number | null; query_hits: number | null; events: number | null; reason: string | null }

const parityItem = {
  type: "object", additionalProperties: false, required: ["status", "source", "engine_hits", "query_hits", "events", "reason"],
  properties: {
    status: { type: "string", description: "identical, identical_zero, identical_if_normalised, differs, not_expressible or not_checked (harness/export/README.md)." },
    source: { type: "string", enum: ["parity.json", "stored_events", "none"], description: "parity.json: the lab corpus run. stored_events: computed now against the events this service stored. none: not computed." },
    engine_hits: { type: ["integer", "null"] }, query_hits: { type: ["integer", "null"], description: "Hits of the exported query under the strict (documented product) reading." },
    events: { type: ["integer", "null"], description: "Events the comparison ran on." }, reason: { type: ["string", "null"] },
  },
} as const;
const targetItem = {
  type: "object", additionalProperties: false, required: ["target", "language", "status", "query", "sha256", "reason", "parity"],
  properties: {
    target: { type: "string" }, language: { type: "string" },
    status: { type: "string", enum: ["exported", "not_expressible", "failed"] },
    query: { type: ["string", "null"] }, sha256: { type: ["string", "null"] }, reason: { type: ["string", "null"] }, parity: parityItem,
  },
} as const;

let parityFile: { mtimeMs: number; byId: Map<string, { title: string; cells: Record<string, Record<string, unknown>>; events: number }> } | null = null;
function lab(): NonNullable<typeof parityFile> | null {
  try {
    const st = fs.statSync(PARITY_JSON);
    if (parityFile && parityFile.mtimeMs === st.mtimeMs) return parityFile;
    const d = JSON.parse(fs.readFileSync(PARITY_JSON, "utf8")) as { events?: number; rows?: { rule_id: string; title: string; cells: Record<string, Record<string, unknown>> }[] };
    parityFile = { mtimeMs: st.mtimeMs, byId: new Map((d.rows ?? []).map((r) => [r.rule_id, { title: r.title, cells: r.cells, events: d.events ?? 0 }])) };
    return parityFile;
  } catch {
    return null;
  }
}

/** A top-level scalar of the rule text. Scans lines (no backtracking pattern over untrusted text) and trims in code. */
export function yamlField(yaml: string, key: string): string | null {
  const head = `${key}:`;
  let at = 0;
  while (at <= yaml.length) {
    let end = yaml.indexOf("\n", at);
    if (end < 0) end = yaml.length;
    if (yaml.startsWith(head, at)) {
      const v = yaml.slice(at + head.length, end).trim();
      if (v) return v.replace(/^['"]|['"]$/g, "");
    }
    at = end + 1;
  }
  return null;
}

function toParity(cell: Record<string, unknown> | undefined, source: ParityCell["source"], events: number | null): ParityCell {
  if (!cell) return { status: "not_checked", source: "none", engine_hits: null, query_hits: null, events, reason: "The harness returned no comparison for this target." };
  return {
    status: String(cell["status"]), source, engine_hits: typeof cell["engine_hits"] === "number" ? cell["engine_hits"] : null,
    query_hits: typeof cell["query_hits_strict"] === "number" ? cell["query_hits_strict"] : null, events, reason: typeof cell["reason"] === "string" ? cell["reason"] : null,
  };
}

export default defineFeature({
  name: "exports",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [],
  migrations: "migrations",
  config: {
    exportTimeoutMs: { type: "int", default: 60_000, min: 1000, max: 600_000 },
    parityTimeoutMs: { type: "int", default: 180_000, min: 1000, max: 900_000 },
    parityMaxEvents: { type: "int", default: 20_000, min: 1, max: 200_000 },
  },
  register(ctx) {
    const uv = (args: string[], timeoutMs: number, actor: string) => runJob("uv", ["run", ...args], { cwd: HARNESS, timeoutMs, env: { UV_OFFLINE: "1" }, actor, tenant: ctx.tenantId });
    const fail = (e: unknown, what: string): never => {
      if (e instanceof ServiceError) throw e;
      if (e instanceof JobError && e.kind === "busy") throw new ServiceError(429, "busy", `Not exported. ${what}: ${e.message[0]!.toUpperCase()}${e.message.slice(1)}. Try again in a little while.`, 30);
      if (e instanceof JobError) throw new ServiceError(e.kind === "timeout" ? 504 : 503, e.kind === "timeout" ? "export_timeout" : "export_unavailable", `Not exported. ${what}: ${e.message}. An operator checks that uv and harness/export are installed.`);
      throw e;
    };

    async function exportAll(tenant: string, sha: string, yaml: string, actor: string): Promise<{ doc: ExportDoc; cached: boolean }> {
      const row = ctx.db.prepare("SELECT json FROM exports_cache WHERE tenant_id=? AND rule_sha256=?").get(tenant, sha) as { json: string } | undefined;
      if (row) return { doc: JSON.parse(row.json) as ExportDoc, cached: true };
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mith-export-"));
      try {
        const file = path.join(dir, "rule.yml");
        fs.writeFileSync(file, yaml);
        const r = await uv(["export.py", "export", file, "--targets", TARGETS.join(",")], ctx.cfg.exportTimeoutMs, actor).catch((e) => fail(e, "The export job did not run"));
        if (r.code !== 0) throw new ServiceError(502, "export_failed", `Not exported. The harness exited ${r.code}: ${r.stderr.trim().split("\n").pop()?.slice(0, 200) ?? ""}. An operator reads the harness log.`);
        const out = JSON.parse(r.stdout) as { versions: Record<string, string>; targets: Record<string, { language: string }>; rules: { targets: Record<string, { status: string; query?: string; sha256?: string; reason?: string }> }[] };
        const cells: Record<string, ExportCell> = {};
        const one = out.rules[0];
        for (const t of TARGETS) {
          const c = one?.targets[t];
          cells[t] = !c ? { status: "failed", query: null, sha256: null, reason: "The harness returned nothing for this target." }
            : c.status === "exported" && typeof c.query === "string" ? { status: "exported", query: c.query, sha256: sha256(c.query), reason: null }
            : { status: "not_expressible", query: null, sha256: null, reason: c.reason ?? "The backend cannot express this rule." };
        }
        const doc: ExportDoc = { language: Object.fromEntries(Object.entries(out.targets).map(([k, v]) => [k, v.language])), versions: out.versions, cells };
        ctx.db.prepare("INSERT OR REPLACE INTO exports_cache (tenant_id, rule_sha256, json, created_at) VALUES (?,?,?,?)").run(tenant, sha, JSON.stringify(doc), new Date().toISOString());
        return { doc, cached: false };
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    /**
     * `export.py parity` on the stored events. Cached by the rule's sha256 for PARITY_TTL_MS, not by the newest event: a new event
     * must not make every rule's parity a miss, or a viewer could keep the lane full for free (security pass 7, F7).
     */
    async function storedParity(tenant: string, sha: string, yaml: string, actor: string): Promise<Record<string, ParityCell>> {
      const newest = (ctx.db.prepare("SELECT COALESCE(MAX(seq),0) m FROM events").get() as { m: number }).m;
      const none = (reason: string): Record<string, ParityCell> => Object.fromEntries(TARGETS.map((t) => [t, { status: "not_checked", source: "none", engine_hits: null, query_hits: null, events: 0, reason } satisfies ParityCell]));
      if (newest === 0) return none("No events are stored on this service, so there is nothing to compare the exported queries on.");
      const fresh = new Date(Date.now() - PARITY_TTL_MS).toISOString();
      const row = ctx.db.prepare("SELECT json FROM exports_parity WHERE tenant_id=? AND rule_sha256=? AND created_at>=? ORDER BY created_at DESC LIMIT 1").get(tenant, sha, fresh) as { json: string } | undefined;
      if (row) return JSON.parse(row.json) as Record<string, ParityCell>;
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mith-parity-"));
      try {
        const rules = path.join(dir, "rules");
        const corpus = path.join(dir, "corpus");
        fs.mkdirSync(rules); fs.mkdirSync(corpus);
        fs.writeFileSync(path.join(rules, "rule.yml"), yaml);
        const rows = ctx.db.prepare("SELECT id, json FROM events ORDER BY seq DESC LIMIT ?").all(ctx.cfg.parityMaxEvents) as { id: string; json: string }[];
        const seen = new Set<string>();
        const lines: string[] = [];
        for (const r of rows) {
          if (seen.has(r.id)) continue;
          seen.add(r.id);
          try { lines.push(JSON.stringify({ ...(JSON.parse(r.json) as object), id: r.id })); } catch { /* an unreadable row is not compared */ }
        }
        fs.writeFileSync(path.join(corpus, "stored.jsonl"), lines.join("\n") + "\n");
        const r = await uv(["python", "-c", PARITY_SCRIPT, rules, ENGINE, corpus, TARGETS.join(",")], ctx.cfg.parityTimeoutMs, actor).catch((e) => fail(e, "The parity job did not run"));
        if (r.code !== 0) return none(`The parity job exited ${r.code}: ${r.stderr.trim().split("\n").pop()?.slice(0, 160) ?? ""}`);
        const res = JSON.parse(r.stdout) as { events?: number; rows?: { cells: Record<string, Record<string, unknown>> }[] };
        const cells = res.rows?.[0]?.cells;
        const out = Object.fromEntries(TARGETS.map((t) => [t, toParity(cells?.[t], cells?.[t] ? "stored_events" : "none", res.events ?? lines.length)]));
        ctx.db.prepare("DELETE FROM exports_parity WHERE tenant_id=? AND rule_sha256=?").run(tenant, sha);
        ctx.db.prepare("INSERT OR REPLACE INTO exports_parity (tenant_id, rule_sha256, through_seq, json, created_at) VALUES (?,?,?,?,?)").run(tenant, sha, newest, JSON.stringify(out), new Date().toISOString());
        return out;
      } finally {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }

    ctx.route({
      method: "GET", url: "/v1/rules/:id/export", role: "viewer",
      schema: {
        summary: "Export a rule to Splunk, Defender XDR, Sentinel and Elastic queries, each with its parity status",
        description: "Runs harness/export (pySigma backends) as a job and caches the result by the rule's sha256. `target` is a comma list of splunk_spl, kql_xdr, kql_sentinel_asim, es_lucene, es_esql, es_eql or the names splunk, defender, sentinel, elastic (all three Elastic languages); default all. Parity is read from harness/export/out/parity.json when the rule is in it, otherwise computed now against the stored events. No vendor product ran: the harness evaluates each query offline. Refused unless the rule's certificate verifies and covers its text.",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", maxLength: 80 } } },
        querystring: { type: "object", additionalProperties: false, properties: { target: { type: "string", maxLength: 200 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["rule_id", "rule_sha256", "cached", "parity_source", "versions", "targets"],
            properties: {
              rule_id: { type: "string" }, rule_sha256: { type: "string" }, cached: { type: "boolean", description: "The queries came from the cache for this sha256." },
              parity_source: { type: "string", enum: ["parity.json", "stored_events", "none"] },
              versions: { type: "array", items: { type: "object", additionalProperties: false, required: ["package", "version"], properties: { package: { type: "string" }, version: { type: "string" } } } },
              targets: { type: "array", items: targetItem },
            },
          },
        },
      },
      async handler(req) {
        const id = (req.params as { id: string }).id;
        const tenant = ctx.tenant(req);
        const asked = ((req.query as { target?: string }).target ?? "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
        const want = new Set<Target>();
        for (const a of asked) {
          const hit = ALIASES[a];
          if (!hit) throw new ServiceError(400, "rejected", `Rejected. Unknown target ${JSON.stringify(a.slice(0, 40))}. Use ${Object.keys(ALIASES).join(", ")}.`);
          hit.forEach((t) => want.add(t));
        }
        const targets = TARGETS.filter((t) => !asked.length || want.has(t));
        const view = ctx.facade.ruleView(id, ctx.principal(req).role) as { certificate_verified?: boolean; certificate_check?: string };
        if (!view.certificate_verified) throw new ServiceError(409, "not_verified", `Not exported. This rule's certificate does not verify or does not cover its text (${view.certificate_check ?? "unchecked"}). An approver or admin investigates the rule.`);
        const row = ctx.db.prepare("SELECT yaml FROM rules WHERE id=?").get(id) as { yaml: string };
        const sha = sha256(row.yaml);
        const who = ctx.principal(req);
        const actor = who.person ?? who.ref; // a person is one caller, whatever number of sessions or keys
        const { doc, cached } = await exportAll(tenant, sha, row.yaml, actor);

        const sigmaId = yamlField(row.yaml, "id");
        const title = yamlField(row.yaml, "title");
        const l = lab();
        const hit = sigmaId ? l?.byId.get(sigmaId) : undefined;
        const fromLab = !!hit && hit.title === title;
        const anyExported = targets.some((t) => doc.cells[t]!.status === "exported");
        const parity: Record<string, ParityCell> = fromLab
          ? Object.fromEntries(TARGETS.map((t) => [t, toParity(hit!.cells[t], "parity.json", hit!.events)]))
          : anyExported ? await storedParity(tenant, sha, row.yaml, actor) : {};
        const source = fromLab ? "parity.json" : Object.values(parity).some((p) => p.source === "stored_events") ? "stored_events" : "none";
        return {
          rule_id: id, rule_sha256: sha, cached, parity_source: source,
          versions: Object.entries(doc.versions).map(([p, v]) => ({ package: p, version: v })),
          targets: targets.map((t) => {
            const c = doc.cells[t]!;
            const p = c.status === "exported" ? (parity[t] ?? toParity(undefined, "none", null))
              : { status: "not_expressible", source: "none" as const, engine_hits: null, query_hits: null, events: null, reason: c.reason };
            return { target: t, language: doc.language[t] ?? t, status: c.status, query: c.query, sha256: c.sha256, reason: c.reason, parity: p };
          }),
        };
      },
    });
  },
});
