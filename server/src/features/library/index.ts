/**
 * Detection library management (F7). Core rules are immutable and content-addressed: a rule's id is `mth-<sha256(yaml)[:12]>` and its
 * certificate binds the text. So "editing" a rule is proposing a NEW version as Sigma YAML. A proposed version (an edit, an exception, or
 * an imported Sigma rule) runs through the engine's gate as a job (negative selection on benign training events, mutants with a held-out
 * family, the benign holdout, the gate's checks, a signed certificate) and only a version the gate releases is handed to the core, in
 * shadow, through facade.importCertifiedRule. A rejected version stays here with its verdict and metrics; nothing weakens a gate.
 *
 * The engine job is `facade.certifyProposedRule`: the core runs it in the sandboxed response worker that holds the certificate-only key
 * (the engine's own finishResponse), so this feature never loads a key and never runs engine code itself. It never changes a ring and
 * never approves anything.
 */
import { createHash, randomBytes } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ServiceError, defineFeature, type Principal } from "../runtime.ts";
import { GitRefusal, commitExport, openRepo, repoHash, type ExportFile } from "./gitexport.ts";
import * as sc from "./schemas.ts";
import { EXC_NAME, YamlRefusal, addException, lineDiff, removeException, shapeProblem, splitDocuments, techniquesOf, yamlField, type Scope } from "./yamlx.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..", "..", "..");
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
const nowIso = () => new Date().toISOString();
const newId = (prefix: string) => `${prefix}_${randomBytes(6).toString("hex")}`;
const DAY = 86_400_000;
const TAG = /^[a-z0-9][a-z0-9._:-]{0,39}$/;

interface VerRow {
  tenant_id: string; id: string; root_id: string; parent_rule_id: string | null; version_no: number; source: string; yaml: string; yaml_sha256: string; note: string;
  status: string; dry_run: number; rule_id: string | null; verdict: string | null; reasons: string; checks: string; metrics: string | null; certificate: string | null;
  proposed_by: string; batch_id: string | null; pack_name: string | null; exception_id: string | null; created_at: string; finished_at: string | null;
}
interface RuleRow { id: string; title: string | null; ring: string; paused: number; retired: number; yaml: string; created_at: string; certificate_id: string | null }
interface ExcRow { tenant_id: string; id: string; root_id: string; parent_rule_id: string; scope: string; reason: string; expires_at: string; status: string; version_id: string | null; rule_id: string | null; hidden_at_preview: number; preview_id: string; created_by: string; created_at: string; updated_at: string }
interface Cert { body?: Record<string, any>; bodySha256?: string; keyId?: string; publicKey?: string }
type Metrics = Record<string, unknown>;

/** The certificate's numbers in the shape the worker returns for a proposal, so a version and its parent compare like with like. */
export function compactOfBody(body: Record<string, any> | undefined): Metrics | null {
  const m = body?.["metrics"];
  if (!m || typeof m !== "object") return null;
  const n = (x: unknown) => (typeof x === "number" ? x : null);
  const i = (x: unknown) => (typeof x === "number" ? x : 0);
  return {
    seed_recall: n(m.seedEvents?.recall), seeds: i(m.seedEvents?.total), mutants_tested: i(m.mutants?.all?.tested), mutants_caught: i(m.mutants?.all?.caught), mutant_recall: n(m.mutants?.all?.recall),
    held_out_family: typeof m.mutants?.heldOutFamily === "string" ? m.mutants.heldOutFamily : null, held_out_tested: i(m.mutants?.heldOut?.tested), held_out_caught: i(m.mutants?.heldOut?.caught), held_out_recall: n(m.mutants?.heldOut?.recall),
    holdout_events: i(m.holdout?.events), holdout_hits: i(m.holdout?.hits), holdout_upper95: n(m.holdout?.upper95), sigmahq_coverage_delta: i(m.sigmahq?.coverageDelta), runtime_share: n(m.cost?.share),
  };
}

/** Changed numbers between two versions, for the diff view (verdict, the gate's measured values, the engine and key that signed). */
function certChanges(a: { verdict: string | null; metrics: Metrics | null; cert: Cert | null }, b: { verdict: string | null; metrics: Metrics | null; cert: Cert | null }) {
  const flat = (x: typeof a): Record<string, string | number | boolean | null> => ({
    verdict: x.verdict, ...(x.metrics as Record<string, string | number | null> | null ?? {}),
    engine_version: x.cert?.body?.["engine"]?.version ?? null, signing_key: x.cert?.keyId ?? null,
  });
  const fa = flat(a), fb = flat(b);
  const out: { field: string; from: string | number | boolean | null; to: string | number | boolean | null }[] = [];
  for (const k of [...new Set([...Object.keys(fa), ...Object.keys(fb)])]) if (fa[k] !== fb[k]) out.push({ field: k, from: fa[k] ?? null, to: fb[k] ?? null });
  return out;
}

const json = <T>(s: string | null | undefined, fallback: T): T => { try { return s ? (JSON.parse(s) as T) : fallback; } catch { return fallback; } };
const normScope = (s: Scope): Scope => ({ ...(s.host_glob !== undefined ? { host_glob: s.host_glob.trim() } : {}), conditions: (s.conditions ?? []).map((c) => ({ field: c.field, op: c.op, value: c.value })) });

export default defineFeature({
  name: "library",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [
    "library.version_proposed", "library.version_gated", "library.review", "library.owner_changed", "library.tags_changed", "library.severity_set",
    "library.exception_previewed", "library.exception_created", "library.exception_expired", "library.exception_deleted", "library.import", "library.pack_created", "library.pack_enabled", "library.git_export",
  ],
  securityKinds: ["library.owner_changed", "library.severity_set", "library.exception_created", "library.exception_expired", "library.exception_deleted", "library.pack_enabled", "library.git_export"],
  migrations: "migrations",
  routePrefixes: ["/v1/library"],
  api(ctx) {
    return {
      /** The severity override of one rule id (or null). Read by the alert queue; it is keyed by rule id and not carried to a new version. */
      severityOverride(tenant: string, ruleId: string): { level: "critical" | "high" | "medium" | "low"; reason: string; set_by: string } | null {
        const o = ctx.db.prepare("SELECT level, reason, set_by FROM library_severity WHERE tenant_id=? AND rule_id=?").get(tenant, ruleId) as { level: "critical" | "high" | "medium" | "low"; reason: string; set_by: string } | undefined;
        return o ?? null;
      },
    };
  },
  config: {
    maxYamlBytes: { type: "int", default: 65_536, min: 1024, max: 524_288 },
    maxImportRules: { type: "int", default: 25, min: 1, max: 100 },
    maxQueue: { type: "int", default: 50, min: 1, max: 1000 },
    gateTimeoutMs: { type: "int", default: 240_000, min: 5000, max: 900_000 },
    previewTtlSeconds: { type: "int", default: 3600, min: 30, max: 86_400 },
    gitRoots: { type: "list", default: [] },
  },
  register(ctx) {
    const db = ctx.db;
    const principals = new Map<string, Principal>();
    const queue: { tenant: string; id: string }[] = [];
    let pumping = false;
    const who = (p: Principal) => p.person ?? p.label;

    // A version that was queued or running when the process stopped cannot finish: say so rather than leave it "gating" for ever.
    db.prepare("UPDATE library_version SET status='failed', reasons=?, finished_at=? WHERE status IN ('queued','gating')")
      .run(JSON.stringify(["The service restarted while this version was waiting for the gate. Propose it again."]), nowIso());
    db.prepare("UPDATE library_exception SET status='rejected', updated_at=? WHERE status='gating'").run(nowIso());

    /** F7 writes need the analyst role (the route floor) and the `engineer` tag on the person; admins pass. Without the identity feature there are no tags to read. */
    const engineer = (p: Principal) => {
      if (p.role === "admin") return;
      let row: { tags: string; status: string } | undefined;
      try {
        row = db.prepare("SELECT tags, status FROM identity_people WHERE tenant_id=? AND person=?").get(p.tenant, p.person ?? "") as typeof row;
      } catch { return; }
      const tags = json<string[]>(row?.tags, []);
      if (!row || row.status === "disabled" || !tags.includes("engineer")) throw new ServiceError(403, "engineer_required", "Refused. Changing the detection library takes the analyst role and the engineer tag on your person. An admin can add the tag.");
    };

    const rule = (id: string): RuleRow | undefined => db.prepare("SELECT id, title, ring, paused, retired, yaml, created_at, certificate_id FROM rules WHERE id=?").get(id) as RuleRow | undefined;
    const needRule = (id: string): RuleRow => { const r = rule(id); if (!r) throw new ServiceError(404, "not_found", "No such rule."); return r; };
    const ver = (t: string, id: string) => db.prepare("SELECT * FROM library_version WHERE tenant_id=? AND id=?").get(t, id) as VerRow | undefined;
    const needVer = (t: string, id: string): VerRow => { const v = ver(t, id); if (!v) throw new ServiceError(404, "not_found", "No such version."); return v; };
    const rootOf = (t: string, ref: string): string => {
      const v = db.prepare("SELECT root_id FROM library_version WHERE tenant_id=? AND (rule_id=? OR id=?) LIMIT 1").get(t, ref, ref) as { root_id: string } | undefined;
      return v?.root_id ?? ref;
    };
    const certOf = (ruleId: string | null): Cert | null => {
      if (!ruleId) return null;
      const r = db.prepare("SELECT c.json FROM certificates c JOIN rules r ON r.certificate_id=c.id WHERE r.id=?").get(ruleId) as { json: string } | undefined;
      return json<Cert | null>(r?.json, null);
    };
    const ringOf = (ruleId: string | null) => (ruleId ? (rule(ruleId)?.ring ?? null) : null);
    const metaOf = (t: string, root: string) => {
      const m = db.prepare("SELECT owner, tags FROM library_meta WHERE tenant_id=? AND root_id=?").get(t, root) as { owner: string | null; tags: string } | undefined;
      return { owner: m?.owner ?? null, tags: json<string[]>(m?.tags, []) };
    };
    const SEVERITY_LEVELS = ["critical", "high", "medium", "low"] as const;
    const overrideOf = (t: string, ruleId: string) => {
      const o = db.prepare("SELECT level, reason, set_by, set_role, set_at FROM library_severity WHERE tenant_id=? AND rule_id=?").get(t, ruleId) as { level: string; reason: string; set_by: string; set_role: string; set_at: string } | undefined;
      return o ?? null;
    };
    const packsOf = (t: string, ruleId: string): string[] =>
      (db.prepare("SELECT p.name, p.version FROM library_pack_rule r JOIN library_pack p ON p.tenant_id=r.tenant_id AND p.id=r.pack_id WHERE r.tenant_id=? AND r.rule_id=? ORDER BY p.name").all(t, ruleId) as { name: string; version: string }[]).map((x) => `${x.name}@${x.version}`);

    // ------------------------------------------------------------------ versions

    function versionItem(v: VerRow) {
      return {
        id: v.id, version_no: v.version_no, source: v.source, status: v.status, rule_id: v.rule_id, ring: ringOf(v.rule_id), verdict: v.verdict, reasons: json<string[]>(v.reasons, []),
        checks: json<unknown[]>(v.checks, []), metrics: json<Metrics | null>(v.metrics, null), proposed_by: v.proposed_by, note: v.note, created_at: v.created_at, finished_at: v.finished_at,
        yaml_sha256: v.yaml_sha256, parent_rule_id: v.parent_rule_id, exception_id: v.exception_id, dry_run: !!v.dry_run, batch_id: v.batch_id,
      };
    }
    function originItem(r: RuleRow) {
      const cert = certOf(r.id);
      return {
        id: r.id, version_no: 1, source: "core", status: "origin", rule_id: r.id, ring: r.ring, verdict: (cert?.body?.["gate"]?.verdict as string | undefined) ?? null, reasons: (cert?.body?.["gate"]?.reasons as string[] | undefined) ?? [],
        checks: ((cert?.body?.["gate"]?.checks as { name: string; pass: boolean; value: string; threshold: string; detail: string }[] | undefined) ?? []).map((c) => ({ name: String(c.name), pass: !!c.pass, value: String(c.value), threshold: String(c.threshold), detail: String(c.detail) })),
        metrics: compactOfBody(cert?.body), proposed_by: String(cert?.body?.["engine"]?.name ?? "engine"), note: "", created_at: r.created_at, finished_at: r.created_at,
        yaml_sha256: sha256(r.yaml), parent_rule_id: null, exception_id: null, dry_run: false, batch_id: null,
      };
    }
    function versionsOf(t: string, root: string) {
      const rows = db.prepare("SELECT * FROM library_version WHERE tenant_id=? AND root_id=? ORDER BY version_no, created_at").all(t, root) as unknown as VerRow[];
      const origin = rule(root);
      return [...(origin && !rows.some((v) => v.id === root) ? [originItem(origin)] : []), ...rows.map(versionItem)];
    }
    function textOf(t: string, ref: string): { yaml: string; verdict: string | null; metrics: Metrics | null; cert: Cert | null; label: string; root: string } {
      if (ref.startsWith("ver_")) {
        const v = needVer(t, ref);
        return { yaml: v.yaml, verdict: v.verdict, metrics: json<Metrics | null>(v.metrics, null), cert: json<Cert | null>(v.certificate, null), label: v.id, root: v.root_id };
      }
      const r = needRule(ref);
      const cert = certOf(r.id);
      return { yaml: r.yaml, verdict: (cert?.body?.["gate"]?.verdict as string | undefined) ?? null, metrics: compactOfBody(cert?.body), cert, label: r.id, root: rootOf(t, r.id) };
    }
    const diffOf = (t: string, from: string, to: string) => {
      const a = textOf(t, from), b = textOf(t, to);
      const d = lineDiff(a.yaml, b.yaml);
      return { from: a.label, to: b.label, ...d, certificate_changes: certChanges(a, b) };
    };

    function insertVersion(t: string, p: Principal, o: { root: string; parent: string | null; source: string; yaml: string; note: string; dryRun: boolean; batch?: string | null; pack?: string | null; exceptionId?: string | null; refusal?: string[] | null }): string {
      const id = newId("ver");
      const no = ((db.prepare("SELECT COALESCE(MAX(version_no),1) m FROM library_version WHERE tenant_id=? AND root_id=?").get(t, o.root) as { m: number }).m) + (o.source === "import" ? 0 : 1);
      const status = o.refusal ? "invalid" : "queued";
      db.prepare("INSERT INTO library_version (tenant_id, id, root_id, parent_rule_id, version_no, source, yaml, yaml_sha256, note, status, dry_run, reasons, proposed_by, batch_id, pack_name, exception_id, created_at, finished_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
        .run(t, id, o.source === "import" ? id : o.root, o.parent, o.source === "import" ? 1 : no, o.source, o.yaml, sha256(o.yaml), o.note, status, o.dryRun ? 1 : 0, JSON.stringify(o.refusal ?? []), who(p), o.batch ?? null, o.pack ?? null, o.exceptionId ?? null, nowIso(), o.refusal ? nowIso() : null);
      ctx.record(p, "library.version_proposed", id, { root: o.root, parent: o.parent, source: o.source, yaml_sha256: sha256(o.yaml), dry_run: o.dryRun, status, ...(o.exceptionId ? { exception_id: o.exceptionId } : {}) });
      if (!o.refusal) { principals.set(id, p); ctx.store.onCommit(() => { queue.push({ tenant: t, id }); void pump(); }); }
      return id;
    }
    const capQueue = () => { if (queue.length >= ctx.cfg.maxQueue) throw new ServiceError(429, "queue_full", `Not queued. ${queue.length} versions are already waiting for the gate. Try again in a few minutes.`, 60); };

    async function pump() {
      if (pumping) return;
      pumping = true;
      try {
        while (queue.length) {
          const next = queue.shift()!;
          try { await gate(next.tenant, next.id); } catch (err) { settle(next.tenant, next.id, "failed", { reasons: [`The gate job did not finish: ${(err as Error).message.slice(0, 200)}.`] }); }
        }
      } finally { pumping = false; }
    }

    function settle(t: string, id: string, status: string, o: { reasons?: string[]; verdict?: string | null; checks?: unknown[]; metrics?: Metrics | null; certificate?: unknown; ruleId?: string | null }) {
      const v = ver(t, id);
      if (!v) return;
      ctx.store.tx(() => {
        db.prepare("UPDATE library_version SET status=?, verdict=?, reasons=?, checks=?, metrics=?, certificate=?, rule_id=?, finished_at=? WHERE tenant_id=? AND id=?")
          .run(status, o.verdict ?? null, JSON.stringify(o.reasons ?? []), JSON.stringify(o.checks ?? []), o.metrics ? JSON.stringify(o.metrics) : null, o.certificate ? JSON.stringify(o.certificate) : null, o.ruleId ?? null, nowIso(), t, id);
        if (v.exception_id) {
          const e = db.prepare("SELECT status FROM library_exception WHERE tenant_id=? AND id=?").get(t, v.exception_id) as { status: string } | undefined;
          if (e) {
            const next = v.source === "exception_removal" ? (status === "shadow" ? "removed" : "active") : status === "shadow" ? "active" : "rejected";
            db.prepare("UPDATE library_exception SET status=?, rule_id=COALESCE(?, rule_id), updated_at=? WHERE tenant_id=? AND id=?").run(next, v.source === "exception_removal" ? null : (o.ruleId ?? null), nowIso(), t, v.exception_id);
          }
        }
        ctx.record("library", "library.version_gated", o.ruleId ?? id, { version_id: id, status, verdict: o.verdict ?? null, yaml_sha256: v.yaml_sha256, source: v.source, ...(o.ruleId ? { rule_id: o.ruleId } : {}), ...(status === "failed" ? { reason: (o.reasons ?? [])[0] ?? null } : {}) });
      });
      principals.delete(id);
    }

    async function seedsFor(v: VerRow): Promise<{ required: unknown[]; candidates: unknown[] }> {
      const withId = (rows: { id: string; event: object }[]) => rows.map((r) => ({ ...r.event, id: r.id }));
      let required: unknown[] = [];
      if (v.parent_rule_id) {
        try {
          const view = ctx.facade.ruleView(v.parent_rule_id) as { certificate?: Cert | null };
          const ids = (view.certificate?.body?.["incident"]?.seedEventIds as string[] | undefined) ?? [];
          required = withId(ctx.facade.eventsByIds(ids.slice(0, 100)));
        } catch { required = []; }
      }
      let candidates: unknown[] = [];
      if (required.length === 0) {
        try { candidates = withId(ctx.facade.eventsByIds((await ctx.facade.scanSigma(v.yaml, { limit: 50 })).hit_event_ids)); } catch { candidates = []; }
      }
      return { required, candidates };
    }

    async function gate(t: string, id: string) {
      const v = ver(t, id);
      if (!v || v.status !== "queued") return;
      db.prepare("UPDATE library_version SET status='gating' WHERE tenant_id=? AND id=?").run(t, id);
      const p = principals.get(id);
      if (!p) return settle(t, id, "failed", { reasons: ["The proposer's session was not kept; propose the version again."] });
      const { required, candidates } = await seedsFor(v);
      let res: Record<string, any>;
      try {
        res = (await ctx.facade.certifyProposedRule(v.yaml, required as never, { candidates: candidates as never, discover: required.length === 0, seed: 1, budgetMs: ctx.cfg.gateTimeoutMs })) as unknown as Record<string, any>;
      } catch (e) {
        const msg = e instanceof ServiceError ? e.message : (e as Error).message;
        return settle(t, id, "failed", { reasons: [`The certification did not finish: ${msg.slice(0, 240)}. An operator checks the engine and the workers.`] });
      }
      if (res["verdict"] === "unavailable") return settle(t, id, "failed", { reasons: (res["reasons"] as string[]) ?? ["The engine cannot certify."] });
      const common = { reasons: (res["reasons"] as string[]) ?? [], verdict: String(res["verdict"]), checks: (res["checks"] as unknown[]) ?? [], metrics: (res["metrics"] as Metrics | null) ?? null };
      if (res["verdict"] === "invalid") return settle(t, id, "invalid", common);
      if (res["verdict"] !== "shadow") return settle(t, id, "rejected", common);
      const cert = res["certificate"] as Cert | null;
      if (!cert || !res["signed"]) return settle(t, id, "failed", { ...common, reasons: ["The gate passed but the engine produced no signed certificate (no signing key on this host), so the rule cannot enter shadow."] });
      if (v.dry_run) return settle(t, id, "passed", { ...common, certificate: cert });
      const provenance = `library ${v.source} v${v.version_no} of ${v.root_id} proposed by ${v.proposed_by}`.slice(0, 200);
      try {
        ctx.store.tx(() => {
          const made = ctx.facade.importCertifiedRule(cert as never, v.yaml, p, provenance, `library-${id}`);
          db.prepare("UPDATE library_version SET rule_id=? WHERE tenant_id=? AND id=?").run(made.rule_id, t, id);
          if (v.pack_name) addToPack(t, p, v.pack_name, made.rule_id);
          settle(t, id, "shadow", { ...common, certificate: cert, ruleId: made.rule_id });
        });
      } catch (err) {
        const msg = err instanceof ServiceError ? err.message : (err as Error).message;
        settle(t, id, "failed", { ...common, certificate: cert, reasons: [...common.reasons, `The core refused the import: ${msg.slice(0, 240)}`] });
      }
    }

    function addToPack(t: string, p: Principal, name: string, ruleId: string) {
      let pack = db.prepare("SELECT id FROM library_pack WHERE tenant_id=? AND name=? AND version='1'").get(t, name) as { id: string } | undefined;
      if (!pack) {
        pack = { id: newId("pck") };
        db.prepare("INSERT INTO library_pack (tenant_id, id, name, version, enabled, created_by, created_at) VALUES (?,?,?,?,0,?,?)").run(t, pack.id, name, "1", who(p), nowIso());
        ctx.record(p, "library.pack_created", pack.id, { name, version: "1", via: "import" });
      }
      db.prepare("INSERT OR IGNORE INTO library_pack_rule (tenant_id, pack_id, rule_id) VALUES (?,?,?)").run(t, pack.id, ruleId);
    }

    const yamlRefused = (e: unknown): never => {
      if (e instanceof YamlRefusal) throw new ServiceError(e.code === "not_found" ? 404 : 422, e.code, e.message);
      throw e;
    };
    const checkYaml = (yaml: string) => {
      if (Buffer.byteLength(yaml, "utf8") > ctx.cfg.maxYamlBytes) throw new ServiceError(413, "too_large", `Too large. A rule is at most ${ctx.cfg.maxYamlBytes} bytes.`);
      const bad = shapeProblem(yaml, ctx.cfg.maxYamlBytes);
      if (bad) throw new ServiceError(422, "rule_invalid", `Rejected. ${bad}`);
    };

    // ------------------------------------------------------------------ rules

    ctx.route({
      method: "GET", url: "/v1/library/rules", role: "viewer",
      schema: {
        summary: "The detection library: every rule with owner, tags, packs, ring, last hit, four weeks of hits and whether its certificate verifies",
        querystring: sc.obj({ ring: sc.S, tag: sc.S, owner: sc.S, pack: sc.S, technique: sc.S, state: sc.S, q: sc.S, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: sc.S }, []),
        response: { 200: sc.obj({ rules: sc.arr(sc.ruleRow), next_cursor: sc.NS }) },
      },
      handler(req) {
        const t = ctx.tenant(req);
        const qs = req.query as { ring?: string; tag?: string; owner?: string; pack?: string; technique?: string; state?: string; q?: string; limit?: number; cursor?: string };
        const limit = qs.limit ?? 100;
        const offset = qs.cursor ? Number(Buffer.from(qs.cursor, "base64url").toString()) : 0;
        if (!Number.isInteger(offset) || offset < 0) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
        const rows = db.prepare("SELECT id, title, ring, paused, retired, yaml, created_at, certificate_id FROM rules ORDER BY created_at DESC, id DESC").all() as unknown as RuleRow[];
        const since = Date.now() - 28 * DAY;
        const out: Record<string, unknown>[] = [];
        let matched = 0;
        let more = false;
        for (const r of rows) {
          const root = rootOf(t, r.id);
          const meta = metaOf(t, root);
          const packs = packsOf(t, r.id);
          const state = r.retired ? "retired" : r.paused ? "paused" : "active";
          const tech = techniquesOf(r.yaml);
          if (qs.ring && r.ring !== qs.ring) continue;
          if (qs.state && state !== qs.state) continue;
          if (qs.tag && !meta.tags.includes(qs.tag)) continue;
          if (qs.owner && meta.owner !== qs.owner) continue;
          if (qs.pack && !packs.some((x) => x.split("@")[0] === qs.pack)) continue;
          if (qs.technique && !tech.includes(qs.technique.toUpperCase())) continue;
          if (qs.q && !`${r.title ?? ""} ${r.id}`.toLowerCase().includes(qs.q.toLowerCase())) continue;
          if (matched++ < offset) continue;
          if (out.length >= limit) { more = true; break; }
          const hits = (db.prepare("SELECT ts FROM rule_hits WHERE rule_id=? AND ts>=?").all(r.id, new Date(since).toISOString()) as { ts: string }[]);
          const weeks = [0, 0, 0, 0];
          for (const h of hits) weeks[3 - Math.min(3, Math.floor((Date.now() - Date.parse(h.ts)) / (7 * DAY)))]!++;
          const last = (db.prepare("SELECT MAX(ts) m FROM rule_hits WHERE rule_id=?").get(r.id) as { m: string | null }).m;
          let verified = false;
          try { verified = (ctx.facade.ruleView(r.id) as { certificate_verified?: boolean }).certificate_verified === true; } catch { verified = false; }
          const chain = db.prepare("SELECT version_no, rule_id FROM library_version WHERE tenant_id=? AND rule_id=?").get(t, r.id) as { version_no: number } | undefined;
          const count = (db.prepare("SELECT COUNT(*) c FROM library_version WHERE tenant_id=? AND root_id=? AND status='shadow'").get(t, root) as { c: number }).c + (rule(root) ? 1 : 0);
          out.push({ id: r.id, title: r.title, ring: r.ring, state, owner: meta.owner, tags: meta.tags, packs, techniques: tech, last_hit: last, hits_4w: weeks, certificate_verified: verified, version_no: chain?.version_no ?? 1, versions: count, imported: !!chain && chain.version_no === 1 && !rule(root), created_at: r.created_at });
        }
        return { rules: out, next_cursor: more ? Buffer.from(String(offset + out.length)).toString("base64url") : null };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/library/rules/:id", role: "viewer",
      schema: {
        summary: "One rule in the library: definition, certificate, versions, exceptions, reviews, owner, tags and packs",
        params: sc.idParam,
        response: {
          200: sc.obj({
            id: sc.S, title: sc.NS, ring: sc.S, state: sc.S, yaml: sc.S, yaml_sha256: sc.S, root_id: sc.S, rule_level: sc.NS, severity_override: { type: ["object", "null"], additionalProperties: false, properties: { level: sc.S, reason: sc.S, set_by: sc.S, set_role: sc.S, set_at: sc.S } }, owner: sc.NS, tags: sc.arr(sc.S), packs: sc.arr(sc.S), techniques: sc.arr(sc.S),
            certificate: sc.obj({ verified: sc.B, check: sc.S, key_id: sc.NS, body_sha256: sc.NS, verdict: sc.NS, engine_version: sc.NS, signed_at: sc.NS, metrics: sc.metrics, ads_url: sc.S }),
            versions: sc.arr(sc.version), exceptions: sc.arr(sc.exception), reviews: sc.arr(sc.review), review_summary: sc.reviewSummary,
            links: sc.obj({ rule: sc.S, export: sc.S, overlap: sc.S, verify: sc.S }),
          }),
        },
      },
      handler(req) {
        const t = ctx.tenant(req);
        const r = needRule((req.params as { id: string }).id);
        const root = rootOf(t, r.id);
        const view = ctx.facade.ruleView(r.id, ctx.principal(req).role) as { certificate?: Cert | null; certificate_verified?: boolean; certificate_check?: string };
        const cert = view.certificate ?? null;
        const meta = metaOf(t, root);
        return {
          id: r.id, title: r.title, ring: r.ring, state: r.retired ? "retired" : r.paused ? "paused" : "active", yaml: r.yaml, yaml_sha256: sha256(r.yaml), root_id: root, rule_level: yamlField(r.yaml, "level")?.toLowerCase() ?? null, severity_override: overrideOf(t, r.id), owner: meta.owner, tags: meta.tags, packs: packsOf(t, r.id), techniques: techniquesOf(r.yaml),
          certificate: { verified: view.certificate_verified === true, check: String(view.certificate_check ?? ""), key_id: cert?.keyId ?? null, body_sha256: cert?.bodySha256 ?? null, verdict: (cert?.body?.["gate"]?.verdict as string | undefined) ?? null, engine_version: (cert?.body?.["engine"]?.version as string | undefined) ?? null, signed_at: (cert?.body?.["time"] as string | undefined) ?? null, metrics: compactOfBody(cert?.body), ads_url: `/v1/rules/${r.id}/ads` },
          versions: versionsOf(t, root), exceptions: excList(t, root), ...reviewsOf(t, root),
          links: { rule: `#/detections/${r.id}`, export: `#/exports/${r.id}`, overlap: `#/algebra/${r.id}`, verify: `#/detections/${r.id}` },
        };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/library/rules/:id/versions", role: "viewer",
      schema: { summary: "The version chain of a rule, each with the gate's verdict, reasons and metrics", params: sc.idParam, response: { 200: sc.obj({ root_id: sc.S, versions: sc.arr(sc.version) }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        if (!rule(id) && !ver(t, id)) throw new ServiceError(404, "not_found", "No such rule.");
        const root = rootOf(t, id);
        return { root_id: root, versions: versionsOf(t, root) };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/library/rules/:id/diff", role: "viewer",
      schema: {
        summary: "Line diff of two versions' Sigma YAML, with the certificate fields that changed",
        description: "`from` and `to` are rule ids or version ids (ver_...) of the same chain. Default: the rule's previous version to this one.",
        params: sc.idParam, querystring: sc.obj({ from: sc.S, to: sc.S }, []), response: { 200: sc.diff },
      },
      handler(req) {
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        const q = req.query as { from?: string; to?: string };
        const root = rootOf(t, id);
        const chain = versionsOf(t, root);
        const to = q.to ?? id;
        let from = q.from;
        if (!from) {
          const i = chain.findIndex((x) => x.id === to || x.rule_id === to);
          if (i < 1) throw new ServiceError(400, "rejected", "Rejected. This version has no previous version; give from=.");
          from = chain[i - 1]!.id;
        }
        for (const ref of [from, to]) {
          if (rootOf(t, ref) !== root) throw new ServiceError(400, "not_same_chain", "Rejected. The two versions are not in the same chain.");
          if (!ref.startsWith("ver_") && !rule(ref)) throw new ServiceError(404, "not_found", "No such rule.");
        }
        return diffOf(t, from, to);
      },
    });

    ctx.route({
      method: "GET", url: "/v1/library/versions/:id", role: "viewer",
      schema: { summary: "One proposed version: its status, the gate's verdict and metrics, and the diff against the version it edits", params: sc.idParam, response: { 200: sc.obj({ version: sc.version, previous: { anyOf: [sc.version, { type: "null" }] }, diff: { anyOf: [sc.diff, { type: "null" }] } }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const v = needVer(t, (req.params as { id: string }).id);
        const parent = v.parent_rule_id ? rule(v.parent_rule_id) : undefined;
        const prevVer = v.parent_rule_id ? (db.prepare("SELECT * FROM library_version WHERE tenant_id=? AND rule_id=?").get(t, v.parent_rule_id) as VerRow | undefined) : undefined;
        return {
          version: versionItem(v), previous: parent ? (prevVer ? versionItem(prevVer) : originItem(parent)) : null,
          diff: parent ? diffOf(t, prevVer?.id ?? parent.id, v.id) : null,
        };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/library/rules/:id/versions", role: "analyst",
      schema: {
        summary: "Propose an edited version of a rule (engineer)",
        description: "The edited Sigma YAML becomes a new version that runs through the engine's gate as a job: negative selection on the benign training events, fresh variants with a held-out family, the benign holdout, and certification. Only a version the gate releases enters shadow (through the core's import door); a rejected version is kept with its verdict. The answer is 202; poll GET /v1/library/versions/:id. `dry_run` runs the gate and imports nothing.",
        params: sc.idParam,
        body: sc.obj({ yaml: { type: "string", minLength: 20, maxLength: 524_288 }, note: { type: "string", maxLength: 500 }, dry_run: sc.B }, ["yaml"]),
        response: { 202: sc.obj({ version_id: sc.S, version_no: sc.I, status: sc.S, root_id: sc.S }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const parent = needRule((req.params as { id: string }).id);
        const b = req.body as { yaml: string; note?: string; dry_run?: boolean };
        checkYaml(b.yaml);
        const sha = sha256(b.yaml);
        if (sha === sha256(parent.yaml)) throw new ServiceError(409, "no_change", "Not proposed. The text is the same as this version's.");
        const held = rule("mth-" + sha.slice(0, 12));
        if (held) throw new ServiceError(409, "already_held", `Not proposed. The service already holds this text as ${held.id}.`);
        const open = db.prepare("SELECT id FROM library_version WHERE tenant_id=? AND yaml_sha256=? AND status IN ('queued','gating')").get(t, sha) as { id: string } | undefined;
        if (open) throw new ServiceError(409, "already_queued", `Not proposed. This text is already waiting for the gate as ${open.id}.`);
        capQueue();
        const root = rootOf(t, parent.id);
        const id = ctx.store.tx(() => insertVersion(t, p, { root, parent: parent.id, source: "edit", yaml: b.yaml, note: b.note ?? "", dryRun: !!b.dry_run }));
        reply.status(202);
        return { version_id: id, version_no: ver(t, id)!.version_no, status: "queued", root_id: root };
      },
    });

    // ------------------------------------------------------------------ owner, tags, severity override, reviews

    const upsertMeta = (t: string, root: string, p: Principal, patch: { owner?: string | null; tags?: string[] }) => {
      const cur = metaOf(t, root);
      db.prepare("INSERT OR REPLACE INTO library_meta (tenant_id, root_id, owner, tags, updated_by, updated_at) VALUES (?,?,?,?,?,?)")
        .run(t, root, patch.owner !== undefined ? patch.owner : cur.owner, JSON.stringify(patch.tags ?? cur.tags), who(p), nowIso());
      return cur;
    };
    const ownerBody = sc.obj({ owner: { type: ["string", "null"], maxLength: 80 } });
    ctx.route({
      method: "POST", url: "/v1/library/rules/:id/owner", role: "analyst",
      schema: { summary: "Set the owner of a rule's whole version chain (engineer)", params: sc.idParam, body: ownerBody, response: { 200: sc.obj({ root_id: sc.S, owner: sc.NS }) } },
      handler(req) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const r = needRule((req.params as { id: string }).id);
        const owner = ((req.body as { owner: string | null }).owner ?? "").trim() || null;
        const root = rootOf(t, r.id);
        ctx.store.tx(() => { const before = upsertMeta(t, root, p, { owner }); ctx.record(p, "library.owner_changed", root, { rule_id: r.id, from: before.owner, to: owner }); });
        return { root_id: root, owner };
      },
    });
    ctx.route({
      method: "POST", url: "/v1/library/rules/:id/severity", role: "approver",
      schema: {
        summary: "Set or clear the severity override of one rule (approver; once people exist, a signed-in person with a passkey confirmation)",
        description: "Alert severity is the rule's own Sigma level. An override changes it for alerts made afterwards, and is kept here, outside the rule text, so the rule's hash and certificate stay valid. It belongs to this rule id only: a new version of the rule does not inherit it. Send level null to clear it. A reason is required.",
        params: sc.idParam,
        body: sc.obj({ level: { type: ["string", "null"], enum: [...SEVERITY_LEVELS, null] }, reason: { type: "string", minLength: 8, maxLength: 500 } }),
        response: { 200: sc.obj({ rule_id: sc.S, level: sc.NS, reason: sc.S, set_by: sc.S, set_role: sc.S, set_at: sc.S }) },
      },
      async handler(req) {
        const p = ctx.principal(req);
        const t = ctx.tenant(req);
        const r = needRule((req.params as { id: string }).id);
        const b = req.body as { level: string | null; reason: string };
        // Once people exist this takes a signed-in person with a fresh passkey confirmation bound to this rule's text (an API key is refused).
        const su = await ctx.auth.stepUp("library.severity", p, { ruleId: r.id, req });
        if (!su.ok) throw new ServiceError(su.status, su.code, su.message);
        const reason = b.reason.trim();
        if (reason.length < 8) throw new ServiceError(400, "rejected", "Rejected. Give a reason of at least 8 characters, so the next person knows why the severity was changed.");
        const at = nowIso();
        return ctx.store.tx(() => {
          const before = overrideOf(t, r.id);
          if (b.level === null && !before) throw new ServiceError(409, "nothing_to_clear", "Not changed. This rule has no severity override to clear.");
          if (b.level === null) db.prepare("DELETE FROM library_severity WHERE tenant_id=? AND rule_id=?").run(t, r.id);
          else db.prepare("INSERT OR REPLACE INTO library_severity (tenant_id, rule_id, level, reason, set_by, set_role, set_at) VALUES (?,?,?,?,?,?,?)").run(t, r.id, b.level, reason, who(p), p.role, at);
          ctx.record(p, "library.severity_set", r.id, { rule_id: r.id, rule_level: yamlField(r.yaml, "level"), from: before?.level ?? null, to: b.level, reason, role: p.role });
          return { rule_id: r.id, level: b.level, reason, set_by: who(p), set_role: p.role, set_at: at };
        });
      },
    });
    ctx.route({
      method: "POST", url: "/v1/library/rules/:id/tags", role: "analyst",
      schema: { summary: "Set the tags of a rule's whole version chain (engineer)", params: sc.idParam, body: sc.obj({ tags: { type: "array", maxItems: 20, items: { type: "string", maxLength: 40 } } }), response: { 200: sc.obj({ root_id: sc.S, tags: sc.arr(sc.S) }) } },
      handler(req) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const r = needRule((req.params as { id: string }).id);
        const tags = [...new Set((req.body as { tags: string[] }).tags.map((x) => x.trim().toLowerCase()))].sort();
        for (const x of tags) if (!TAG.test(x)) throw new ServiceError(400, "rejected", `Rejected. The tag ${JSON.stringify(x.slice(0, 40))} must be lowercase letters, digits and . _ : - (1 to 40 characters).`);
        const root = rootOf(t, r.id);
        ctx.store.tx(() => { const before = upsertMeta(t, root, p, { tags }); ctx.record(p, "library.tags_changed", root, { rule_id: r.id, from: before.tags, to: tags }); });
        return { root_id: root, tags };
      },
    });

    function reviewsOf(t: string, root: string) {
      const rows = db.prepare("SELECT id, target, reviewer, verdict, note, at FROM library_review WHERE tenant_id=? AND root_id=? ORDER BY at, id").all(t, root) as { id: string; target: string; reviewer: string; verdict: string; note: string; at: string }[];
      const latest = new Map<string, (typeof rows)[number]>();
      for (const r of rows) latest.set(`${r.reviewer}|${r.target}`, r);
      const l = [...latest.values()];
      return { reviews: rows, review_summary: { approvals: l.filter((x) => x.verdict === "approve").length, change_requests: l.filter((x) => x.verdict === "request_changes").length, latest: l.map((x) => ({ reviewer: x.reviewer, verdict: x.verdict, target: x.target, at: x.at })) } };
    }
    ctx.route({
      method: "GET", url: "/v1/library/rules/:id/reviews", role: "viewer",
      schema: { summary: "Review history of a rule's versions (advice only: enforcement approval stays with the core's two-person rule)", params: sc.idParam, response: { 200: sc.obj({ reviews: sc.arr(sc.review), review_summary: sc.reviewSummary }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        if (!rule(id) && !ver(t, id)) throw new ServiceError(404, "not_found", "No such rule.");
        return reviewsOf(t, rootOf(t, id));
      },
    });
    ctx.route({
      method: "POST", url: "/v1/library/rules/:id/reviews", role: "analyst",
      schema: {
        summary: "Review a version: approve or request changes (engineer, never your own proposal)",
        description: "A review is advice recorded in the ledger. It does not promote anything: the ring changes only through the core's approvals.",
        params: sc.idParam,
        body: sc.obj({ target: { type: "string", maxLength: 80 }, verdict: { type: "string", enum: ["approve", "request_changes"] }, note: { type: "string", maxLength: 1000 } }, ["verdict"]),
        response: { 201: sc.review },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        const b = req.body as { target?: string; verdict: "approve" | "request_changes"; note?: string };
        if (!rule(id) && !ver(t, id)) throw new ServiceError(404, "not_found", "No such rule.");
        const root = rootOf(t, id);
        const target = b.target ?? id;
        if (rootOf(t, target) !== root || (!target.startsWith("ver_") && !rule(target)) || (target.startsWith("ver_") && !ver(t, target))) throw new ServiceError(400, "rejected", "Rejected. The target is not a version of this rule.");
        const proposal = target.startsWith("ver_") ? ver(t, target) : (db.prepare("SELECT * FROM library_version WHERE tenant_id=? AND rule_id=?").get(t, target) as VerRow | undefined);
        if (proposal && proposal.proposed_by === who(p)) throw new ServiceError(409, "self_review", "Refused. You proposed this version, so someone else reviews it.");
        const row = { id: newId("rev"), target, reviewer: who(p), verdict: b.verdict, note: (b.note ?? "").trim(), at: nowIso() };
        ctx.store.tx(() => {
          db.prepare("INSERT INTO library_review (tenant_id, id, root_id, target, reviewer, verdict, note, at) VALUES (?,?,?,?,?,?,?,?)").run(t, row.id, root, target, row.reviewer, row.verdict, row.note, row.at);
          ctx.record(p, "library.review", target, { review_id: row.id, root, verdict: row.verdict, note_sha256: sha256(row.note) });
        });
        reply.status(201);
        return row;
      },
    });

    // ------------------------------------------------------------------ exceptions

    function excItem(e: ExcRow) {
      const scope = json<Scope>(e.scope, {});
      return {
        id: e.id, rule_id: e.parent_rule_id, parent_rule_id: e.parent_rule_id, version_id: e.version_id, applied_in_rule_id: e.rule_id, status: e.status,
        scope: { host_glob: scope.host_glob ?? null, conditions: scope.conditions ?? [] }, reason: e.reason, expires_at: e.expires_at, hidden_at_preview: e.hidden_at_preview,
        created_by: e.created_by, created_at: e.created_at, needs_removal: e.status === "expired",
      };
    }
    function excList(t: string, root: string) {
      return (db.prepare("SELECT * FROM library_exception WHERE tenant_id=? AND root_id=? ORDER BY created_at DESC").all(t, root) as unknown as ExcRow[]).map(excItem);
    }
    ctx.route({
      method: "GET", url: "/v1/library/exceptions", role: "viewer",
      schema: { summary: "Exceptions (allowlist entries), optionally of one rule's chain", querystring: sc.obj({ rule_id: sc.S, status: sc.S }, []), response: { 200: sc.obj({ exceptions: sc.arr(sc.exception) }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const q = req.query as { rule_id?: string; status?: string };
        let rows = (db.prepare("SELECT * FROM library_exception WHERE tenant_id=? ORDER BY created_at DESC LIMIT 500").all(t) as unknown as ExcRow[]);
        if (q.rule_id) { const root = rootOf(t, q.rule_id); rows = rows.filter((r) => r.root_id === root); }
        if (q.status) rows = rows.filter((r) => r.status === q.status);
        return { exceptions: rows.map(excItem) };
      },
    });

    const excBody = { type: "object", additionalProperties: false, required: ["rule_id", "scope"], properties: { rule_id: { type: "string", maxLength: 80 }, scope: sc.scopeBody } } as const;
    ctx.route({
      method: "POST", url: "/v1/library/exceptions/preview", role: "analyst",
      schema: {
        summary: "Preview what an exception would hide, over the stored history (engineer)",
        description: "Runs the rule and the rule-with-exception over every stored event through the core's exact scan and reports the hits the exception would remove. The scan fails closed (409 scan_incomplete). The answer carries a `preview_id` that creating the exception requires, valid for the configured time and only for the person who asked.",
        body: excBody, response: { 200: sc.preview },
      },
      async handler(req) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const b = req.body as { rule_id: string; scope: Scope };
        const r = needRule(b.rule_id);
        if (r.retired) throw new ServiceError(409, "retired", "Not previewed. This rule is retired.");
        const scope = normScope(b.scope);
        let edited: string;
        try { edited = addException(r.yaml, "000000000000", scope); } catch (e) { return yamlRefused(e); }
        const before = await ctx.facade.scanSigma(r.yaml, { limit: 5000 });
        const after = await ctx.facade.scanSigma(edited, { limit: 5000, toSeq: before.through_seq });
        const complete = !before.truncated && !after.truncated;
        const kept = new Set(after.hit_event_ids);
        const hiddenIds = complete ? before.hit_event_ids.filter((x) => !kept.has(x)) : [];
        const hidden = before.hits - after.hits;
        let alerts: number | null = null;
        let alertsNote = "The alerts feature is not loaded, so no alert counts are given.";
        if (complete) {
          try {
            const seen = new Set<string>();
            for (let i = 0; i < hiddenIds.length; i += 400) {
              const ids = hiddenIds.slice(i, i + 400);
              for (const a of db.prepare(`SELECT DISTINCT h.alert_id FROM alerts_hit h JOIN alerts_alert a ON a.tenant_id=h.tenant_id AND a.id=h.alert_id WHERE h.tenant_id=? AND a.rule_id=? AND h.event_id IN (${ids.map(() => "?").join(",")})`).all(t, r.id, ...ids) as { alert_id: string }[]) seen.add(a.alert_id);
            }
            alerts = seen.size;
            alertsNote = "Alerts of this rule that contain at least one event the exception would hide.";
          } catch { alerts = null; }
        } else alertsNote = "Too many hits to list every one, so alert counts are not given.";
        const id = newId("prv");
        const at = nowIso();
        const expires = new Date(Date.now() + ctx.cfg.previewTtlSeconds * 1000).toISOString();
        ctx.store.tx(() => {
          db.prepare("INSERT INTO library_preview (tenant_id, id, rule_id, scope, scope_sha256, yaml_sha256, hits_before, hits_after, hidden, through_seq, created_by, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)")
            .run(t, id, r.id, JSON.stringify(scope), sha256(JSON.stringify(scope)), sha256(r.yaml), before.hits, after.hits, hidden, before.through_seq, who(p), at);
          ctx.record(p, "library.exception_previewed", id, { rule_id: r.id, scope_sha256: sha256(JSON.stringify(scope)), hits_before: before.hits, hidden, through_seq: before.through_seq });
        });
        return {
          preview_id: id, rule_id: r.id, expires_at: expires, through_seq: before.through_seq, hits_before: before.hits, hits_after: after.hits, hidden, complete, hidden_event_ids: hiddenIds.slice(0, 20),
          alerts_hidden: alerts, alerts_note: alertsNote, note: "Saving the exception makes a new version of the rule. That version runs the gate like any other change and enters shadow only if it passes.",
        };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/library/exceptions", role: "analyst",
      schema: {
        summary: "Create an exception as a new gated version of the rule (engineer; needs a preview)",
        description: "Takes a `preview_id` from /exceptions/preview (yours, unused, unexpired). The exception becomes a named selection and `and not` in a new version of the rule's text, which runs through the engine's gate. It is `active` only when that version enters shadow; if the gate rejects it the exception is `rejected` and nothing changed. `expires_at` is at most 90 days away (default 30).",
        body: sc.obj({ preview_id: { type: "string", maxLength: 40 }, reason: { type: "string", minLength: 3, maxLength: 300 }, expires_at: { type: "string", maxLength: 40 } }, ["preview_id", "reason"]),
        response: { 202: sc.obj({ exception_id: sc.S, version_id: sc.S, status: sc.S, hidden_at_preview: sc.I, expires_at: sc.S }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const b = req.body as { preview_id: string; reason: string; expires_at?: string };
        const pv = db.prepare("SELECT * FROM library_preview WHERE tenant_id=? AND id=?").get(t, b.preview_id) as { rule_id: string; scope: string; yaml_sha256: string; hidden: number; created_by: string; created_at: string; used: number } | undefined;
        if (!pv) throw new ServiceError(409, "preview_required", "Not created. Preview the exception first: POST /v1/library/exceptions/preview, then use its preview_id.");
        if (pv.created_by !== who(p)) throw new ServiceError(403, "preview_not_yours", "Refused. That preview was made by someone else. Preview it yourself, so you saw what it hides.");
        if (pv.used) throw new ServiceError(409, "preview_used", "Not created. That preview was already used. Preview again.");
        if (Date.now() - Date.parse(pv.created_at) > ctx.cfg.previewTtlSeconds * 1000) throw new ServiceError(409, "preview_expired", "Not created. That preview expired. Preview again, so the hidden count is current.");
        const r = needRule(pv.rule_id);
        if (sha256(r.yaml) !== pv.yaml_sha256) throw new ServiceError(409, "preview_stale", "Not created. The rule changed since the preview.");
        const expires = b.expires_at ? Date.parse(b.expires_at) : Date.now() + 30 * DAY;
        if (!Number.isFinite(expires) || expires <= Date.now() || expires > Date.now() + 90 * DAY) throw new ServiceError(400, "rejected", "Rejected. expires_at must be in the future and at most 90 days away.");
        capQueue();
        const scope = json<Scope>(pv.scope, {});
        const excId = newId("exc");
        let edited: string;
        try { edited = addException(r.yaml, excId.slice(4), scope); } catch (e) { return yamlRefused(e); }
        checkYaml(edited);
        const sha = sha256(edited);
        const held = rule("mth-" + sha.slice(0, 12));
        if (held) throw new ServiceError(409, "already_held", `Not created. The service already holds this text as ${held.id}.`);
        const root = rootOf(t, r.id);
        const vid = ctx.store.tx(() => {
          const id = insertVersion(t, p, { root, parent: r.id, source: "exception", yaml: edited, note: `exception ${excId}: ${b.reason}`.slice(0, 500), dryRun: false, exceptionId: excId });
          db.prepare("INSERT INTO library_exception (tenant_id, id, root_id, parent_rule_id, scope, reason, expires_at, status, version_id, hidden_at_preview, preview_id, created_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
            .run(t, excId, root, r.id, JSON.stringify(scope), b.reason.trim(), new Date(expires).toISOString(), "gating", id, pv.hidden, b.preview_id, who(p), nowIso(), nowIso());
          db.prepare("UPDATE library_preview SET used=1 WHERE tenant_id=? AND id=?").run(t, b.preview_id);
          ctx.record(p, "library.exception_created", excId, { rule_id: r.id, version_id: id, scope_sha256: sha256(pv.scope), hidden_at_preview: pv.hidden, expires_at: new Date(expires).toISOString(), reason_sha256: sha256(b.reason) });
          return id;
        });
        reply.status(202);
        return { exception_id: excId, version_id: vid, status: "gating", hidden_at_preview: pv.hidden, expires_at: new Date(expires).toISOString() };
      },
    });

    ctx.route({
      method: "DELETE", url: "/v1/library/exceptions/:id", role: "analyst",
      schema: {
        summary: "Remove an exception by proposing a version of the rule without it (engineer)",
        description: "Removing an exception is a new version too: the rule text without the exception runs through the gate and enters shadow only if it passes.",
        params: sc.idParam, response: { 202: sc.obj({ exception_id: sc.S, version_id: sc.S, status: sc.S }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const e = db.prepare("SELECT * FROM library_exception WHERE tenant_id=? AND id=?").get(t, (req.params as { id: string }).id) as ExcRow | undefined;
        if (!e) throw new ServiceError(404, "not_found", "No such exception.");
        if (e.status !== "active" && e.status !== "expired") throw new ServiceError(409, "not_removable", `Not removed. The exception is ${e.status}.`);
        const carrier = e.rule_id ? rule(e.rule_id) : undefined;
        if (!carrier) throw new ServiceError(409, "not_removable", "Not removed. The version carrying the exception is not in the service.");
        let edited: string;
        try { edited = removeException(carrier.yaml, e.id.slice(4)); } catch (err) { return yamlRefused(err); }
        const held = rule("mth-" + sha256(edited).slice(0, 12));
        capQueue();
        const vid = ctx.store.tx(() => {
          const id = insertVersion(t, p, { root: e.root_id, parent: carrier.id, source: "exception_removal", yaml: edited, note: `remove exception ${e.id}`, dryRun: false, exceptionId: e.id });
          db.prepare("UPDATE library_exception SET status='removing', updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), t, e.id);
          ctx.record(p, "library.exception_deleted", e.id, { rule_id: carrier.id, version_id: id, already_held: held?.id ?? null });
          return id;
        });
        reply.status(202);
        return { exception_id: e.id, version_id: vid, status: "removing" };
      },
    });

    ctx.jobs.every("expire-exceptions", 300, () => {
      const rows = db.prepare("SELECT tenant_id, id, parent_rule_id FROM library_exception WHERE status='active' AND expires_at<?").all(nowIso()) as { tenant_id: string; id: string; parent_rule_id: string }[];
      for (const e of rows) {
        ctx.store.tx(() => {
          db.prepare("UPDATE library_exception SET status='expired', updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), e.tenant_id, e.id);
          ctx.record("library", "library.exception_expired", e.id, { rule_id: e.parent_rule_id });
        });
      }
    });

    // ------------------------------------------------------------------ import

    /** All the rule text one import request may carry, in characters (each rule is also capped by maxYamlBytes and a per-line limit). */
    const IMPORT_TEXT_MAX = 1_048_576;
    const importRow = (index: number, v: { status: string; id?: string | null; rule_id?: string | null; yaml?: string; reasons?: string[] }) => ({ index, status: v.status, version_id: v.id ?? null, rule_id: v.rule_id ?? null, title: v.yaml ? yamlField(v.yaml, "title") : null, reasons: v.reasons ?? [] });
    ctx.route({
      method: "POST", url: "/v1/library/import", role: "analyst",
      schema: {
        summary: "Import Sigma rules: each is parsed, size-capped and run through the gate (engineer)",
        description: "Give `rules` (an array of Sigma YAML texts) or `yaml` (one or more documents separated by --- lines). Each rule is checked for shape and size, parsed by the engine, and run through the gate; a rule that passes enters shadow as an imported rule with its certificate, through the core's import door. Per-rule results come back at once (status `queued`, `invalid` or `duplicate`); poll GET /v1/library/import/:batch for the verdicts. `dry_run` runs the gate and imports nothing. `pack` adds each imported rule to a pack of that name.",
        body: sc.obj({ yaml: { type: "string", maxLength: 524_288 }, rules: { type: "array", maxItems: 100, items: { type: "string", maxLength: 524_288 } }, dry_run: sc.B, pack: { type: "string", pattern: "^[a-z0-9][a-z0-9 ._-]{1,63}$" }, note: { type: "string", maxLength: 500 } }, []),
        response: { 202: sc.obj({ batch_id: sc.S, dry_run: sc.B, results: sc.arr(sc.importResult) }) },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const b = req.body as { yaml?: string; rules?: string[]; dry_run?: boolean; pack?: string; note?: string };
        if ((b.yaml === undefined) === (b.rules === undefined)) throw new ServiceError(400, "rejected", "Rejected. Give either yaml or rules.");
        const docs = b.rules ? b.rules.map((x) => x.replace(/\r\n?/g, "\n")) : splitDocuments(b.yaml!);
        if (!docs.length) throw new ServiceError(400, "rejected", "Rejected. No rule found in the text.");
        if (docs.reduce((n, d) => n + d.length, 0) > IMPORT_TEXT_MAX) throw new ServiceError(413, "too_large", `Too large. One import takes at most ${IMPORT_TEXT_MAX} characters of rule text in all.`);
        if (docs.length > ctx.cfg.maxImportRules) throw new ServiceError(413, "too_many", `Too many. One import takes at most ${ctx.cfg.maxImportRules} rules; this has ${docs.length}.`);
        const fresh = docs.filter((d) => !shapeProblem(d, ctx.cfg.maxYamlBytes)).length;
        if (queue.length + fresh > ctx.cfg.maxQueue) capQueue();
        const batch = newId("bat");
        const results: ReturnType<typeof importRow>[] = [];
        const seen = new Set<string>();
        ctx.store.tx(() => {
          docs.forEach((yaml, i) => {
            const sha = sha256(yaml);
            const held = rule("mth-" + sha.slice(0, 12));
            if (held) return void results.push(importRow(i, { status: "duplicate", rule_id: held.id, yaml, reasons: [`The service already holds this text as ${held.id}.`] }));
            if (seen.has(sha)) return void results.push(importRow(i, { status: "duplicate", yaml, reasons: ["This text appears twice in the import."] }));
            seen.add(sha);
            const bad = shapeProblem(yaml, ctx.cfg.maxYamlBytes);
            const id = insertVersion(t, p, { root: "import", parent: null, source: "import", yaml: bad ? yaml.slice(0, ctx.cfg.maxYamlBytes) : yaml, note: b.note ?? "", dryRun: !!b.dry_run, batch, pack: b.pack ?? null, refusal: bad ? [`Rejected. ${bad}`] : null });
            results.push(importRow(i, { status: bad ? "invalid" : "queued", id, yaml, reasons: bad ? [`Rejected. ${bad}`] : [] }));
          });
          ctx.record(p, "library.import", batch, { count: docs.length, queued: results.filter((r) => r.status === "queued").length, invalid: results.filter((r) => r.status === "invalid").length, duplicates: results.filter((r) => r.status === "duplicate").length, dry_run: !!b.dry_run, pack: b.pack ?? null, sha256: docs.map(sha256) });
        });
        reply.status(202);
        return { batch_id: batch, dry_run: !!b.dry_run, results };
      },
    });
    ctx.route({
      method: "GET", url: "/v1/library/import/:id", role: "viewer",
      schema: { summary: "The per-rule verdicts of an import batch", params: sc.idParam, response: { 200: sc.obj({ batch_id: sc.S, done: sc.B, results: sc.arr(sc.obj({ index: sc.I, title: sc.NS, status: sc.S, version: sc.version })) }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        const rows = db.prepare("SELECT * FROM library_version WHERE tenant_id=? AND batch_id=? ORDER BY created_at, id").all(t, id) as unknown as VerRow[];
        if (!rows.length) throw new ServiceError(404, "not_found", "No such import.");
        return { batch_id: id, done: rows.every((r) => !["queued", "gating"].includes(r.status)), results: rows.map((r, i) => ({ index: i, title: yamlField(r.yaml, "title"), status: r.status, version: versionItem(r) })) };
      },
    });

    // ------------------------------------------------------------------ packs

    const packItem = (r: { id: string; name: string; version: string; enabled: number; created_by: string; created_at: string; n: number }) => ({ id: r.id, name: r.name, version: r.version, enabled: !!r.enabled, rules: r.n, created_by: r.created_by, created_at: r.created_at });
    const packRows = (t: string, id?: string) => db.prepare(`SELECT p.id, p.name, p.version, p.enabled, p.created_by, p.created_at, (SELECT COUNT(*) FROM library_pack_rule r WHERE r.tenant_id=p.tenant_id AND r.pack_id=p.id) n FROM library_pack p WHERE p.tenant_id=?${id ? " AND p.id=?" : ""} ORDER BY p.name, p.version`).all(...(id ? [t, id] : [t])) as Parameters<typeof packItem>[0][];
    ctx.route({
      method: "GET", url: "/v1/library/packs", role: "viewer",
      schema: { summary: "Packs: named, versioned groups of rules", response: { 200: sc.obj({ packs: sc.arr(sc.packItem) }) } },
      handler(req) { return { packs: packRows(ctx.tenant(req)).map(packItem) }; },
    });
    ctx.route({
      method: "GET", url: "/v1/library/packs/:id", role: "viewer",
      schema: { summary: "One pack with its rules and their rings", params: sc.idParam, response: { 200: sc.obj({ pack: sc.packItem, rules: sc.arr(sc.obj({ id: sc.S, title: sc.NS, ring: sc.NS })) }) } },
      handler(req) {
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        const [p] = packRows(t, id);
        if (!p) throw new ServiceError(404, "not_found", "No such pack.");
        const ids = (db.prepare("SELECT rule_id FROM library_pack_rule WHERE tenant_id=? AND pack_id=? ORDER BY rule_id").all(t, id) as { rule_id: string }[]).map((x) => x.rule_id);
        return { pack: packItem(p), rules: ids.map((r) => ({ id: r, title: rule(r)?.title ?? null, ring: rule(r)?.ring ?? null })) };
      },
    });
    ctx.route({
      method: "POST", url: "/v1/library/packs", role: "analyst",
      schema: {
        summary: "Create a pack of existing rules (engineer)", description: "A pack groups rules so they can be listed and exported together. It does not change any rule or ring.",
        body: sc.obj({ name: { type: "string", pattern: "^[a-z0-9][a-z0-9 ._-]{1,63}$" }, version: { type: "string", pattern: "^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$" }, rule_ids: { type: "array", minItems: 1, maxItems: 500, items: { type: "string", maxLength: 80 } } }, ["name", "rule_ids"]),
        response: { 201: sc.packItem },
      },
      handler(req, reply) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const b = req.body as { name: string; version?: string; rule_ids: string[] };
        const ids = [...new Set(b.rule_ids)];
        const missing = ids.filter((x) => !rule(x));
        if (missing.length) throw new ServiceError(400, "rejected", `Rejected. No such rule: ${missing.slice(0, 3).join(", ")}${missing.length > 3 ? ", ..." : ""}.`);
        const version = b.version ?? "1";
        if (db.prepare("SELECT 1 x FROM library_pack WHERE tenant_id=? AND name=? AND version=?").get(t, b.name, version)) throw new ServiceError(409, "pack_exists", `Not created. A pack ${b.name} version ${version} exists. Use a new version.`);
        const id = newId("pck");
        ctx.store.tx(() => {
          db.prepare("INSERT INTO library_pack (tenant_id, id, name, version, enabled, created_by, created_at) VALUES (?,?,?,?,0,?,?)").run(t, id, b.name, version, who(p), nowIso());
          for (const r of ids) db.prepare("INSERT INTO library_pack_rule (tenant_id, pack_id, rule_id) VALUES (?,?,?)").run(t, id, r);
          ctx.record(p, "library.pack_created", id, { name: b.name, version, rules: ids.length, rule_ids: ids.slice(0, 200) });
        });
        reply.status(201);
        return packItem(packRows(t, id)[0]!);
      },
    });
    ctx.route({
      method: "POST", url: "/v1/library/packs/:id/enable", role: "analyst",
      schema: {
        summary: "Enable a pack, shadow only (engineer)",
        description: "Marks the pack enabled and lists each rule's ring. It never changes a ring: canary and enforce are reached only through the core's two-person approval, and a rule that is not yet in the service cannot be enabled.",
        params: sc.idParam, response: { 200: sc.obj({ pack: sc.packItem, rules: sc.arr(sc.obj({ id: sc.S, ring: sc.S })), note: sc.S }) },
      },
      handler(req) {
        const p = ctx.principal(req);
        engineer(p);
        const t = ctx.tenant(req);
        const id = (req.params as { id: string }).id;
        if (!packRows(t, id)[0]) throw new ServiceError(404, "not_found", "No such pack.");
        const rules = (db.prepare("SELECT rule_id FROM library_pack_rule WHERE tenant_id=? AND pack_id=? ORDER BY rule_id").all(t, id) as { rule_id: string }[]).map((x) => ({ id: x.rule_id, ring: rule(x.rule_id)?.ring ?? "" }));
        if (rules.some((r) => !r.ring)) throw new ServiceError(409, "rule_missing", "Not enabled. A rule of the pack is no longer in the service.");
        ctx.store.tx(() => { db.prepare("UPDATE library_pack SET enabled=1 WHERE tenant_id=? AND id=?").run(t, id); ctx.record(p, "library.pack_enabled", id, { rules: rules.length, rings: Object.fromEntries(["shadow", "canary", "enforce"].map((g) => [g, rules.filter((r) => r.ring === g).length])) }); });
        return { pack: packItem(packRows(t, id)[0]!), rules, note: "Enabling a pack changes no ring. Rules reach canary and enforce only through the core's approvals." };
      },
    });

    // ------------------------------------------------------------------ detections as code

    ctx.route({
      method: "POST", url: "/v1/library/git/export", role: "admin",
      schema: {
        summary: "Export the library into a local Git repository, one commit per export (admin)",
        description: "Writes rules/<id>.yml, certificates/<id>.json, ads/<id>.md and INDEX.json (and pack.json for a pack) into the repository the operator names and commits them with git (array arguments, no hooks, no network). `repo_dir` is an absolute path to the root of an existing repository that is not this project's own; it must hold no changes outside those files. No push: the operator pushes. With nothing changed since the last export no commit is made (`unchanged`).",
        body: sc.obj({ repo_dir: { type: "string", minLength: 2, maxLength: 1000 }, branch: { type: "string", maxLength: 100 }, message: { type: "string", maxLength: 200 }, pack_id: { type: "string", maxLength: 40 } }, ["repo_dir"]),
        response: { 200: sc.obj({ repo_dir: sc.S, branch: sc.S, commit: sc.NS, head: sc.NS, unchanged: sc.B, manifest_sha256: sc.S, files: sc.arr(sc.obj({ path: sc.S, sha256: sc.S })) }) },
      },
      async handler(req) {
        const p = ctx.principal(req);
        const t = ctx.tenant(req);
        const b = req.body as { repo_dir: string; branch?: string; message?: string; pack_id?: string };
        const message = (b.message ?? `Mithridate library export ${nowIso()}`).replace(/[\u0000-\u001f]+/g, " ").trim();
        if (!message) throw new ServiceError(400, "rejected", "Rejected. The commit message is empty.");
        let ids: string[];
        let pack: { name: string; version: string } | null = null;
        if (b.pack_id) {
          const [pk] = packRows(t, b.pack_id);
          if (!pk) throw new ServiceError(404, "not_found", "No such pack.");
          pack = { name: pk.name, version: pk.version };
          ids = (db.prepare("SELECT rule_id FROM library_pack_rule WHERE tenant_id=? AND pack_id=? ORDER BY rule_id").all(t, b.pack_id) as { rule_id: string }[]).map((x) => x.rule_id);
        } else ids = (db.prepare("SELECT id FROM rules WHERE retired=0 ORDER BY id").all() as { id: string }[]).map((x) => x.id);
        try {
          const repo = await openRepo(b.repo_dir, { projectRoot: ROOT, allowedRoots: ctx.cfg.gitRoots, branch: b.branch });
          const files: ExportFile[] = [];
          const index: Record<string, unknown>[] = [];
          const ads: { id: string; yaml: string; certificate: unknown }[] = [];
          for (const id of ids) {
            const r = needRule(id);
            const cert = certOf(id);
            const root = rootOf(t, id);
            const meta = metaOf(t, root);
            files.push({ path: `rules/${id}.yml`, content: r.yaml });
            if (cert) { files.push({ path: `certificates/${id}.json`, content: JSON.stringify(cert, null, 2) + "\n" }); ads.push({ id, yaml: r.yaml, certificate: cert }); }
            index.push({ id, title: r.title, ring: r.ring, sha256: sha256(r.yaml), certificate_sha256: cert?.bodySha256 ?? null, owner: meta.owner, tags: meta.tags, techniques: techniquesOf(r.yaml), root_id: root, exceptions: [...r.yaml.matchAll(EXC_NAME)].map((m) => `exc_${m[1]}`) });
          }
          if (ads.length) {
            let docs: Record<string, string | null>;
            try { docs = ctx.facade.adsDocuments(ads); } catch (e) { throw new ServiceError(503, "ads_unavailable", `Not exported. The ADS documents could not be made: ${(e as Error).message.slice(0, 200)}.`); }
            for (const a of ads) { const md = docs[a.id]; if (typeof md !== "string") throw new ServiceError(502, "ads_failed", `Not exported. The engine could not write the ADS document of ${a.id}.`); files.push({ path: `ads/${a.id}.md`, content: md }); }
          }
          const manifest = JSON.stringify({ schema: "mithridate.library/1", rules: index }, null, 2) + "\n";
          files.push({ path: "INDEX.json", content: manifest });
          if (pack) files.push({ path: "pack.json", content: JSON.stringify({ schema: "mithridate.pack/1", name: pack.name, version: pack.version, rules: ids }, null, 2) + "\n" });
          files.sort((x, y) => (x.path < y.path ? -1 : 1));
          const done = await commitExport(repo, files, message, { name: "Mithridate library", email: "library@mithridate.invalid" });
          const gid = newId("git");
          ctx.store.tx(() => {
            db.prepare("INSERT INTO library_git (tenant_id, id, repo_sha256, branch, commit_sha, files, manifest_sha256, pack_id, unchanged, by_actor, at) VALUES (?,?,?,?,?,?,?,?,?,?,?)")
              .run(t, gid, repoHash(repo.dir), repo.branch, done.commit, files.length, sha256(manifest), b.pack_id ?? null, done.unchanged ? 1 : 0, who(p), nowIso());
            ctx.record(p, "library.git_export", gid, { commit: done.commit, head: done.head, unchanged: done.unchanged, branch: repo.branch, repo_sha256: repoHash(repo.dir), files: files.length, manifest_sha256: sha256(manifest), pack_id: b.pack_id ?? null, file_hashes: Object.fromEntries(done.files.slice(0, 100).map((f) => [f.path, f.sha256])) });
          });
          return { repo_dir: repo.dir, branch: repo.branch, commit: done.commit, head: done.head, unchanged: done.unchanged, manifest_sha256: sha256(manifest), files: done.files };
        } catch (err) {
          if (err instanceof GitRefusal) throw new ServiceError(err.status, err.code, err.message);
          throw err;
        }
      },
    });
    ctx.route({
      method: "GET", url: "/v1/library/git/status", role: "analyst",
      schema: { summary: "Recent library exports to Git (the repository is shown as a hash)", response: { 200: sc.obj({ exports: sc.arr(sc.obj({ id: sc.S, repo_sha256: sc.S, branch: sc.S, commit: sc.NS, files: sc.I, manifest_sha256: sc.S, pack_id: sc.NS, unchanged: sc.B, by: sc.S, at: sc.S })) }) } },
      handler(req) {
        const rows = db.prepare("SELECT * FROM library_git WHERE tenant_id=? ORDER BY at DESC, id DESC LIMIT 20").all(ctx.tenant(req)) as { id: string; repo_sha256: string; branch: string; commit_sha: string | null; files: number; manifest_sha256: string; pack_id: string | null; unchanged: number; by_actor: string; at: string }[];
        return { exports: rows.map((r) => ({ id: r.id, repo_sha256: r.repo_sha256, branch: r.branch, commit: r.commit_sha, files: r.files, manifest_sha256: r.manifest_sha256, pack_id: r.pack_id, unchanged: !!r.unchanged, by: r.by_actor, at: r.at })) };
      },
    });
  },
});
