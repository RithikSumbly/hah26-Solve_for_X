/**
 * F12 correlation detections: Sigma correlation rules (event_count, value_count, temporal, temporal_ordered) evaluated in the
 * service over sliding windows of base-rule hits, never by the engine. Rules are authored or imported, not bred, so they carry no
 * engine certificate: they carry a tested-on-history report instead, and say so. Lifecycle: draft, shadow (firings are listed, no
 * alert), active (a firing is an alert with source "correlation"). Activation takes two different people, each confirming with
 * the identity feature's step-up. See engine.ts for the exact window semantics and bounds.
 */
import { randomBytes } from "node:crypto";
import { ServiceError, defineFeature, type FastifyRequest, type FeatureContext, type Principal } from "../runtime.ts";
import { CorrState, eventTimeMs, groupKeyOf, type Fire, type Hit } from "./engine.ts";
import { validateRule, type CorrRule, type Limits, type Problem } from "./rule.ts";

const newId = (p: string) => `${p}_${randomBytes(6).toString("hex")}`;
const nowIso = () => new Date().toISOString();
const refuse = (status: number, code: string, message: string) => new ServiceError(status, code, message);
const who = (p: Principal) => p.person ?? p.label;
const same = (a: string, b: string) => a.normalize("NFKC").trim().toLowerCase() === b.normalize("NFKC").trim().toLowerCase();
const APPROVER = new Set(["approver", "admin"]);
const NOT_A_CERTIFICATE = "Authored, not bred. This is a test over stored history, not an engine certificate: it shows what the rule would have done on the events this service holds, not that it is safe to enforce.";

interface RuleRow {
  tenant_id: string; id: string; name: string | null; title: string; yaml: string; sha256: string; type: string; status: "draft" | "shadow" | "active" | "retired"; paused: number;
  base_ids: string; live_cursor: number; created_by: string; created_at: string; updated_at: string; shadow_at: string | null; shadow_by: string | null;
  active_at: string | null; active_by: string | null; retired_at: string | null;
}
interface TestRow { id: string; rule_id: string; sha256: string; status: "queued" | "running" | "done" | "failed"; requested_by: string; requested_at: string; started_at: string | null; finished_at: string | null; report: string | null; error: string | null }
type Cfg = { maxYamlBytes: number; maxHitsPerGroup: number; maxGroups: number; maxTimespanS: number; minShadowSeconds: number; approvalTtlSeconds: number; stepUpSeconds: number; maxActive: number; batch: number };
type Ctx = FeatureContext<Cfg>;

const str = (max = 200) => ({ type: "string", maxLength: max }) as const;
const nstr = { type: ["string", "null"] } as const;
const looseObj = { type: "object", additionalProperties: true } as const;
const ruleItem = {
  type: "object", additionalProperties: false,
  required: ["id", "title", "type", "status", "paused", "rules", "base_ids", "group_by", "timespan_s", "condition", "sha256", "created_by", "created_at", "authored_not_bred", "tested", "firings"],
  properties: {
    id: { type: "string" }, name: nstr, title: { type: "string" }, type: { type: "string" }, status: { type: "string" }, paused: { type: "boolean" },
    rules: { type: "array", items: { type: "string" } }, base_ids: { type: "array", items: { type: "string" } }, group_by: { type: "array", items: { type: "string" } },
    timespan_s: { type: "integer" }, condition: { type: ["array", "null"], items: looseObj }, value_field: nstr, sha256: { type: "string" },
    created_by: { type: "string" }, created_at: { type: "string" }, updated_at: { type: "string" }, shadow_at: nstr, shadow_by: nstr, active_at: nstr, active_by: nstr,
    authored_not_bred: { type: "boolean" }, certificate: { type: "string" },
    tested: { type: ["object", "null"], additionalProperties: true },
    firings: { type: "object", additionalProperties: true },
    live: { type: ["object", "null"], additionalProperties: true },
    yaml: { type: "string" }, report: { type: ["object", "null"], additionalProperties: true },
    tests: { type: "array", items: looseObj }, approvals: { type: "array", items: looseObj }, history: { type: "array", items: looseObj },
  },
} as const;
const hitItem = {
  type: "object", additionalProperties: false,
  required: ["id", "rule_id", "mode", "group", "ts", "window_start", "count", "event_ids"],
  properties: { id: { type: "string" }, rule_id: { type: "string" }, title: nstr, mode: { type: "string" }, group: looseObj, ts: { type: "string" }, window_start: { type: "string" }, count: { type: "integer" }, event_ids: { type: "array", items: { type: "string" } }, events: { type: "array", items: looseObj } },
} as const;
const idParams = { type: "object", required: ["id"], properties: { id: { type: "string", maxLength: 40 } } } as const;
const problemsSchema = { type: "array", items: { type: "object", additionalProperties: false, required: ["path", "message"], properties: { path: { type: "string" }, message: { type: "string" } } } } as const;

function make(ctx: Ctx) {
  const db = ctx.db;
  const T = ctx.tenantId; // the instance's tenant, the one the routes read
  const cfg = ctx.cfg;
  const limits: Limits = { maxYamlBytes: cfg.maxYamlBytes, maxHitsPerGroup: cfg.maxHitsPerGroup, maxTimespanS: cfg.maxTimespanS, maxRules: 10, maxGroupBy: 5 };
  const bounds = { maxHitsPerGroup: cfg.maxHitsPerGroup, maxGroups: cfg.maxGroups };
  const states = new Map<string, { sha: string; rule: CorrRule; baseIds: string[]; st: CorrState }>();

  const row = (t: string, id: string): RuleRow | undefined => db.prepare("SELECT * FROM correlation_rule WHERE tenant_id=? AND id=?").get(t, id) as RuleRow | undefined;
  const mustRow = (t: string, id: string): RuleRow => { const r = row(t, id); if (!r) throw refuse(404, "not_found", "No such correlation rule."); return r; };
  const hist = (t: string, rule: string, action: string, from: string | null, to: string | null, actor: string, reason: string | null) =>
    db.prepare("INSERT INTO correlation_history (tenant_id, id, rule_id, ts, action, from_status, to_status, actor, reason) VALUES (?,?,?,?,?,?,?,?,?)").run(t, newId("ch"), rule, nowIso(), action, from, to, actor, reason);

  // ---- base rules -------------------------------------------------------------------------------------------------------

  /** Base rule refs to rule ids. A ref is a library rule id, a Sigma `id:` or a Sigma `name:` of a live rule. */
  function resolve(refs: string[]): { ids: string[] } | { problems: Problem[] } {
    const rows = db.prepare("SELECT id, yaml FROM rules WHERE retired=0 LIMIT 20000").all() as { id: string; yaml: string }[];
    const byKey = new Map<string, Set<string>>();
    const add = (k: string | undefined, id: string) => { if (!k) return; const s = byKey.get(k) ?? new Set(); s.add(id); byKey.set(k, s); };
    for (const r of rows) {
      add(r.id, r.id);
      add(topScalar(r.yaml, "id", /^["']?([^"'\s#]+)/), r.id);
      add(topScalar(r.yaml, "name", /^["']?([^"'#]+?)["']?\s*(?:#.*)?$/), r.id);
    }
    const ids: string[] = [], problems: Problem[] = [];
    refs.forEach((ref, i) => {
      if (/^corr_/.test(ref) || row(T, ref)) { problems.push({ path: `correlation.rules[${i}]`, message: `${ref} is a correlation rule. A correlation that references another correlation (chaining) is not supported: reference base rules.` }); return; }
      const hit = byKey.get(ref);
      if (!hit) problems.push({ path: `correlation.rules[${i}]`, message: `No live rule has the id or name ${JSON.stringify(ref)}. Add the base rule to the library first.` });
      else if (hit.size > 1) problems.push({ path: `correlation.rules[${i}]`, message: `The name ${JSON.stringify(ref)} belongs to ${hit.size} rules; reference one by its id.` });
      else ids.push([...hit][0]!);
    });
    return problems.length ? { problems } : { ids };
  }
  /** Validate text and resolve its base rules in one pass; the same answer the editor shows and the save route enforces. */
  function check(text: string): { ok: true; rule: CorrRule; ids: string[] } | { ok: false; problems: Problem[] } {
    const v = validateRule(text, limits);
    if (!v.ok) return v;
    const r = resolve(v.rule.rules);
    return "problems" in r ? { ok: false, problems: r.problems } : { ok: true, rule: v.rule, ids: r.ids };
  }
  const say = (problems: Problem[]) => `Rejected. ${problems.length === 1 ? "1 problem" : `${problems.length} problems`}: ${problems.slice(0, 4).map((p) => (p.path ? `${p.path}: ` : "") + p.message).join(" ")}${problems.length > 4 ? ` (and ${problems.length - 4} more)` : ""}`;

  // ---- evaluation --------------------------------------------------------------------------------------------------------

  function hitsFor(rule: CorrRule, baseIds: string[], baseId: string, rec: { seq: number; id: string; received_at: string; event: unknown }, stats: CorrState["stats"]): { key: string; hit: Hit }[] {
    const ev = rec.event as Record<string, unknown>;
    const ts = eventTimeMs(ev, rec.received_at);
    const key = ts === null ? null : groupKeyOf(ev, rule.groupBy);
    if (ts === null || key === null) { stats.skippedNoGroup++; return []; }
    let value: string | undefined;
    if (rule.valueField) {
      const v = ev[rule.valueField];
      if (v === undefined || v === null || v === "") { stats.skippedNoValue++; return []; }
      value = String(v);
    }
    const ordered = rule.type === "temporal" || rule.type === "temporal_ordered";
    const idx = ordered ? baseIds.map((b, i) => (b === baseId ? i : -1)).filter((i) => i >= 0) : [baseIds.indexOf(baseId)];
    return idx.map((i) => ({ key, hit: { rule: i, ts, ord: rec.seq, eventId: rec.id, ...(value !== undefined ? { value } : {}) } }));
  }
  const byTime = (a: { hit: Hit }, b: { hit: Hit }) => a.hit.ts - b.hit.ts || a.hit.ord - b.hit.ord || a.hit.rule - b.hit.rule;
  const events = (ids: string[]) => {
    const out: ReturnType<typeof ctx.facade.eventsByIds> = [];
    for (let i = 0; i < ids.length; i += 500) out.push(...ctx.facade.eventsByIds(ids.slice(i, i + 500)));
    return out;
  };

  function stateFor(r: RuleRow): { rule: CorrRule; baseIds: string[]; st: CorrState } | null {
    const have = states.get(r.id);
    if (have && have.sha === r.sha256) return have;
    const v = validateRule(r.yaml, limits);
    if (!v.ok) return null;
    const st = new CorrState(v.rule, bounds);
    for (const g of db.prepare("SELECT group_key, json FROM correlation_state WHERE tenant_id=? AND rule_id=? LIMIT ?").all(r.tenant_id, r.id, cfg.maxGroups) as { group_key: string; json: string }[]) {
      try { st.restore(g.group_key, g.json); } catch { /* an unreadable group is dropped: a missed firing, never an invented one */ }
    }
    const made = { sha: r.sha256, rule: v.rule, baseIds: JSON.parse(r.base_ids) as string[], st };
    states.set(r.id, made);
    return made;
  }

  const hostOf = (fire: Fire, rule: CorrRule, evs: Map<string, Record<string, unknown>>): string | null => {
    const i = rule.groupBy.indexOf("Computer");
    if (i >= 0) return (JSON.parse(fire.groupKey) as string[])[i] ?? null;
    for (const id of fire.eventIds) { const c = evs.get(id)?.Computer; if (typeof c === "string" && c.trim()) return c.trim().toLowerCase(); }
    return null;
  };

  /** Writes what a batch changed, and the firings, in one transaction with the cursor's compare-and-set. */
  function commit(r: RuleRow, ev: { rule: CorrRule; st: CorrState }, fires: Fire[], newCursor: number | null, evMap: Map<string, Record<string, unknown>>): void {
    ctx.store.tx(() => {
      if (newCursor !== null) {
        const res = db.prepare("UPDATE correlation_rule SET live_cursor=? WHERE tenant_id=? AND id=? AND live_cursor=? AND status IN ('shadow','active')").run(newCursor, r.tenant_id, r.id, r.live_cursor);
        if (Number(res.changes) !== 1) throw new Error("cursor moved: another process or a state change owns this rule");
        r.live_cursor = newCursor;
      }
      for (const [k, g] of ev.st.takeDirty()) db.prepare("INSERT OR REPLACE INTO correlation_state (tenant_id, rule_id, group_key, json, updated_at) VALUES (?,?,?,?,?)").run(r.tenant_id, r.id, k, CorrState.dump(g), nowIso());
      for (const k of ev.st.takeEvicted()) db.prepare("DELETE FROM correlation_state WHERE tenant_id=? AND rule_id=? AND group_key=?").run(r.tenant_id, r.id, k);
      const mode = r.status === "active" ? "active" : "shadow";
      for (const f of fires) {
        db.prepare("INSERT INTO correlation_hit (tenant_id, id, rule_id, mode, group_key, ts, window_start, count, event_ids, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)")
          .run(r.tenant_id, newId("chit"), r.id, mode, f.groupKey, new Date(f.ts).toISOString(), new Date(f.windowStart).toISOString(), f.count, JSON.stringify(f.eventIds), nowIso());
        if (mode === "active") ctx.bus.emit("detection.hit", { rule_id: r.id, event_ids: f.eventIds, count: f.eventIds.length, host: hostOf(f, ev.rule, evMap), ring: "enforce", ts: new Date(f.ts).toISOString(), source: "correlation" });
      }
    });
  }

  let draining = false;
  /** Reads new base-rule hits after each rule's own cursor (`rule_hits` is the durable source; the bus only says "look now"). */
  async function drain(): Promise<number> {
    if (draining) return 0;
    draining = true;
    let fired = 0;
    try {
      const rules = db.prepare("SELECT * FROM correlation_rule WHERE tenant_id=? AND status IN ('shadow','active') AND paused=0 ORDER BY created_at LIMIT 200").all(T) as unknown as RuleRow[];
      for (const r of rules) {
        const ev = stateFor(r);
        if (!ev || !ev.baseIds.length) continue;
        try {
          for (let round = 0; round < 40; round++) {
            const fresh = row(T, r.id);
            if (!fresh || fresh.live_cursor !== r.live_cursor || fresh.status !== r.status || fresh.paused) { states.delete(r.id); break; }
            const marks = ev.baseIds.map(() => "?").join(",");
            const hits = db.prepare(`SELECT seq, rule_id, event_id FROM rule_hits WHERE seq > ? AND rule_id IN (${marks}) ORDER BY seq LIMIT ?`).all(r.live_cursor, ...ev.baseIds, cfg.batch) as { seq: number; rule_id: string; event_id: string }[];
            const upTo = (db.prepare("SELECT COALESCE(MAX(seq),0) m FROM rule_hits WHERE seq > ?").get(r.live_cursor) as { m: number }).m;
            if (!hits.length) { if (upTo > r.live_cursor) commit(r, ev, [], upTo, new Map()); break; }
            const recs = new Map(events([...new Set(hits.map((h) => h.event_id))]).map((e) => [e.id, e]));
            const items = hits.flatMap((h) => { const rec = recs.get(h.event_id); return rec ? hitsFor(ev.rule, ev.baseIds, h.rule_id, rec, ev.st.stats) : []; }).sort(byTime);
            const fires: Fire[] = [];
            for (const it of items) { const f = ev.st.push(it.key, it.hit); if (f) fires.push(f); }
            commit(r, ev, fires, hits[hits.length - 1]!.seq, new Map([...recs].map(([k, v]) => [k, v.event as unknown as Record<string, unknown>])));
            fired += fires.length;
            if (hits.length < cfg.batch) break;
          }
        } catch (err) {
          states.delete(r.id);
          ctx.log.warn({ rule: r.id, err: (err as Error).message }, "Correlation evaluation stopped for this rule; it reloads its state next turn.");
        }
      }
    } catch (err) {
      ctx.log.warn({ err: (err as Error).message }, "Correlation drain failed; it tries again on the next turn.");
    } finally { draining = false; }
    return fired;
  }

  // ---- history test -------------------------------------------------------------------------------------------------------

  async function runHistory(r: RuleRow): Promise<Record<string, unknown>> {
    const v = validateRule(r.yaml, limits);
    if (!v.ok) throw new Error("The stored rule no longer validates.");
    const rule = v.rule;
    const baseIds = JSON.parse(r.base_ids) as string[];
    const started = nowIso();
    const st = new CorrState(rule, bounds);
    const items: { key: string; hit: Hit }[] = [];
    const base: Record<string, unknown>[] = [];
    let complete = true, through = 0;
    const seen = new Set<string>();
    for (let i = 0; i < baseIds.length; i++) {
      const id = baseIds[i]!;
      if (seen.has(id)) continue;
      seen.add(id);
      let view: { certificate_verified?: boolean; certificate_check?: string; ring?: string; title?: string } = {};
      try { view = ctx.facade.ruleView(id) as typeof view; } catch { /* the rule is gone */ }
      const entry: Record<string, unknown> = { ref: rule.rules[i], rule_id: id, title: view.title ?? null, ring: view.ring ?? null, certificate_verified: view.certificate_verified ?? null, certificate_check: view.certificate_check ?? null };
      const scan = await ctx.facade.scanRule(id, { limit: 5000 });
      through = Math.max(through, scan.through_seq);
      entry.hits = scan.hits; entry.events_scanned = scan.events_scanned; entry.truncated = scan.truncated;
      if (scan.truncated) complete = false;
      base.push(entry);
      for (const rec of events(scan.hit_event_ids)) items.push(...hitsFor(rule, baseIds, id, rec, st.stats));
    }
    items.sort(byTime);
    const fires: Fire[] = [];
    for (const it of items) { const f = st.push(it.key, it.hit); if (f) fires.push(f); }
    const span = db.prepare("SELECT COUNT(*) n, MIN(received_at) a, MAX(received_at) b FROM events").get() as { n: number; a: string | null; b: string | null };
    const groups = new Map<string, { fires: number; first: number; last: number }>();
    for (const f of fires) { const g = groups.get(f.groupKey) ?? { fires: 0, first: f.ts, last: f.ts }; g.fires++; g.first = Math.min(g.first, f.ts); g.last = Math.max(g.last, f.ts); groups.set(f.groupKey, g); }
    const gv = (k: string) => Object.fromEntries(rule.groupBy.map((f, i) => [f, (JSON.parse(k) as string[])[i] ?? null]));
    const days = span.a && span.b ? Math.max(1, (Date.parse(span.b) - Date.parse(span.a)) / 86_400_000) : 1;
    return {
      kind: "tested_on_history", certificate: "none: authored, not bred", not_a_certificate: true, statement: NOT_A_CERTIFICATE,
      rule_sha256: r.sha256, started_at: started, finished_at: nowIso(), through_seq: through, complete,
      incomplete_reason: complete ? null : "A base rule matched more than 5,000 events, so its hits were not all read. The report is not complete and the rule cannot leave draft on it.",
      history: { events: span.n, oldest: span.a, newest: span.b },
      semantics: { window: "sliding, both edges inclusive (a hit exactly timespan after another is inside)", edge_trigger: "one firing per episode", time: "the event's own UtcTime" },
      fires: fires.length, fires_per_day: Math.round((fires.length / days) * 100) / 100,
      first_fire: fires.length ? new Date(fires[0]!.ts).toISOString() : null, last_fire: fires.length ? new Date(fires[fires.length - 1]!.ts).toISOString() : null,
      groups_fired: groups.size,
      groups: [...groups].sort((a, b) => b[1].fires - a[1].fires).slice(0, 50).map(([k, g]) => ({ group: gv(k), fires: g.fires, first: new Date(g.first).toISOString(), last: new Date(g.last).toISOString() })),
      samples: fires.slice(0, 100).map((f) => ({ group: gv(f.groupKey), ts: new Date(f.ts).toISOString(), window_start: new Date(f.windowStart).toISOString(), count: f.count, event_ids: f.eventIds.slice(0, 20) })),
      base_rules: base,
      bounds: { max_hits_per_group: cfg.maxHitsPerGroup, max_groups: cfg.maxGroups },
      coverage: { ...st.stats, degraded: st.stats.evictedHits > 0 || st.stats.evictedGroups > 0 || st.stats.late > 0, hits_considered: items.length },
    };
  }

  async function runQueued(): Promise<number> {
    let n = 0;
    for (;;) {
      const t = db.prepare("SELECT * FROM correlation_test WHERE tenant_id=? AND status='queued' ORDER BY requested_at LIMIT 1").get(T) as unknown as TestRow | undefined;
      if (!t) return n;
      const claimed = ctx.store.tx(() => Number(db.prepare("UPDATE correlation_test SET status='running', started_at=? WHERE tenant_id=? AND id=? AND status='queued'").run(nowIso(), T, t.id).changes));
      if (claimed !== 1) continue;
      n++;
      const r = row(T, t.rule_id);
      let report: Record<string, unknown> | null = null, error: string | null = null;
      try {
        if (!r) throw new Error("The rule was removed.");
        if (r.sha256 !== t.sha256) throw new Error("The rule changed after this test was requested.");
        report = await runHistory(r);
      } catch (err) { error = err instanceof ServiceError ? err.message : (err as Error).message.slice(0, 300); }
      ctx.store.tx(() => {
        db.prepare("UPDATE correlation_test SET status=?, finished_at=?, report=?, error=? WHERE tenant_id=? AND id=?").run(error ? "failed" : "done", nowIso(), report ? JSON.stringify(report) : null, error, T, t.id);
        ctx.record("correlation", "correlation.test", t.rule_id, { phase: "completed", test_id: t.id, ok: !error, fires: report?.fires ?? null, complete: report?.complete ?? null, error });
      });
    }
  }

  return { row, mustRow, hist, resolve, check, say, drain, runQueued, stateFor, states, limits };
}
type Impl = ReturnType<typeof make>;
const impls = new WeakMap<object, Impl>();

/** A top-level scalar of a rule's text: the first `key:` line, its first 300 characters after the colon, run through a pattern. One line at a time, so no pattern ever backtracks across the whole text. */
function topScalar(yaml: string, key: string, shape: RegExp): string | undefined {
  const head = `${key}:`;
  let at = 0;
  while (at <= yaml.length) {
    let end = yaml.indexOf("\n", at);
    if (end < 0) end = yaml.length;
    if (yaml.startsWith(head, at)) return yaml.slice(at + head.length, Math.min(end, at + head.length + 300)).trim().match(shape)?.[1];
    at = end + 1;
  }
  return undefined;
}

export default defineFeature({
  name: "correlation",
  version: "1.0.0",
  requires: [],
  ledgerKinds: ["correlation.created", "correlation.updated", "correlation.test", "correlation.promoted", "correlation.approved", "correlation.rolled_back", "correlation.paused", "correlation.retired"],
  securityKinds: ["correlation.created", "correlation.updated", "correlation.promoted", "correlation.approved", "correlation.rolled_back", "correlation.paused", "correlation.retired"],
  migrations: "migrations",
  routePrefixes: ["/v1/correlations"],
  config: {
    maxYamlBytes: { type: "int", default: 8192, min: 512, max: 65_536 },
    maxHitsPerGroup: { type: "int", default: 500, min: 10, max: 5000 },
    maxGroups: { type: "int", default: 5000, min: 10, max: 100_000 },
    maxTimespanS: { type: "int", default: 7 * 86_400, min: 60, max: 30 * 86_400 },
    minShadowSeconds: { type: "int", default: 3600, min: 0, max: 30 * 86_400 },
    approvalTtlSeconds: { type: "int", default: 86_400, min: 60, max: 7 * 86_400 },
    stepUpSeconds: { type: "int", default: 300, min: 10, max: 3600 },
    maxActive: { type: "int", default: 50, min: 1, max: 500 },
    batch: { type: "int", default: 500, min: 10, max: 500 },
  },
  register(ctx) {
    const C = make(ctx);
    impls.set(ctx, C);
    const db = ctx.db;
    const cfg = ctx.cfg;
    const T_ = (req: FastifyRequest) => ctx.tenant(req);

    // The bus only says "look now"; the cursor over rule_hits is what keeps a hit from being lost.
    ctx.bus.on("events.ingested", () => { void C.drain(); });
    ctx.bus.on("detection.hit", (e) => { if ((e.data as { source?: string })?.source === "rule") void C.drain(); });
    ctx.jobs.every("live", 5, async () => { await C.drain(); }, { timeoutMs: 120_000 });
    ctx.jobs.every("history-test", 5, async () => { await C.runQueued(); }, { heavy: true, timeoutMs: 900_000 });

    // ---- step-up ----------------------------------------------------------------------------------------------------------
    // The identity policy's own bound, single-use token (ctx.auth.stepUp): the x-stepup header, tied to the session, the person, the
    // action and this rule's text hash, spent once. An API key cannot act once people exist.
    async function stepUp(req: FastifyRequest, p: Principal, action: "correlation.approve" | "correlation.activate", ruleId: string): Promise<void> {
      const r = await ctx.auth.stepUp(action, p, { ruleId, req });
      if (!r.ok) throw refuse(r.status, r.code, r.message);
    }

    // ---- views ---------------------------------------------------------------------------------------------------------------
    const latestTest = (t: string, id: string): TestRow | undefined => db.prepare("SELECT * FROM correlation_test WHERE tenant_id=? AND rule_id=? ORDER BY requested_at DESC, id DESC LIMIT 1").get(t, id) as TestRow | undefined;
    const goodTest = (t: string, r: RuleRow): TestRow | undefined => {
      const x = db.prepare("SELECT * FROM correlation_test WHERE tenant_id=? AND rule_id=? AND sha256=? AND status='done' ORDER BY requested_at DESC LIMIT 1").get(t, r.id, r.sha256) as TestRow | undefined;
      return x;
    };
    function item(r: RuleRow, detail = false): Record<string, unknown> {
      const v = validateRule(r.yaml, C.limits);
      const rule = v.ok ? v.rule : null;
      const lt = latestTest(r.tenant_id, r.id);
      const rep = lt?.report ? (JSON.parse(lt.report) as Record<string, unknown>) : null;
      const counts = db.prepare("SELECT mode, COUNT(*) n, MAX(ts) last FROM correlation_hit WHERE tenant_id=? AND rule_id=? GROUP BY mode").all(r.tenant_id, r.id) as { mode: string; n: number; last: string }[];
      const st = C.states.get(r.id);
      const out: Record<string, unknown> = {
        id: r.id, name: r.name, title: r.title, type: r.type, status: r.status, paused: !!r.paused,
        rules: rule?.rules ?? [], base_ids: JSON.parse(r.base_ids) as string[], group_by: rule?.groupBy ?? [], timespan_s: rule?.timespanS ?? 0, condition: rule?.cond ?? null,
        value_field: rule?.valueField ?? null, sha256: r.sha256, created_by: r.created_by, created_at: r.created_at, updated_at: r.updated_at,
        shadow_at: r.shadow_at, shadow_by: r.shadow_by, active_at: r.active_at, active_by: r.active_by,
        authored_not_bred: true, certificate: "none: authored, not bred. Carries a tested-on-history report instead.",
        tested: lt ? { test_id: lt.id, status: lt.status, requested_at: lt.requested_at, finished_at: lt.finished_at, current: lt.sha256 === r.sha256, complete: rep ? rep.complete === true : null, fires: rep ? rep.fires : null, error: lt.error } : null,
        firings: { shadow: counts.find((c) => c.mode === "shadow")?.n ?? 0, active: counts.find((c) => c.mode === "active")?.n ?? 0, last_at: counts.map((c) => c.last).sort().pop() ?? null },
        live: st ? { ...st.st.summary(), ...st.st.stats, bounds: { max_hits_per_group: cfg.maxHitsPerGroup, max_groups: cfg.maxGroups } } : null,
      };
      if (detail) {
        out.yaml = r.yaml;
        out.report = goodTest(r.tenant_id, r) && rep && lt?.sha256 === r.sha256 ? rep : (() => { const g = goodTest(r.tenant_id, r); return g?.report ? (JSON.parse(g.report) as Record<string, unknown>) : null; })();
        out.tests = (db.prepare("SELECT id, status, requested_by, requested_at, finished_at, sha256, error FROM correlation_test WHERE tenant_id=? AND rule_id=? ORDER BY requested_at DESC LIMIT 10").all(r.tenant_id, r.id) as Record<string, unknown>[]);
        out.approvals = db.prepare("SELECT id, approver, reason, issued_at, expires_at, status, used_by FROM correlation_approval WHERE tenant_id=? AND rule_id=? ORDER BY issued_at DESC LIMIT 10").all(r.tenant_id, r.id) as Record<string, unknown>[];
        out.history = db.prepare("SELECT ts, action, from_status, to_status, actor, reason FROM correlation_history WHERE tenant_id=? AND rule_id=? ORDER BY ts DESC LIMIT 50").all(r.tenant_id, r.id) as Record<string, unknown>[];
      }
      return out;
    }
    const off = (c: string | undefined): number => { if (!c) return 0; const n = Number(Buffer.from(c, "base64url").toString("utf8")); if (!Number.isInteger(n) || n < 0) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued."); return n; };
    const cur = (n: number) => Buffer.from(String(n)).toString("base64url");

    ctx.route({
      method: "GET", url: "/v1/correlations", role: "viewer",
      schema: {
        summary: "Correlation rules", querystring: { type: "object", additionalProperties: false, properties: { status: { type: "string", enum: ["draft", "shadow", "active", "retired"] }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["rules", "next_cursor"], properties: { rules: { type: "array", items: ruleItem }, next_cursor: nstr } } },
      },
      handler(req) {
        const q = req.query as { status?: string; limit?: number; cursor?: string };
        const limit = q.limit ?? 50, o = off(q.cursor);
        const rows = db.prepare(`SELECT * FROM correlation_rule WHERE tenant_id=? ${q.status ? "AND status=?" : ""} ORDER BY created_at DESC, id LIMIT ? OFFSET ?`).all(T_(req), ...(q.status ? [q.status] : []), limit + 1, o) as unknown as RuleRow[];
        return { rules: rows.slice(0, limit).map((r) => item(r)), next_cursor: rows.length > limit ? cur(o + limit) : null };
      },
    });

    const checkOut = { type: "object", additionalProperties: false, required: ["ok", "problems"], properties: { ok: { type: "boolean" }, problems: problemsSchema, summary: { type: ["object", "null"], additionalProperties: true } } } as const;
    ctx.route({
      method: "GET", url: "/v1/correlations/validate", role: "viewer",
      schema: {
        summary: "Validate a correlation rule as you type", description: "Changes nothing. The rule is sent base64url in `y` (a GET, so it writes no ledger entry); long rules are validated by the save route instead.",
        querystring: { type: "object", additionalProperties: false, required: ["y"], properties: { y: { type: "string", minLength: 1, maxLength: 12_000, pattern: "^[A-Za-z0-9_-]+$" } } },
        response: { 200: checkOut },
      },
      handler(req) {
        const text = Buffer.from((req.query as { y: string }).y, "base64url").toString("utf8");
        const c = C.check(text);
        if (!c.ok) return { ok: false, problems: c.problems, summary: null };
        const r = c.rule;
        return { ok: true, problems: [], summary: { title: r.title, type: r.type, rules: r.rules, base_ids: c.ids, group_by: r.groupBy, timespan_s: r.timespanS, condition: r.cond, value_field: r.valueField } };
      },
    });

    ctx.route({
      method: "POST", url: "/v1/correlations", role: "analyst",
      schema: { summary: "Save a Sigma correlation rule as a draft", description: "Validated in full, its base rules resolved, refused with the reasons otherwise. It starts in draft: nothing fires until it is tested on history and moved to shadow.", body: { type: "object", additionalProperties: false, required: ["yaml"], properties: { yaml: { type: "string", minLength: 1, maxLength: 70_000 } } }, response: { 201: ruleItem } },
      handler(req, reply) {
        const p = ctx.principal(req), t = T_(req);
        const { yaml } = req.body as { yaml: string };
        const c = C.check(yaml);
        if (!c.ok) throw refuse(400, "rule_invalid", C.say(c.problems));
        const dup = db.prepare("SELECT id FROM correlation_rule WHERE tenant_id=? AND sha256=? AND status!='retired'").get(t, c.rule.sha256) as { id: string } | undefined;
        if (dup) throw refuse(409, "conflict", `Not saved. This exact rule already exists as ${dup.id}.`);
        const id = newId("corr");
        const at = nowIso();
        return ctx.store.tx(() => {
          db.prepare("INSERT INTO correlation_rule (tenant_id,id,name,title,yaml,sha256,type,status,paused,base_ids,live_cursor,created_by,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)").run(t, id, c.rule.name, c.rule.title, yaml, c.rule.sha256, c.rule.type, "draft", 0, JSON.stringify(c.ids), 0, who(p), at, at);
          C.hist(t, id, "created", null, "draft", who(p), null);
          ctx.record(p, "correlation.created", id, { title: c.rule.title, type: c.rule.type, sha256: c.rule.sha256, base_rules: c.ids, timespan_s: c.rule.timespanS, group_by: c.rule.groupBy });
          reply.status(201);
          return item(C.mustRow(t, id));
        });
      },
    });

    ctx.route({
      method: "GET", url: "/v1/correlations/hits", role: "viewer",
      schema: {
        summary: "Correlation firings: the shadow list and the active firings", querystring: { type: "object", additionalProperties: false, properties: { mode: { type: "string", enum: ["shadow", "active"] }, rule: { type: "string", maxLength: 40 }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 } } },
        response: { 200: { type: "object", additionalProperties: false, required: ["hits", "next_cursor"], properties: { hits: { type: "array", items: hitItem }, next_cursor: nstr } } },
      },
      handler(req) { return listHits(T_(req), req.query as never); },
    });
    function listHits(t: string, q: { mode?: string; rule?: string; limit?: number; cursor?: string }) {
      const limit = q.limit ?? 50, o = off(q.cursor);
      const where = ["h.tenant_id=?"], args: string[] = [t];
      if (q.mode) { where.push("h.mode=?"); args.push(q.mode); }
      if (q.rule) { where.push("h.rule_id=?"); args.push(q.rule); }
      const rows = db.prepare(`SELECT h.*, r.title, r.yaml FROM correlation_hit h LEFT JOIN correlation_rule r ON r.tenant_id=h.tenant_id AND r.id=h.rule_id WHERE ${where.join(" AND ")} ORDER BY h.ts DESC, h.id LIMIT ? OFFSET ?`).all(...args, limit + 1, o) as unknown as { id: string; rule_id: string; title: string | null; yaml: string | null; mode: string; group_key: string; ts: string; window_start: string; count: number; event_ids: string }[];
      const out = rows.slice(0, limit).map((h) => {
        const ids = JSON.parse(h.event_ids) as string[];
        const v = h.yaml ? validateRule(h.yaml, C.limits) : null;
        const names = v?.ok ? v.rule.groupBy : [];
        const gv = JSON.parse(h.group_key) as string[];
        const evs = ctx.facade.eventsByIds(ids.slice(0, 20)).map((e) => { const x = e.event as unknown as Record<string, unknown>; return { id: e.id, seq: e.seq, host: x.Computer ?? null, user: x.User ?? null, image: x.Image ?? null, command: x.CommandLine ?? null, time: x.UtcTime ?? e.received_at }; });
        return { id: h.id, rule_id: h.rule_id, title: h.title, mode: h.mode, group: Object.fromEntries(names.map((n, i) => [n, gv[i] ?? null])), ts: h.ts, window_start: h.window_start, count: h.count, event_ids: ids, events: evs };
      });
      return { hits: out, next_cursor: rows.length > limit ? cur(o + limit) : null };
    }

    ctx.route({
      method: "GET", url: "/v1/correlations/:id", role: "viewer",
      schema: { summary: "One correlation rule: definition, live window state, the tested-on-history report, approvals and history", params: idParams, response: { 200: ruleItem } },
      handler(req) { return item(C.mustRow(T_(req), (req.params as { id: string }).id), true); },
    });
    ctx.route({
      method: "GET", url: "/v1/correlations/:id/hits", role: "viewer",
      schema: { summary: "Firings of one correlation rule", params: idParams, querystring: { type: "object", additionalProperties: false, properties: { mode: { type: "string", enum: ["shadow", "active"] }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 } } }, response: { 200: { type: "object", additionalProperties: false, required: ["hits", "next_cursor"], properties: { hits: { type: "array", items: hitItem }, next_cursor: nstr } } } },
      handler(req) { const id = (req.params as { id: string }).id; C.mustRow(T_(req), id); return listHits(T_(req), { ...(req.query as object), rule: id }); },
    });

    ctx.route({
      method: "PUT", url: "/v1/correlations/:id", role: "analyst",
      schema: { summary: "Replace a draft's rule text", description: "Only a draft can be edited. A rule that has been in shadow is never edited in place: save a new one.", params: idParams, body: { type: "object", additionalProperties: false, required: ["yaml"], properties: { yaml: { type: "string", minLength: 1, maxLength: 70_000 } } }, response: { 200: ruleItem } },
      handler(req) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        if (r.status !== "draft") throw refuse(409, "not_draft", `Not changed. ${r.id} is ${r.status}; only a draft is edited. Save a new rule instead.`);
        const c = C.check((req.body as { yaml: string }).yaml);
        if (!c.ok) throw refuse(400, "rule_invalid", C.say(c.problems));
        return ctx.store.tx(() => {
          db.prepare("UPDATE correlation_rule SET name=?, title=?, yaml=?, sha256=?, type=?, base_ids=?, updated_at=? WHERE tenant_id=? AND id=?").run(c.rule.name, c.rule.title, (req.body as { yaml: string }).yaml, c.rule.sha256, c.rule.type, JSON.stringify(c.ids), nowIso(), t, r.id);
          C.hist(t, r.id, "edited", "draft", "draft", who(p), null);
          ctx.record(p, "correlation.updated", r.id, { from_sha256: r.sha256, to_sha256: c.rule.sha256 });
          C.states.delete(r.id);
          return item(C.mustRow(t, r.id));
        });
      },
    });

    ctx.route({
      method: "POST", url: "/v1/correlations/:id/test", role: "analyst",
      schema: {
        summary: "Test the rule on all stored history (a leased job)", description: "Queues the test; the job reads every stored event through each base rule, replays the correlation over those hits and writes the report. It creates no alert and no firing.",
        params: idParams, response: { 202: { type: "object", additionalProperties: false, required: ["test_id", "status"], properties: { test_id: { type: "string" }, status: { type: "string" } } } },
      },
      handler(req, reply) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        if (r.status === "retired") throw refuse(409, "retired", "Not queued. The rule is retired.");
        const open = db.prepare("SELECT id FROM correlation_test WHERE tenant_id=? AND rule_id=? AND status IN ('queued','running')").get(t, r.id) as { id: string } | undefined;
        if (open) throw refuse(409, "conflict", `Not queued. Test ${open.id} for this rule has not finished.`);
        const vr = validateRule(r.yaml, C.limits);
        const res = vr.ok ? C.resolve(vr.rule.rules) : { problems: vr.problems };
        if ("problems" in res) throw refuse(409, "base_rule_missing", C.say(res.problems));
        const id = newId("ctest");
        return ctx.store.tx(() => {
          db.prepare("UPDATE correlation_rule SET base_ids=? WHERE tenant_id=? AND id=? AND status='draft'").run(JSON.stringify(res.ids), t, r.id);
          db.prepare("INSERT INTO correlation_test (tenant_id,id,rule_id,sha256,status,requested_by,requested_at) VALUES (?,?,?,?,?,?,?)").run(t, id, r.id, r.sha256, "queued", who(p), nowIso());
          ctx.record(p, "correlation.test", r.id, { phase: "requested", test_id: id, sha256: r.sha256 });
          reply.status(202);
          return { test_id: id, status: "queued" };
        });
      },
    });

    const promoteBody = { type: "object", additionalProperties: false, required: ["target", "reason"], properties: { target: { type: "string", enum: ["shadow", "active"] }, reason: { type: "string", minLength: 3, maxLength: 500 } } } as const;
    ctx.route({
      method: "POST", url: "/v1/correlations/:id/promote", role: "analyst",
      schema: {
        summary: "Move a correlation rule forward: draft to shadow, shadow to active",
        description: "To shadow: needs a complete tested-on-history report for this exact rule text. To active: needs the shadow dwell, an approval from a different person, an approver or admin with a fresh step-up; the approval is spent.",
        params: idParams, body: promoteBody, response: { 200: ruleItem },
      },
      async handler(req) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        const { target, reason } = req.body as { target: "shadow" | "active"; reason: string };
        const v = validateRule(r.yaml, C.limits);
        if (!v.ok) throw refuse(409, "rule_invalid", "Not promoted. The stored rule no longer validates.");
        const res = C.resolve(v.rule.rules);
        if ("problems" in res) throw refuse(409, "base_rule_missing", `Not promoted. ${C.say(res.problems)}`);
        if (target === "shadow") {
          if (r.status !== "draft") throw refuse(409, "wrong_state", `Not promoted. ${r.id} is ${r.status}; only a draft goes to shadow.`);
          const g = goodTest(t, r);
          const rep = g?.report ? (JSON.parse(g.report) as { complete?: boolean; incomplete_reason?: string }) : null;
          if (!g || !rep) throw refuse(409, "test_required", "Not promoted. Test this exact rule on history first (POST /v1/correlations/:id/test); the report is what lets it leave draft.");
          if (rep.complete !== true) throw refuse(409, "test_incomplete", `Not promoted. The history test is not complete: ${rep.incomplete_reason ?? "unknown"}`);
          return ctx.store.tx(() => {
            const cursor = (db.prepare("SELECT COALESCE(MAX(seq),0) m FROM rule_hits").get() as { m: number }).m;
            db.prepare("UPDATE correlation_rule SET status='shadow', base_ids=?, live_cursor=?, shadow_at=?, shadow_by=?, updated_at=? WHERE tenant_id=? AND id=? AND status='draft'").run(JSON.stringify(res.ids), cursor, nowIso(), who(p), nowIso(), t, r.id);
            C.hist(t, r.id, "promoted", "draft", "shadow", who(p), reason);
            ctx.record(p, "correlation.promoted", r.id, { from: "draft", to: "shadow", reason, test_id: g.id, history_fires: (rep as { fires?: number }).fires ?? null });
            C.states.delete(r.id);
            return item(C.mustRow(t, r.id));
          });
        }
        // to active
        if (!APPROVER.has(p.role)) throw refuse(403, "forbidden", "Not promoted. Making a correlation rule active takes an approver.");
        if (r.status !== "shadow") throw refuse(409, "wrong_state", `Not promoted. ${r.id} is ${r.status}; only a rule that has run in shadow goes active.`);
        if (!goodTest(t, r)) throw refuse(409, "test_required", "Not promoted. There is no completed history test for this exact rule text.");
        const inShadow = (Date.now() - Date.parse(r.shadow_at ?? r.updated_at)) / 1000;
        if (inShadow < cfg.minShadowSeconds) {
          const left = Math.ceil(cfg.minShadowSeconds - inShadow);
          throw new ServiceError(409, "dwell_not_met", `Not promoted. The rule has been in shadow for ${Math.floor(inShadow)} s; the minimum is ${cfg.minShadowSeconds} s. Ask again in ${left} s.`, left);
        }
        const nActive = (db.prepare("SELECT COUNT(*) n FROM correlation_rule WHERE tenant_id=? AND status='active'").get(t) as { n: number }).n;
        if (nActive >= cfg.maxActive) throw refuse(409, "too_many_active", `Not promoted. ${nActive} correlation rules are already active (limit ${cfg.maxActive}).`);
        const me = who(p);
        const approvals = db.prepare("SELECT * FROM correlation_approval WHERE tenant_id=? AND rule_id=? AND sha256=? AND status='issued' AND expires_at>? ORDER BY issued_at").all(t, r.id, r.sha256, nowIso()) as unknown as { id: string; approver: string }[];
        if (!approvals.length) throw refuse(400, "approval_required", `Not promoted. Activation needs an approval from a second person: an approver issues one with POST /v1/correlations/${r.id}/approvals.`);
        const other = approvals.find((a) => !same(a.approver, me) && !same(a.approver, r.shadow_by ?? ""));
        if (!other) throw refuse(403, "separation_of_duties", approvals.some((a) => same(a.approver, me)) ? "Not promoted. You issued the only approval. A different person activates." : "Not promoted. The only approval is from the person who put this rule in shadow. A different approver issues one.");
        await stepUp(req, p, "correlation.activate", r.id);
        return ctx.store.tx(() => {
          const used = db.prepare("UPDATE correlation_approval SET status='used', used_by=?, used_at=? WHERE tenant_id=? AND id=? AND status='issued'").run(me, nowIso(), t, other.id);
          if (Number(used.changes) !== 1) throw refuse(409, "conflict", "Not promoted. That approval was just used.");
          db.prepare("UPDATE correlation_rule SET status='active', active_at=?, active_by=?, updated_at=? WHERE tenant_id=? AND id=? AND status='shadow'").run(nowIso(), me, nowIso(), t, r.id);
          C.hist(t, r.id, "promoted", "shadow", "active", me, reason);
          ctx.record(p, "correlation.promoted", r.id, { from: "shadow", to: "active", reason, approval_id: other.id, approver: other.approver, activated_by: me });
          return item(C.mustRow(t, r.id));
        });
      },
    });

    ctx.route({
      method: "POST", url: "/v1/correlations/:id/approvals", role: "approver",
      schema: {
        summary: "Approve activating a correlation rule (first of two people)", description: "An approver with a fresh step-up, who did not put the rule in shadow. A different approver then activates it. Bound to this exact rule text; expires.",
        params: idParams, body: { type: "object", additionalProperties: false, required: ["reason"], properties: { reason: { type: "string", minLength: 3, maxLength: 500 } } },
        response: { 201: { type: "object", additionalProperties: false, required: ["id", "rule_id", "approver", "expires_at"], properties: { id: { type: "string" }, rule_id: { type: "string" }, approver: { type: "string" }, expires_at: { type: "string" } } } },
      },
      async handler(req, reply) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        if (r.status !== "shadow") throw refuse(409, "wrong_state", `Not approved. ${r.id} is ${r.status}; only a rule in shadow is approved for activation.`);
        if (!goodTest(t, r)) throw refuse(409, "test_required", "Not approved. There is no completed history test for this exact rule text.");
        if (same(who(p), r.shadow_by ?? "")) throw refuse(403, "separation_of_duties", "Not approved. You put this rule in shadow. A second person approves activation.");
        await stepUp(req, p, "correlation.approve", r.id);
        const id = newId("capp");
        const exp = new Date(Date.now() + cfg.approvalTtlSeconds * 1000).toISOString();
        const reason = (req.body as { reason: string }).reason;
        return ctx.store.tx(() => {
          db.prepare("UPDATE correlation_approval SET status='revoked' WHERE tenant_id=? AND rule_id=? AND approver=? AND status='issued'").run(t, r.id, who(p));
          db.prepare("INSERT INTO correlation_approval (tenant_id,id,rule_id,sha256,approver,reason,issued_at,expires_at,status) VALUES (?,?,?,?,?,?,?,?,?)").run(t, id, r.id, r.sha256, who(p), reason, nowIso(), exp, "issued");
          ctx.record(p, "correlation.approved", r.id, { approval_id: id, sha256: r.sha256, expires_at: exp, reason });
          reply.status(201);
          return { id, rule_id: r.id, approver: who(p), expires_at: exp };
        });
      },
    });

    const reasonBody = { type: "object", additionalProperties: false, required: ["reason"], properties: { reason: { type: "string", minLength: 3, maxLength: 500 } } } as const;
    ctx.route({
      method: "POST", url: "/v1/correlations/:id/rollback", role: "analyst",
      schema: { summary: "Roll a correlation rule back one step (active to shadow, shadow to draft)", params: idParams, body: reasonBody, response: { 200: ruleItem } },
      async handler(req) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        const to = r.status === "active" ? "shadow" : r.status === "shadow" ? "draft" : null;
        if (!to) throw refuse(409, "wrong_state", `Not rolled back. ${r.id} is ${r.status}.`);
        const reason = (req.body as { reason: string }).reason;
        return ctx.store.tx(() => {
          db.prepare("UPDATE correlation_rule SET status=?, paused=0, updated_at=?, active_at=CASE WHEN ?='shadow' THEN NULL ELSE active_at END, active_by=CASE WHEN ?='shadow' THEN NULL ELSE active_by END, shadow_at=CASE WHEN ?='draft' THEN NULL ELSE shadow_at END, shadow_by=CASE WHEN ?='draft' THEN NULL ELSE shadow_by END WHERE tenant_id=? AND id=?").run(to, nowIso(), to, to, to, to, t, r.id);
          db.prepare("UPDATE correlation_approval SET status='revoked' WHERE tenant_id=? AND rule_id=? AND status='issued'").run(t, r.id);
          if (to === "draft") { db.prepare("DELETE FROM correlation_state WHERE tenant_id=? AND rule_id=?").run(t, r.id); C.states.delete(r.id); }
          C.hist(t, r.id, "rolled_back", r.status, to, who(p), reason);
          ctx.record(p, "correlation.rolled_back", r.id, { from: r.status, to, reason });
          return item(C.mustRow(t, r.id));
        });
      },
    });
    ctx.route({
      method: "POST", url: "/v1/correlations/:id/pause", role: "analyst",
      schema: { summary: "Pause or resume a shadow or active correlation rule", params: idParams, body: { type: "object", additionalProperties: false, required: ["paused", "reason"], properties: { paused: { type: "boolean" }, reason: { type: "string", minLength: 3, maxLength: 500 } } }, response: { 200: ruleItem } },
      handler(req) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        const b = req.body as { paused: boolean; reason: string };
        if (r.status !== "shadow" && r.status !== "active") throw refuse(409, "wrong_state", `Not changed. ${r.id} is ${r.status}; only a shadow or active rule is paused.`);
        return ctx.store.tx(() => {
          // A paused rule's cursor stays where it was: on resume it reads the hits it missed, so a pause loses nothing.
          db.prepare("UPDATE correlation_rule SET paused=?, updated_at=? WHERE tenant_id=? AND id=?").run(b.paused ? 1 : 0, nowIso(), t, r.id);
          C.hist(t, r.id, b.paused ? "paused" : "resumed", r.status, r.status, who(p), b.reason);
          ctx.record(p, "correlation.paused", r.id, { paused: b.paused, reason: b.reason });
          return item(C.mustRow(t, r.id));
        });
      },
    });
    ctx.route({
      method: "POST", url: "/v1/correlations/:id/retire", role: "analyst",
      schema: { summary: "Retire a correlation rule (final)", params: idParams, body: reasonBody, response: { 200: ruleItem } },
      handler(req) {
        const p = ctx.principal(req), t = T_(req);
        const r = C.mustRow(t, (req.params as { id: string }).id);
        if (r.status === "retired") throw refuse(409, "wrong_state", "Not changed. Already retired.");
        const reason = (req.body as { reason: string }).reason;
        return ctx.store.tx(() => {
          db.prepare("UPDATE correlation_rule SET status='retired', retired_at=?, updated_at=? WHERE tenant_id=? AND id=?").run(nowIso(), nowIso(), t, r.id);
          db.prepare("UPDATE correlation_approval SET status='revoked' WHERE tenant_id=? AND rule_id=? AND status='issued'").run(t, r.id);
          db.prepare("DELETE FROM correlation_state WHERE tenant_id=? AND rule_id=?").run(t, r.id);
          C.states.delete(r.id);
          C.hist(t, r.id, "retired", r.status, "retired", who(p), reason);
          ctx.record(p, "correlation.retired", r.id, { from: r.status, reason });
          return item(C.mustRow(t, r.id));
        });
      },
    });
  },
  api(ctx) {
    const C = impls.get(ctx)!;
    return { drain: C.drain, runQueued: C.runQueued };
  },
});
