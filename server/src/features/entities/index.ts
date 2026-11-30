/**
 * F5 entities and investigation. Hosts (event `Computer`) and users (event `User`) are derived, never entered: a catch-up over
 * `events` after a cursor of our own keeps counters, daily volume, an image count per entity, and an event index per entity.
 * Alerts, hunt findings, responses, rule hits and cases are read from their features' tables, read only (each is optional: a
 * missing feature shows as empty, never as an error). No route here changes state, so the feature writes no ledger entries.
 * See README.md for the timeline shape, which other features link to.
 */
import { ServiceError, defineFeature, type FastifyRequest, type FeatureContext } from "../runtime.ts";
import { FORMULA, RISK_MODEL, approxEdges, buildTree, decodeCursor, encodeCursor, globMatch, likeOf, riskOf, type TreeEvent, type TreeNode } from "./lib.ts";

const refuse = (status: number, code: string, m: string) => new ServiceError(status, code, m);
const nstr = { type: ["string", "null"] } as const;
const obj = (properties: Record<string, unknown>, required = Object.keys(properties)) => ({ type: "object", additionalProperties: false, required, properties }) as const;
const KIND = { type: "string", enum: ["host", "user"] } as const;
const NAME_MAX = 200;
const params = obj({ kind: KIND, id: { type: "string", minLength: 1, maxLength: NAME_MAX } });
const TYPES = ["event", "alert", "hunt_finding", "response"] as const;
const BATCH = 5000;
const iso = (ms: number) => new Date(ms).toISOString();
const OPEN = "status NOT IN ('resolved','suppressed')";

/** Event time as ISO UTC; the stored `UtcTime` is "YYYY-MM-DD HH:MM:SS.mmm". Falls back to the receipt time. */
function eventIso(utc: unknown, receivedAt: string): string {
  if (typeof utc === "string") {
    const ms = Date.parse(/z$|[+-]\d\d:?\d\d$/i.test(utc) ? utc.replace(" ", "T") : `${utc.replace(" ", "T")}Z`);
    if (Number.isFinite(ms)) return iso(ms);
  }
  return receivedAt;
}
const s = (x: unknown): string => (typeof x === "string" ? x : "");

const entityItem = obj({ kind: KIND, name: { type: "string" }, first_seen: { type: "string" }, last_seen: { type: "string" }, events_total: { type: "integer" }, risk: { type: "number" }, open_alerts: { type: "integer" } });
const factorItem = obj({ key: { type: "string" }, label: { type: "string" }, contribution: { type: "number" }, inputs: { type: "object", additionalProperties: true, properties: { _: {} } } });
const riskSchema = obj({ score: { type: "number" }, model_version: { type: "string" }, formula: { type: "string" }, factors: { type: "array", items: factorItem } });
const alertRow = obj({ id: { type: "string" }, rule_id: { type: "string" }, rule_title: nstr, status: { type: "string" }, urgency: { type: "string" }, severity: { type: "string" }, priority: { type: "integer" }, ring: { type: "string" }, hit_count: { type: "integer" }, first_seen: { type: "string" }, last_seen: { type: "string" } });
const timelineItem = obj({
  ts: { type: "string" }, type: { type: "string", enum: [...TYPES] }, id: { type: "string" }, title: { type: "string" },
  host: nstr, user: nstr, image: nstr, command: nstr, status: nstr, urgency: nstr, severity: nstr, rule_id: nstr, ref: nstr, count: { type: ["integer", "null"] },
});

export default defineFeature({
  name: "entities",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [],
  migrations: "migrations",
  config: {
    halfLifeDays: { type: "int", default: 7, min: 1, max: 365 },
    rareFleetPct: { type: "int", default: 1, min: 1, max: 50 },
    rareMinFleet: { type: "int", default: 3, min: 2, max: 100000 },
    rareMaxHere: { type: "int", default: 5, min: 1, max: 1000 },
  },
  register(ctx: FeatureContext<{ halfLifeDays: number; rareFleetPct: number; rareMinFleet: number; rareMaxHere: number }>) {
    const db = ctx.db;
    const T = (req: FastifyRequest) => ctx.tenant(req);
    const safe = <R>(f: () => R, dflt: R): R => { try { return f(); } catch { return dflt; } };

    // ---- derived counters ----
    function refresh(): number {
      const t = ctx.tenantId;
      let total = 0;
      for (;;) {
        const cur = (db.prepare("SELECT seq FROM entities_cursor WHERE tenant_id=? AND id=1").get(t) as { seq: number } | undefined)?.seq ?? 0;
        const rows = db.prepare("SELECT seq, id, received_at, json FROM events WHERE seq > ? ORDER BY seq LIMIT ?").all(cur, BATCH) as unknown as { seq: number; id: string; received_at: string; json: string }[];
        if (!rows.length) return total;
        const ent = new Map<string, { kind: string; lc: string; name: string; first: string; last: string; n: number }>();
        const day = new Map<string, { kind: string; lc: string; day: string; n: number }>();
        const proc = new Map<string, { kind: string; lc: string; il: string; image: string; first: string; last: string; n: number }>();
        const evs: { kind: string; lc: string; seq: number; id: string; ts: string }[] = [];
        for (const r of rows) {
          let e: Record<string, unknown>;
          try { e = JSON.parse(r.json) as Record<string, unknown>; } catch { continue; }
          const ts = eventIso(e.UtcTime, r.received_at);
          const image = s(e.Image);
          for (const [kind, v] of [["host", s(e.Computer)], ["user", s(e.User)]] as const) {
            const name = v.trim().slice(0, NAME_MAX);
            if (!name) continue;
            const lc = name.toLowerCase();
            const k = `${kind}\u0000${lc}`;
            const c = ent.get(k);
            if (c) { c.n++; if (ts < c.first) c.first = ts; if (ts > c.last) c.last = ts; } else ent.set(k, { kind, lc, name, first: ts, last: ts, n: 1 });
            const dk = `${k}\u0000${ts.slice(0, 10)}`;
            const d = day.get(dk); if (d) d.n++; else day.set(dk, { kind, lc, day: ts.slice(0, 10), n: 1 });
            if (image) {
              const pk = `${k}\u0000${image.toLowerCase()}`;
              const p = proc.get(pk);
              if (p) { p.n++; if (ts < p.first) p.first = ts; if (ts > p.last) p.last = ts; } else proc.set(pk, { kind, lc, il: image.toLowerCase(), image: image.slice(0, 500), first: ts, last: ts, n: 1 });
            }
            evs.push({ kind, lc, seq: r.seq, id: r.id, ts });
          }
        }
        const last = rows[rows.length - 1]!.seq;
        ctx.store.tx(() => {
          const iE = db.prepare("INSERT OR IGNORE INTO entities_entity (tenant_id,kind,name_lc,name,first_seen,last_seen,events_total) VALUES (?,?,?,?,?,?,0)");
          const uE = db.prepare("UPDATE entities_entity SET first_seen=MIN(first_seen,?), last_seen=MAX(last_seen,?), events_total=events_total+? WHERE tenant_id=? AND kind=? AND name_lc=?");
          for (const x of ent.values()) { iE.run(t, x.kind, x.lc, x.name, x.first, x.last); uE.run(x.first, x.last, x.n, t, x.kind, x.lc); }
          const iD = db.prepare("INSERT OR IGNORE INTO entities_daily (tenant_id,kind,name_lc,day,events) VALUES (?,?,?,?,0)");
          const uD = db.prepare("UPDATE entities_daily SET events=events+? WHERE tenant_id=? AND kind=? AND name_lc=? AND day=?");
          for (const x of day.values()) { iD.run(t, x.kind, x.lc, x.day); uD.run(x.n, t, x.kind, x.lc, x.day); }
          const iP = db.prepare("INSERT OR IGNORE INTO entities_proc (tenant_id,kind,name_lc,image_lc,image,events,first_seen,last_seen) VALUES (?,?,?,?,?,0,?,?)");
          const uP = db.prepare("UPDATE entities_proc SET events=events+?, first_seen=MIN(first_seen,?), last_seen=MAX(last_seen,?) WHERE tenant_id=? AND kind=? AND name_lc=? AND image_lc=?");
          for (const x of proc.values()) { iP.run(t, x.kind, x.lc, x.il, x.image, x.first, x.last); uP.run(x.n, x.first, x.last, t, x.kind, x.lc, x.il); }
          const upV = db.prepare("INSERT OR IGNORE INTO entities_ev (tenant_id,kind,name_lc,seq,id,ts) VALUES (?,?,?,?,?,?)");
          for (const x of evs) upV.run(t, x.kind, x.lc, x.seq, x.id, x.ts);
          db.prepare("INSERT OR IGNORE INTO entities_cursor (tenant_id,id,seq) VALUES (?,1,0)").run(t);
          db.prepare("UPDATE entities_cursor SET seq=? WHERE tenant_id=? AND id=1").run(last, t);
        });
        total += rows.length;
        if (rows.length < BATCH) return total;
      }
    }
    ctx.bus.on("events.ingested", () => { refresh(); });
    ctx.jobs.every("catchup", 30, () => { refresh(); });

    // ---- lookups ----
    interface Ent { kind: "host" | "user"; name_lc: string; name: string; first_seen: string; last_seen: string; events_total: number }
    function load(t: string, kind: string, id: string): Ent {
      refresh();
      const r = db.prepare("SELECT kind, name_lc, name, first_seen, last_seen, events_total FROM entities_entity WHERE tenant_id=? AND kind=? AND name_lc=?").get(t, kind, id.toLowerCase()) as unknown as Ent | undefined;
      if (!r) throw refuse(404, "not_found", `No events from this ${kind} in the retained range.`);
      return r;
    }
    interface AlertR { id: string; rule_id: string; rule_title: string | null; status: string; urgency: string; severity: string; priority: number; ring: string; hit_count: number; criticality: number; first_seen: string; last_seen: string }
    function alertsOf(t: string, e: Ent): AlertR[] {
      const cols = "a.id, a.rule_id, r.title AS rule_title, a.status, COALESCE(a.urgency, a.severity) AS urgency, a.severity, a.priority, a.ring, a.hit_count, a.criticality, a.first_seen, a.last_seen";
      return safe(() => (e.kind === "host"
        ? db.prepare(`SELECT ${cols} FROM alerts_alert a LEFT JOIN rules r ON r.id=a.rule_id WHERE a.tenant_id=? AND a.kind='alert' AND a.host=? ORDER BY a.last_seen DESC, a.id LIMIT 500`).all(t, e.name_lc)
        : db.prepare(`SELECT ${cols} FROM alerts_alert a LEFT JOIN rules r ON r.id=a.rule_id WHERE a.tenant_id=? AND a.kind='alert' AND a.id IN (SELECT h.alert_id FROM alerts_hit h JOIN entities_ev v ON v.tenant_id=h.tenant_id AND v.id=h.event_id WHERE h.tenant_id=? AND v.kind='user' AND v.name_lc=?) ORDER BY a.last_seen DESC, a.id LIMIT 500`).all(t, t, e.name_lc)) as unknown as AlertR[], []);
    }
    const isOpen = (a: { status: string }) => a.status !== "resolved" && a.status !== "suppressed";
    function fleetSize(t: string, kind: string): number { return (db.prepare("SELECT COUNT(*) c FROM entities_entity WHERE tenant_id=? AND kind=?").get(t, kind) as { c: number }).c; }
    interface Rare { image: string; events: number; first_seen: string; last_seen: string; entities_with_image: number }
    function rareOf(t: string, e: Ent, fleet: number): Rare[] {
      if (fleet < ctx.cfg.rareMinFleet) return [];
      const maxWith = Math.max(1, Math.floor((fleet * ctx.cfg.rareFleetPct) / 100));
      const rows = db.prepare("SELECT p.image, p.events, p.first_seen, p.last_seen, (SELECT COUNT(*) FROM entities_proc x WHERE x.tenant_id=p.tenant_id AND x.kind=p.kind AND x.image_lc=p.image_lc) AS entities_with_image FROM entities_proc p WHERE p.tenant_id=? AND p.kind=? AND p.name_lc=? AND p.events < ? ORDER BY p.first_seen DESC, p.image LIMIT 500").all(t, e.kind, e.name_lc, ctx.cfg.rareMaxHere) as unknown as Rare[];
      return rows.filter((r) => r.entities_with_image <= maxWith);
    }
    function level(t: string, e: Ent, open: AlertR[]): number {
      if (e.kind === "user") return open.length ? Math.max(...open.map((a) => a.criticality)) : RISK_MODEL.default_criticality;
      const assets = safe(() => db.prepare("SELECT glob, level FROM alerts_asset WHERE tenant_id=?").all(t) as unknown as { glob: string; level: number }[], []);
      const spec = (g: string) => g.replace(/[*?]/g, "").length;
      const hit = assets.filter((a) => globMatch(a.glob, e.name_lc)).sort((a, b) => spec(b.glob) - spec(a.glob) || b.level - a.level)[0];
      return hit ? hit.level : RISK_MODEL.default_criticality;
    }
    function riskFor(t: string, e: Ent, alerts: AlertR[], rare: Rare[]) {
      const open = alerts.filter(isOpen);
      const ms = [...open.map((a) => a.last_seen), ...rare.map((r) => r.last_seen)].map((x) => Date.parse(x)).filter(Number.isFinite);
      const sigMs = ms.length ? Math.max(...ms) : Date.parse(e.last_seen);
      const r = riskOf({ alertPriorities: open.map((a) => a.priority), alertUrgencies: open.map((a) => a.urgency), criticality: level(t, e, open), rareCount: rare.length, signalMs: sigMs, nowMs: Date.now(), halfLifeDays: ctx.cfg.halfLifeDays });
      return { score: r.score, model_version: RISK_MODEL.version, formula: FORMULA, factors: r.factors };
    }

    // ---- routes ----
    ctx.route({
      method: "GET", url: "/v1/entities/risk-model", role: "viewer",
      schema: { summary: "The risk model: formula and constants", description: FORMULA, response: { 200: obj({ version: { type: "string" }, formula: { type: "string" }, alert_weights: { type: "array", items: { type: "number" } }, alert_points: { type: "number" }, criticality_points_per_level: { type: "number" }, rare_points_each: { type: "number" }, rare_points_cap: { type: "number" }, half_life_days: { type: "integer" }, default_criticality: { type: "integer" } }) } },
      handler() { return { version: RISK_MODEL.version, formula: FORMULA, alert_weights: [...RISK_MODEL.alert_weights], alert_points: RISK_MODEL.alert_points, criticality_points_per_level: RISK_MODEL.criticality_points_per_level, rare_points_each: RISK_MODEL.rare_points_each, rare_points_cap: RISK_MODEL.rare_points_cap, half_life_days: ctx.cfg.halfLifeDays, default_criticality: RISK_MODEL.default_criticality }; },
    });

    ctx.route({
      method: "GET", url: "/v1/entities", role: "viewer",
      schema: {
        summary: "Hosts and users seen in events, with risk",
        description: `Entities are derived from stored events (host: Computer, user: User). q is a case-insensitive substring. sort: risk (computed over the 500 most recently seen matches), last_seen, volume. Risk: ${FORMULA}`,
        querystring: obj({ kind: KIND, q: { type: "string", maxLength: 100 }, sort: { type: "string", enum: ["risk", "last_seen", "volume"] }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 40 } }, []),
        response: { 200: obj({ entities: { type: "array", items: entityItem }, next_cursor: nstr, total: { type: "integer" } }) },
      },
      handler(req) {
        const t = T(req); refresh();
        const q = req.query as { kind?: "host" | "user"; q?: string; sort?: string; limit?: number; cursor?: string };
        const kind = q.kind ?? "host";
        let offset = 0;
        if (q.cursor) { const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8")); if (!Number.isInteger(n) || n < 0) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued."); offset = n; }
        const limit = q.limit ?? 50; const sort = q.sort ?? "last_seen";
        const where = ["tenant_id=?", "kind=?"]; const p: (string | number)[] = [t, kind];
        if (q.q?.trim()) { where.push("name_lc LIKE ? ESCAPE '\\'"); p.push(likeOf(q.q.trim().toLowerCase())); }
        const total = (db.prepare(`SELECT COUNT(*) c FROM entities_entity WHERE ${where.join(" AND ")}`).get(...p) as { c: number }).c;
        const fleet = fleetSize(t, kind);
        const view = (e: Ent) => { const al = alertsOf(t, e); const rk = riskFor(t, e, al, rareOf(t, e, fleet)); return { kind: e.kind, name: e.name, first_seen: e.first_seen, last_seen: e.last_seen, events_total: e.events_total, risk: rk.score, open_alerts: al.filter(isOpen).length }; };
        const cols = "kind, name_lc, name, first_seen, last_seen, events_total";
        let out: ReturnType<typeof view>[]; let more: boolean;
        if (sort === "risk") {
          const rows = db.prepare(`SELECT ${cols} FROM entities_entity WHERE ${where.join(" AND ")} ORDER BY last_seen DESC, name_lc LIMIT 500`).all(...p) as unknown as Ent[];
          const all = rows.map(view).sort((a, b) => b.risk - a.risk || (a.name < b.name ? -1 : 1));
          out = all.slice(offset, offset + limit); more = all.length > offset + limit;
        } else {
          const order = sort === "volume" ? "events_total DESC, name_lc" : "last_seen DESC, name_lc";
          const rows = db.prepare(`SELECT ${cols} FROM entities_entity WHERE ${where.join(" AND ")} ORDER BY ${order} LIMIT ? OFFSET ?`).all(...p, limit + 1, offset) as unknown as Ent[];
          out = rows.slice(0, limit).map(view); more = rows.length > limit;
        }
        return { entities: out, next_cursor: more ? Buffer.from(String(offset + limit)).toString("base64url") : null, total };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/entities/:kind/:id", role: "viewer",
      schema: {
        summary: "One host or user: first and last seen, volume by day, rare processes, alerts, rules hit, cases and an explainable risk score",
        description: `Rare process: an image seen on at most max(1, 1% of the fleet) entities of this kind (the fleet must have at least 3) and fewer than 5 times here. Alerts are read from the alerts feature (hosts by host name; users through the events their alerts hit); cases are the cases created from those alerts. Risk: ${FORMULA}`,
        params,
        response: {
          200: obj({
            entity: obj({ kind: KIND, name: { type: "string" }, first_seen: { type: "string" }, last_seen: { type: "string" }, events_total: { type: "integer" } }),
            volume_by_day: { type: "array", items: obj({ day: { type: "string" }, events: { type: "integer" } }) },
            fleet_size: { type: "integer" },
            rare_processes: { type: "array", items: obj({ image: { type: "string" }, events: { type: "integer" }, first_seen: { type: "string" }, last_seen: { type: "string" }, entities_with_image: { type: "integer" } }) },
            alerts: obj({ open: { type: "integer" }, closed: { type: "integer" }, items: { type: "array", items: alertRow } }),
            rules_hit: { type: "array", items: obj({ rule_id: { type: "string" }, title: nstr, ring: { type: "string" }, hits: { type: "integer" }, last_hit: { type: "string" } }) },
            cases: { type: "array", items: obj({ case_id: { type: "string" }, alert_id: { type: "string" } }) },
            risk: riskSchema,
          }),
        },
      },
      handler(req) {
        const t = T(req); const { kind, id } = req.params as { kind: string; id: string };
        const e = load(t, kind, id);
        const fleet = fleetSize(t, e.kind);
        const rare = rareOf(t, e, fleet);
        const al = alertsOf(t, e);
        const days = db.prepare("SELECT day, events FROM entities_daily WHERE tenant_id=? AND kind=? AND name_lc=? ORDER BY day DESC LIMIT 90").all(t, e.kind, e.name_lc) as unknown as { day: string; events: number }[];
        const rules = safe(() => db.prepare("SELECT h.rule_id, r.title, r.ring, COUNT(*) hits, MAX(h.ts) last_hit FROM rule_hits h JOIN entities_ev v ON v.id=h.event_id AND v.tenant_id=? AND v.kind=? AND v.name_lc=? LEFT JOIN rules r ON r.id=h.rule_id GROUP BY h.rule_id ORDER BY hits DESC, h.rule_id LIMIT 100").all(t, e.kind, e.name_lc) as unknown as { rule_id: string; title: string | null; ring: string | null; hits: number; last_hit: string }[], []);
        const ids = al.slice(0, 200).map((a) => a.id);
        const cases = ids.length ? safe(() => db.prepare(`SELECT DISTINCT to_value AS case_id, alert_id FROM alerts_history WHERE tenant_id=? AND field='case' AND to_value IS NOT NULL AND alert_id IN (${ids.map(() => "?").join(",")}) ORDER BY alert_id`).all(t, ...ids) as unknown as { case_id: string; alert_id: string }[], []) : [];
        return {
          entity: { kind: e.kind, name: e.name, first_seen: e.first_seen, last_seen: e.last_seen, events_total: e.events_total },
          volume_by_day: days.reverse(), fleet_size: fleet, rare_processes: rare,
          alerts: { open: al.filter(isOpen).length, closed: al.filter((a) => !isOpen(a)).length, items: al.slice(0, 50).map(({ criticality: _c, ...a }) => a) },
          rules_hit: rules.map((r) => ({ ...r, ring: r.ring ?? "unknown" })), cases,
          risk: riskFor(t, e, al, rare),
        };
      },
    });

    // ---- timeline ----
    function range(req: FastifyRequest, e: Ent) {
      const q = req.query as { from?: string; to?: string };
      const f = q.from ?? e.first_seen; const to = q.to ?? iso(Math.max(Date.now(), Date.parse(e.last_seen)));
      const fm = Date.parse(f), tm = Date.parse(to);
      if (!Number.isFinite(fm) || !Number.isFinite(tm)) throw refuse(400, "rejected", "Rejected. from and to must be ISO times.");
      if (fm > tm) throw refuse(400, "rejected", "Rejected. from is after to.");
      return { from: iso(fm), to: iso(tm) };
    }
    ctx.route({
      method: "GET", url: "/v1/entities/:kind/:id/timeline", role: "viewer",
      schema: {
        summary: "Time-ordered events, alerts, hunt findings and responses for one host or user",
        description: "Newest first, ordered by (ts desc, type:id desc). from/to are ISO times (default: the entity's first event to now). types is a comma list of event, alert, hunt_finding, response. limit 1-200 (default 100); next_cursor is opaque, pass it back unchanged. capped is true when the hunt-finding scan stopped at its 1,000-row bound, so older findings may be missing. ts is the event time for events, first_seen for alerts, the finding time, the response creation time.",
        params,
        querystring: obj({ from: { type: "string", maxLength: 40 }, to: { type: "string", maxLength: 40 }, types: { type: "string", maxLength: 60 }, limit: { type: "integer", minimum: 1, maximum: 200 }, cursor: { type: "string", maxLength: 400 } }, []),
        response: { 200: obj({ entity: obj({ kind: KIND, name: { type: "string" } }), from: { type: "string" }, to: { type: "string" }, items: { type: "array", items: timelineItem }, next_cursor: nstr, capped: { type: "boolean" } }) },
      },
      handler(req) {
        const t = T(req); const { kind, id } = req.params as { kind: string; id: string };
        const e = load(t, kind, id);
        const q = req.query as { types?: string; limit?: number; cursor?: string };
        const { from, to } = range(req, e);
        const types = q.types ? q.types.split(",").map((x) => x.trim()) : [...TYPES];
        for (const x of types) if (!(TYPES as readonly string[]).includes(x)) throw refuse(400, "rejected", `Rejected. types takes event, alert, hunt_finding, response; ${x.slice(0, 30)} is none of them.`);
        const limit = q.limit ?? 100;
        let cur: { ts: string; key: string } | null = null;
        if (q.cursor) { cur = decodeCursor(q.cursor); if (!cur) throw refuse(400, "rejected", "Rejected. The cursor is not one this service issued."); }
        const kc = (tsCol: string, keyExpr: string) => cur ? { sql: ` AND (${tsCol} < ? OR (${tsCol} = ? AND ${keyExpr} < ?))`, p: [cur.ts, cur.ts, cur.key] } : { sql: "", p: [] as string[] };
        type Item = { ts: string; type: (typeof TYPES)[number]; id: string; title: string; host: string | null; user: string | null; image: string | null; command: string | null; status: string | null; urgency: string | null; severity: string | null; rule_id: string | null; ref: string | null; count: number | null };
        const items: Item[] = []; let capped = false;
        const blank = { host: null, user: null, image: null, command: null, status: null, urgency: null, severity: null, rule_id: null, ref: null, count: null };
        if (types.includes("event")) {
          const k = kc("v.ts", "('event:'||v.id)");
          const rows = db.prepare(`SELECT v.seq, v.id, v.ts, e.json FROM entities_ev v JOIN events e ON e.seq=v.seq WHERE v.tenant_id=? AND v.kind=? AND v.name_lc=? AND v.ts>=? AND v.ts<=?${k.sql} ORDER BY v.ts DESC, v.id DESC LIMIT ?`).all(t, e.kind, e.name_lc, from, to, ...k.p, limit + 1) as unknown as { seq: number; id: string; ts: string; json: string }[];
          for (const r of rows) {
            let j: Record<string, unknown> = {}; try { j = JSON.parse(r.json) as Record<string, unknown>; } catch { /* shown without detail */ }
            const image = s(j.Image);
            items.push({ ...blank, ts: r.ts, type: "event", id: r.id, title: `Process ${image.split(/[\\/]/).pop() || "(unknown)"} started`, host: s(j.Computer) || null, user: s(j.User) || null, image: image || null, command: s(j.CommandLine).slice(0, 500) || null });
          }
        }
        if (types.includes("alert")) {
          const k = kc("a.first_seen", "('alert:'||a.id)");
          const hostSel = e.kind === "host" ? "a.host=?" : "a.id IN (SELECT h.alert_id FROM alerts_hit h JOIN entities_ev v ON v.tenant_id=h.tenant_id AND v.id=h.event_id WHERE h.tenant_id=? AND v.kind='user' AND v.name_lc=?)";
          const hp = e.kind === "host" ? [e.name_lc] : [t, e.name_lc];
          const rows = safe(() => db.prepare(`SELECT a.id, a.rule_id, a.status, COALESCE(a.urgency, a.severity) AS urgency, a.severity, a.first_seen, a.hit_count, a.host, r.title FROM alerts_alert a LEFT JOIN rules r ON r.id=a.rule_id WHERE a.tenant_id=? AND a.kind='alert' AND ${hostSel} AND a.first_seen>=? AND a.first_seen<=?${k.sql} ORDER BY a.first_seen DESC, a.id DESC LIMIT ?`).all(t, ...hp, from, to, ...k.p, limit + 1) as unknown as { id: string; rule_id: string; status: string; urgency: string; severity: string; first_seen: string; hit_count: number; host: string; title: string | null }[], []);
          for (const r of rows) items.push({ ...blank, ts: r.first_seen, type: "alert", id: r.id, title: `Alert: ${r.title ?? r.rule_id}`, host: r.host || null, status: r.status, urgency: r.urgency, severity: r.severity, rule_id: r.rule_id, ref: r.id, count: r.hit_count });
        }
        if (types.includes("hunt_finding")) {
          const k = kc("f.ts", "('hunt_finding:'||f.id)");
          const SCAN = 1000;
          const rows = safe(() => db.prepare(`SELECT f.id, f.hunt_id, f.event_ids, f.matched, f.ts, f.status, h.name FROM hunts_finding f LEFT JOIN hunts_hunt h ON h.tenant_id=f.tenant_id AND h.id=f.hunt_id WHERE f.tenant_id=? AND f.ts>=? AND f.ts<=?${k.sql} ORDER BY f.ts DESC, f.id DESC LIMIT ?`).all(t, from, to, ...k.p, SCAN) as unknown as { id: string; hunt_id: string; event_ids: string; matched: number; ts: string; status: string; name: string | null }[], []);
          const has = db.prepare("SELECT 1 x FROM entities_ev WHERE tenant_id=? AND kind=? AND name_lc=? AND id=? LIMIT 1");
          let taken = 0;
          for (const r of rows) {
            let ids: string[] = []; try { ids = (JSON.parse(r.event_ids) as unknown[]).filter((x): x is string => typeof x === "string").slice(0, 200); } catch { /* skip unreadable */ }
            if (!ids.some((x) => has.get(t, e.kind, e.name_lc, x))) continue;
            items.push({ ...blank, ts: r.ts, type: "hunt_finding", id: r.id, title: `Hunt finding: ${r.name ?? r.hunt_id}`, status: r.status, ref: r.hunt_id, count: r.matched });
            if (++taken > limit) break;
          }
          if (rows.length === SCAN && taken <= limit) capped = true;
        }
        if (types.includes("response")) {
          const k = kc("r.created_at", "('response:'||r.id)");
          const rows = safe(() => db.prepare(`SELECT r.id, r.created_at, r.status, r.verdict, r.rule_id FROM responses r WHERE r.id IN (SELECT e.response_id FROM entities_ev v JOIN events e ON e.seq=v.seq WHERE v.tenant_id=? AND v.kind=? AND v.name_lc=? AND e.response_id IS NOT NULL) AND r.created_at>=? AND r.created_at<=?${k.sql} ORDER BY r.created_at DESC, r.id DESC LIMIT ?`).all(t, e.kind, e.name_lc, from, to, ...k.p, limit + 1) as unknown as { id: string; created_at: string; status: string; verdict: string | null; rule_id: string | null }[], []);
          for (const r of rows) items.push({ ...blank, ts: r.created_at, type: "response", id: r.id, title: `Immune response ${r.status}${r.verdict ? `: ${r.verdict}` : ""}`, status: r.status, rule_id: r.rule_id, ref: r.id });
        }
        items.sort((a, b) => (a.ts === b.ts ? (`${a.type}:${a.id}` < `${b.type}:${b.id}` ? 1 : -1) : a.ts < b.ts ? 1 : -1));
        const page = items.slice(0, limit);
        const last = page[page.length - 1];
        return { entity: { kind: e.kind, name: e.name }, from, to, items: page, next_cursor: items.length > limit && last ? encodeCursor(last.ts, `${last.type}:${last.id}`) : null, capped };
      },
    });

    // ---- process tree ----
    interface TNode { id: string; ts: string; image: string; command: string; user: string; rules: { rule_id: string; ring: string }[]; children: TNode[] }
    ctx.route({
      method: "GET", url: "/v1/entities/:kind/:id/tree", role: "viewer",
      schema: {
        summary: "Process trees for recent activity on a host or user",
        description: "Built from ProcessGuid and ParentProcessGuid over the newest `limit` events in the range (default 300). Roots are processes whose parent is not among those events; each process is placed once (cycle safe); depth is capped. Without process GUIDs the response has mode 'approximate' and image-to-parent edges instead of a tree. Each node lists the rules that hit its event.",
        params,
        querystring: obj({ from: { type: "string", maxLength: 40 }, to: { type: "string", maxLength: 40 }, depth: { type: "integer", minimum: 1, maximum: 12 }, limit: { type: "integer", minimum: 1, maximum: 1000 } }, []),
        response: {
          200: obj({
            mode: { type: "string", enum: ["guid", "approximate", "empty"] }, note: nstr, events_considered: { type: "integer" }, nodes: { type: "integer" }, truncated: { type: "boolean" },
            roots: { type: "array", items: { type: "object", additionalProperties: true, properties: { id: { type: "string" } } } },
            edges: { type: "array", items: obj({ parent: { type: "string" }, image: { type: "string" }, count: { type: "integer" } }) },
          }),
        },
      },
      handler(req) {
        const t = T(req); const { kind, id } = req.params as { kind: string; id: string };
        const e = load(t, kind, id);
        const q = req.query as { depth?: number; limit?: number };
        const { from, to } = range(req, e);
        const rows = db.prepare("SELECT v.id, v.ts, e.json FROM entities_ev v JOIN events e ON e.seq=v.seq WHERE v.tenant_id=? AND v.kind=? AND v.name_lc=? AND v.ts>=? AND v.ts<=? ORDER BY v.ts DESC, v.id DESC LIMIT ?").all(t, e.kind, e.name_lc, from, to, q.limit ?? 300) as unknown as { id: string; ts: string; json: string }[];
        const evs: TreeEvent[] = [];
        for (const r of rows) {
          let j: Record<string, unknown> = {}; try { j = JSON.parse(r.json) as Record<string, unknown>; } catch { continue; }
          evs.push({ id: r.id, ts: r.ts, guid: s(j.ProcessGuid), parentGuid: s(j.ParentProcessGuid), image: s(j.Image), parentImage: s(j.ParentImage), command: s(j.CommandLine).slice(0, 1000), user: s(j.User) });
        }
        if (!evs.length) return { mode: "empty", note: "No events from this entity in this range.", events_considered: 0, nodes: 0, truncated: false, roots: [], edges: [] };
        const tree = buildTree(evs, q.depth ?? 6, 500);
        if (!tree) return { mode: "approximate", note: "Approximate: the source has no process GUIDs, so these are image-to-parent edges, not a tree.", events_considered: evs.length, nodes: 0, truncated: false, roots: [], edges: approxEdges(evs, 200) };
        const hits = new Map<string, { rule_id: string; ring: string }[]>();
        const want: string[] = []; const walk = (n: TreeNode) => { want.push(n.id); n.children.forEach(walk); }; tree.roots.forEach(walk);
        for (let i = 0; i < want.length; i += 200) {
          const part = want.slice(i, i + 200);
          for (const h of safe(() => db.prepare(`SELECT DISTINCT event_id, rule_id, ring FROM rule_hits WHERE event_id IN (${part.map(() => "?").join(",")})`).all(...part) as unknown as { event_id: string; rule_id: string; ring: string }[], [])) (hits.get(h.event_id) ?? hits.set(h.event_id, []).get(h.event_id)!).push({ rule_id: h.rule_id, ring: h.ring });
        }
        const dress = (n: TreeNode): TNode => ({ ...n, rules: hits.get(n.id) ?? [], children: n.children.map(dress) });
        return { mode: "guid", note: null, events_considered: evs.length, nodes: tree.nodes, truncated: tree.truncated, roots: tree.roots.map(dress), edges: [] };
      },
    });
  },
});
