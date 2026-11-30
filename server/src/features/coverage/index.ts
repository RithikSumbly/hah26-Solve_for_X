/**
 * Coverage and rule hits. Two read-only routes and no tables:
 * - GET /v1/coverage: the ATT&CK techniques the existing SigmaHQ ruleset tags, and the techniques of the rules Mithridate bred.
 * - GET /v1/rules/:id/hits: the stored hits of one rule, newest first, paged.
 * Techniques are only what a rule's own `tags:` records (attack.tNNNN[.NNN]). Nothing is inferred from a title or a command line.
 */
import fs from "node:fs";
import path from "node:path";
import { ServiceError, defineFeature } from "../runtime.ts";

const TECH = /^attack\.(t\d{4}(?:\.\d{3})?)$/i;
/** Files read from the ruleset directory, as a ceiling against a misconfigured path. */
const MAX_RULE_FILES = 20_000;

/** The attack.tNNNN tags of a Sigma rule's text: only entries of the top-level `tags:` list. */
export function techniquesOfYaml(text: string): string[] {
  const out = new Set<string>();
  let inTags = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^tags\s*:/.test(line)) {
      inTags = true;
      for (const m of line.matchAll(/attack\.t\d{4}(?:\.\d{3})?/gi)) out.add(m[0].slice(7).toUpperCase());
      continue;
    }
    if (!inTags) continue;
    const item = line.match(/^\s*-\s*['"]?([^'"#\s]+)/);
    if (item) { const m = item[1]!.match(TECH); if (m) out.add(m[1]!.toUpperCase()); continue; }
    if (/^\S/.test(line)) inTags = false;
  }
  return [...out];
}

function walk(dir: string, acc: string[]): void {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (acc.length >= MAX_RULE_FILES) return;
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, acc);
    else if (/\.ya?ml$/i.test(e.name)) acc.push(p);
  }
}

interface Ruleset { rules: number; techniques: { id: string; rules: number }[] }
let cached: { dir: string; stamp: string; value: Ruleset } | null = null;

/** The directory is walked and stat'ed at most this often (a walk is thousands of synchronous calls on the event loop). */
const WALK_TTL_MS = 30_000;
const walked = new Map<string, { at: number; value: Ruleset }>();
function readRuleset(dir: string): Ruleset {
  const hit = walked.get(dir);
  if (hit && Date.now() - hit.at < WALK_TTL_MS) return hit.value;
  const value = readRulesetNow(dir);
  walked.set(dir, { at: Date.now(), value });
  return value;
}

/** Reads the ruleset directory; cached until the directory's file count or newest mtime changes. */
function readRulesetNow(dir: string): Ruleset {
  if (!fs.existsSync(dir)) return { rules: 0, techniques: [] };
  const files: string[] = [];
  walk(dir, files);
  files.sort();
  let newest = 0;
  for (const f of files) newest = Math.max(newest, fs.statSync(f).mtimeMs);
  const stamp = `${files.length}:${newest}`;
  if (cached && cached.dir === dir && cached.stamp === stamp) return cached.value;
  const count = new Map<string, number>();
  for (const f of files) for (const t of techniquesOfYaml(fs.readFileSync(f, "utf8"))) count.set(t, (count.get(t) ?? 0) + 1);
  const value = { rules: files.length, techniques: [...count.entries()].sort((a, b) => a[0].localeCompare(b[0])).map(([id, rules]) => ({ id, rules })) };
  cached = { dir, stamp, value };
  return value;
}

const RINGS = ["shadow", "canary", "enforce"] as const;
/** Rule bodies parsed since start (a counter the tests read to see that a cached answer parses nothing). */
let parsed = 0;

export default defineFeature({
  name: "coverage",
  version: "1.0.0",
  requires: [],
  ledgerKinds: [],
  routePrefixes: ["/v1/coverage"],
  api() {
    return { stats: () => ({ parsed }) };
  },
  register(ctx) {
    // The bred side is cached by a stamp of the rules table (count, newest row, retired, rings): until a rule is added, retired or moved
    // the 5,000 rule bodies are not line-split again, and a short TTL bounds the work of repeated calls whatever the stamp says.
    let bredCache: { stamp: string; at: number; value: { bred: { rule_id: string; technique: string; ring: string }[]; unmapped: number } } | null = null;
    ctx.route({
      method: "GET", url: "/v1/coverage", role: "viewer",
      schema: {
        summary: "ATT&CK techniques the SigmaHQ ruleset tags, and the techniques of the rules Mithridate bred (viewer)",
        description: "`ruleset` counts the rule files in the configured ruleset directory and, per technique, how many carry that `attack.tNNNN` tag. `bred` has one entry per technique tag of each live bred rule, with its ring; `bred_unmapped` counts live bred rules that record no technique and so appear nowhere in `bred`. Only recorded tags are used; nothing is inferred.",
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["ruleset", "bred", "bred_unmapped"],
            properties: {
              ruleset: {
                type: "object", additionalProperties: false, required: ["rules", "techniques"],
                properties: {
                  rules: { type: "integer" },
                  techniques: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "rules"], properties: { id: { type: "string" }, rules: { type: "integer" } } } },
                },
              },
              bred: { type: "array", items: { type: "object", additionalProperties: false, required: ["rule_id", "technique", "ring"], properties: { rule_id: { type: "string" }, technique: { type: "string" }, ring: { type: "string" } } } },
              bred_unmapped: { type: "integer" },
            },
          },
        },
      },
      handler() {
        const ruleset = readRuleset(ctx.coreConfig.rulesDir);
        const st = ctx.db.prepare("SELECT COUNT(*) n, COALESCE(MAX(rowid),0) m, COALESCE(SUM(retired),0) r, COALESCE(SUM(ring='canary'),0) c, COALESCE(SUM(ring='enforce'),0) e, COALESCE(SUM(length(yaml)),0) l FROM rules").get() as Record<string, number>;
        const stamp = `${st["n"]}:${st["m"]}:${st["r"]}:${st["c"]}:${st["e"]}:${st["l"]}`;
        if (!bredCache || bredCache.stamp !== stamp || Date.now() - bredCache.at > WALK_TTL_MS) {
          const rows = ctx.db.prepare("SELECT id, yaml, ring FROM rules WHERE retired=0 ORDER BY created_at, rowid LIMIT 5000").all() as { id: string; yaml: string; ring: string }[];
          const bred: { rule_id: string; technique: string; ring: string }[] = [];
          let unmapped = 0;
          for (const r of rows) {
            parsed++;
            const ts = techniquesOfYaml(r.yaml);
            if (!ts.length) unmapped++;
            for (const t of ts) bred.push({ rule_id: r.id, technique: t, ring: r.ring });
          }
          bredCache = { stamp, at: Date.now(), value: { bred, unmapped } };
        }
        return { ruleset, bred: bredCache.value.bred, bred_unmapped: bredCache.value.unmapped };
      },
    });

    ctx.route({
      method: "GET", url: "/v1/rules/:id/hits", role: "viewer",
      schema: {
        summary: "Stored hits of one rule, newest first, paged (viewer)",
        description: "From the stored `rule_hits`: event id, the ring the rule was in, time, and the event's host and image when the event is still stored. `total` and `by_ring` count every stored hit; `last_hit_at` is the newest. Page with `cursor`.",
        params: { type: "object", additionalProperties: false, required: ["id"], properties: { id: { type: "string", minLength: 1, maxLength: 64, pattern: "^[A-Za-z0-9_.-]+$" } } },
        querystring: { type: "object", additionalProperties: false, properties: { limit: { type: "integer", minimum: 1, maximum: 200, default: 50 }, ring: { type: "string", enum: [...RINGS] }, cursor: { type: "string", maxLength: 40 } } },
        response: {
          200: {
            type: "object", additionalProperties: false, required: ["rule_id", "total", "by_ring", "last_hit_at", "hits", "next_cursor"],
            properties: {
              rule_id: { type: "string" }, total: { type: "integer" }, last_hit_at: { type: ["string", "null"] },
              by_ring: { type: "object", additionalProperties: { type: "integer" } },
              hits: { type: "array", items: { type: "object", additionalProperties: false, required: ["id", "event_id", "ring", "ts", "host", "image"], properties: { id: { type: "integer" }, event_id: { type: "string" }, ring: { type: "string" }, ts: { type: "string" }, host: { type: ["string", "null"] }, image: { type: ["string", "null"] } } } },
              next_cursor: { type: ["string", "null"] },
            },
          },
        },
      },
      handler(req) {
        const { id } = req.params as { id: string };
        const q = req.query as { limit?: number; ring?: string; cursor?: string };
        if (!ctx.db.prepare("SELECT 1 FROM rules WHERE id=?").get(id)) throw new ServiceError(404, "not_found", `No rule ${id}. Check the id on the Detections page.`);
        const limit = q.limit ?? 50;
        let before = Number.MAX_SAFE_INTEGER;
        if (q.cursor) {
          const n = Number(Buffer.from(q.cursor, "base64url").toString("utf8"));
          if (!Number.isInteger(n) || n < 1) throw new ServiceError(400, "rejected", "Rejected. The cursor is not one this service issued.");
          before = n;
        }
        const byRing = Object.fromEntries((ctx.db.prepare("SELECT ring k, COUNT(*) c FROM rule_hits WHERE rule_id=? GROUP BY ring").all(id) as { k: string; c: number }[]).map((r) => [r.k, r.c]));
        const total = Object.values(byRing).reduce((a, b) => a + b, 0);
        const last = (ctx.db.prepare("SELECT MAX(ts) t FROM rule_hits WHERE rule_id=?").get(id) as { t: string | null }).t;
        const rows = ctx.db.prepare(
          `SELECT h.seq, h.event_id, h.ring, h.ts,
             (SELECT json_extract(e.json, '$.Computer') FROM events e WHERE e.id=h.event_id ORDER BY e.seq DESC LIMIT 1) host,
             (SELECT json_extract(e.json, '$.Image') FROM events e WHERE e.id=h.event_id ORDER BY e.seq DESC LIMIT 1) image
           FROM rule_hits h WHERE h.rule_id=? AND h.seq<?${q.ring ? " AND h.ring=?" : ""} ORDER BY h.seq DESC LIMIT ?`,
        ).all(...(q.ring ? [id, before, q.ring, limit + 1] : [id, before, limit + 1])) as { seq: number; event_id: string; ring: string; ts: string; host: unknown; image: unknown }[];
        const page = rows.slice(0, limit);
        const str = (v: unknown) => (typeof v === "string" ? v : null);
        return {
          rule_id: id, total, by_ring: byRing, last_hit_at: last,
          hits: page.map((r) => ({ id: r.seq, event_id: r.event_id, ring: r.ring, ts: r.ts, host: str(r.host), image: str(r.image) })),
          next_cursor: rows.length > limit ? Buffer.from(String(page[page.length - 1]!.seq)).toString("base64url") : null,
        };
      },
    });
  },
});
