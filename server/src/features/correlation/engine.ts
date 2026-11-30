/**
 * The correlation evaluator: pure, no I/O. One `CorrState` per rule holds a sliding window per group key and consumes base-rule
 * hits one at a time, in any arrival order. The same code runs live (hits read from `rule_hits`) and over history (hits from
 * scanning stored events), so a replay over the same hits gives the same firings.
 *
 * Semantics (Sigma correlation specification v2.1.0; where the spec is silent the choice is stated here and in the report):
 *  - Window: sliding, ending at the newest hit of the group. A hit is inside when newest - hit.ts <= timespan: BOTH EDGES ARE
 *    INCLUSIVE (the spec does not say; two hits exactly `timespan` apart correlate). Time is the event's own UtcTime.
 *  - Group: strict. A hit joins the group of its exact group-by values (Computer is case-folded as the core folds hosts). A hit
 *    missing a group-by value is skipped and counted, never put in a group of its own.
 *  - event_count: hits of all listed rules, per group, in the window; fires when the condition holds for that count.
 *  - value_count: distinct values of the condition field over those hits; hits without the field are skipped and counted.
 *  - temporal: every listed rule has at least one hit inside one window. Order is not checked.
 *  - temporal_ordered: hits r1..rn of the listed rules, in listed order, strictly increasing by (time, event seq), so one event is never both steps, all inside one window.
 *  - Edge trigger: a group fires when its condition turns from false to true and does not fire again until it has been false once
 *    (checked at the next hit, after expired hits are dropped). A flood of hits yields one firing per episode, not one per hit.
 *
 * Bounds: at most `maxHitsPerGroup` hits kept per group and `maxGroups` groups per rule. At the hit bound the oldest hit is
 * dropped (for temporal types, the oldest hit of the rule with the most hits, so a quiet rule's only hit survives); at the group
 * bound the least recently updated group is dropped whole. Both are counted in `stats` and shown to the user as degraded coverage:
 * a group that lost hits can miss a firing, and never invents one. Hits older than newest - timespan arrive late and are dropped
 * and counted.
 */
import { condHolds, type CorrRule } from "./rule.ts";

export interface Hit { rule: number; ts: number; ord: number; eventId: string; value?: string }
export interface Fire { groupKey: string; ts: number; windowStart: number; count: number; eventIds: string[] }
export interface Bounds { maxHitsPerGroup: number; maxGroups: number }
export interface Stats { late: number; duplicate: number; skippedNoGroup: number; skippedNoValue: number; evictedHits: number; evictedGroups: number; fires: number }
export const emptyStats = (): Stats => ({ late: 0, duplicate: 0, skippedNoGroup: 0, skippedNoValue: 0, evictedHits: 0, evictedGroups: 0, fires: 0 });

interface Group { hits: Hit[]; newest: number; latched: boolean; dirty: boolean }
const cmp = (a: Hit, b: Hit) => a.ts - b.ts || a.ord - b.ord || a.rule - b.rule;

export class CorrState {
  readonly groups = new Map<string, Group>();
  readonly stats = emptyStats();
  /** Group keys dropped since the last `takeEvicted()`, so a store can delete their rows. */
  private evicted: string[] = [];
  private readonly spanMs: number;
  readonly rule: Pick<CorrRule, "type" | "rules" | "timespanS" | "cond">;
  readonly bounds: Bounds;
  constructor(rule: Pick<CorrRule, "type" | "rules" | "timespanS" | "cond">, bounds: Bounds) {
    this.rule = rule;
    this.bounds = bounds;
    this.spanMs = rule.timespanS * 1000;
  }

  takeEvicted(): string[] { const e = this.evicted; this.evicted = []; return e; }
  takeDirty(): [string, Group][] {
    const out: [string, Group][] = [];
    for (const [k, g] of this.groups) if (g.dirty) { out.push([k, g]); g.dirty = false; }
    return out;
  }

  push(groupKey: string, hit: Hit): Fire | null {
    let g = this.groups.get(groupKey);
    if (g) { this.groups.delete(groupKey); this.groups.set(groupKey, g); } // most recently used goes last
    else {
      while (this.groups.size >= this.bounds.maxGroups) {
        const oldest = this.groups.keys().next().value as string;
        this.groups.delete(oldest); this.evicted.push(oldest); this.stats.evictedGroups++;
      }
      g = { hits: [], newest: -Infinity, latched: false, dirty: true };
      this.groups.set(groupKey, g);
    }
    if (g.hits.length && hit.ts < g.newest - this.spanMs) { this.stats.late++; return null; }
    if (g.hits.some((h) => h.rule === hit.rule && h.eventId === hit.eventId)) { this.stats.duplicate++; return null; }
    // sorted insert
    let i = g.hits.length;
    while (i > 0 && cmp(g.hits[i - 1]!, hit) > 0) i--;
    g.hits.splice(i, 0, hit);
    g.newest = Math.max(g.newest, hit.ts);
    g.dirty = true;
    const floor = g.newest - this.spanMs;
    let cut = 0;
    while (cut < g.hits.length && g.hits[cut]!.ts < floor) cut++;
    if (cut) g.hits.splice(0, cut);
    while (g.hits.length > this.bounds.maxHitsPerGroup) { this.dropOne(g); this.stats.evictedHits++; }
    const m = this.match(g);
    if (!m) { g.latched = false; return null; }
    if (g.latched) return null;
    g.latched = true;
    this.stats.fires++;
    const start = Math.min(...m.hits.map((h) => h.ts));
    return { groupKey, ts: g.newest, windowStart: start, count: m.count, eventIds: [...new Set(m.hits.map((h) => h.eventId))].slice(0, 200) };
  }

  private dropOne(g: Group): void {
    if (this.rule.type === "temporal" || this.rule.type === "temporal_ordered") {
      const n = new Map<number, number>();
      for (const h of g.hits) n.set(h.rule, (n.get(h.rule) ?? 0) + 1);
      let best = -1, bestN = 0;
      for (const [r, c] of n) if (c > bestN) { best = r; bestN = c; }
      const idx = g.hits.findIndex((h) => h.rule === best);
      g.hits.splice(idx < 0 ? 0 : idx, 1);
    } else g.hits.shift();
  }

  private match(g: Group): { hits: Hit[]; count: number } | null {
    const t = this.rule.type;
    if (t === "event_count") return condHolds(this.rule.cond!, g.hits.length) ? { hits: g.hits, count: g.hits.length } : null;
    if (t === "value_count") {
      const vals = new Set<string>();
      for (const h of g.hits) if (h.value !== undefined) vals.add(h.value);
      return condHolds(this.rule.cond!, vals.size) ? { hits: g.hits, count: vals.size } : null;
    }
    if (t === "temporal") {
      const pick: Hit[] = [];
      for (const r of new Set(this.rule.rules.map((_, i) => i))) {
        const mine = g.hits.filter((h) => h.rule === r);
        if (!mine.length) return null;
        pick.push(mine[mine.length - 1]!);
      }
      return { hits: pick, count: pick.length };
    }
    // temporal_ordered: for each possible first hit, take the earliest next hit that is strictly later, and so on.
    const want = this.rule.rules.map((_, i) => i);
    for (const first of g.hits) {
      if (first.rule !== want[0]) continue;
      const chain = [first];
      let cur = first;
      for (let k = 1; k < want.length; k++) {
        const next = g.hits.find((h) => h.rule === want[k] && (h.ts > cur.ts || (h.ts === cur.ts && h.ord > cur.ord)));
        if (!next) break;
        chain.push(next); cur = next;
      }
      if (chain.length === want.length && cur.ts - first.ts <= this.spanMs) return { hits: chain, count: chain.length };
    }
    return null;
  }

  /** Snapshot and restore one group, for the persisted state. */
  static dump(g: Group): string { return JSON.stringify({ h: g.hits.map((h) => [h.rule, h.ts, h.ord, h.eventId, h.value ?? null]), n: g.newest, l: g.latched }); }
  restore(key: string, json: string): void {
    const o = JSON.parse(json) as { h: [number, number, number, string, string | null][]; n: number; l: boolean };
    this.groups.set(key, { hits: o.h.map(([rule, ts, ord, eventId, v]) => ({ rule, ts, ord, eventId, ...(v === null ? {} : { value: v }) })), newest: o.n, latched: o.l, dirty: false });
  }
  /** Live numbers for the page. */
  summary(): { groups: number; hits_held: number } {
    let n = 0;
    for (const g of this.groups.values()) n += g.hits.length;
    return { groups: this.groups.size, hits_held: n };
  }
}

/** Maps a hit's event to the group key and the counted value, or says why it is skipped. */
export function groupKeyOf(ev: Record<string, unknown>, groupBy: string[]): string | null {
  const parts: string[] = [];
  for (const f of groupBy) {
    const v = ev[f];
    if (v === undefined || v === null || v === "") return null;
    const s = String(v);
    parts.push(f === "Computer" ? s.trim().toLowerCase() : s);
  }
  return JSON.stringify(parts);
}
/** The event's own time in ms: UtcTime as UTC (the engine's "YYYY-MM-DD HH:MM:SS.mmm"), else the time it was received. */
export function eventTimeMs(ev: Record<string, unknown>, receivedAt: string): number | null {
  const u = typeof ev.UtcTime === "string" ? ev.UtcTime.trim() : "";
  if (u) {
    const t = Date.parse(/[zZ]|[+-]\d\d:?\d\d$/.test(u) ? u.replace(" ", "T") : u.replace(" ", "T") + "Z");
    if (Number.isFinite(t)) return t;
  }
  const r = Date.parse(receivedAt);
  return Number.isFinite(r) ? r : null;
}
