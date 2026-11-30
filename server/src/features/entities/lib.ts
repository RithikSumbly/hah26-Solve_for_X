/** Pure parts of the entities feature: the risk model, the process tree, the paging cursor. No database here. */

export const RISK_MODEL = {
  version: "1.0",
  alert_weights: [0.5, 0.3, 0.2],
  alert_points: 50,
  criticality_points_per_level: 5,
  rare_points_each: 4,
  rare_points_cap: 20,
  default_criticality: 2,
} as const;

export const FORMULA =
  "score = open_alerts + criticality + rare_processes + recency_decay. " +
  "open_alerts = 50 x (0.5 p1 + 0.3 p2 + 0.2 p3) / 100, where p1..p3 are the priorities (0-100) of the entity's three highest open alerts (missing = 0). " +
  "criticality = 5 x (level - 1), level 1-4 from the asset table (users: the highest level among their open alerts), default 2. " +
  "rare_processes = min(20, 4 x number of rare processes). " +
  "recency_decay = -(open_alerts + criticality + rare_processes) x (1 - 0.5^(age_days / half_life_days)), age measured from the latest signal " +
  "(newest open alert or rare process; the entity's last event when there is none). The factors sum to the score; maximum before decay is 85. " +
  "An alert's priority is led by its urgency (the rule's severity moved by the host's criticality), not by the rule's severity alone.";

export interface Factor { key: string; label: string; contribution: number; inputs: Record<string, unknown> }
export interface RiskInput {
  alertPriorities: number[];
  /** Urgency of each open alert, same order as `alertPriorities`; shown in the factor so it says what the priorities rest on. */
  alertUrgencies?: string[];
  criticality: number; rareCount: number;
  /** Epoch ms of the latest signal, and now. */
  signalMs: number; nowMs: number; halfLifeDays: number;
}
const r2 = (n: number) => Math.round(n * 100) / 100;

export function riskOf(i: RiskInput): { score: number; factors: Factor[] } {
  const m = RISK_MODEL;
  const top = [...i.alertPriorities].sort((a, b) => b - a).slice(0, 3);
  const used = m.alert_weights.map((_, k) => top[k] ?? 0);
  const order = i.alertPriorities.map((p, k) => ({ p, u: i.alertUrgencies?.[k] ?? null })).sort((a, b) => b.p - a.p).slice(0, 3);
  const alerts = r2(m.alert_points * used.reduce((s, p, k) => s + m.alert_weights[k]! * (p / 100), 0));
  const crit = r2(m.criticality_points_per_level * (Math.min(4, Math.max(1, i.criticality)) - 1));
  const rare = r2(Math.min(m.rare_points_cap, m.rare_points_each * i.rareCount));
  const raw = r2(alerts + crit + rare);
  const ageDays = Math.max(0, (i.nowMs - i.signalMs) / 86_400_000);
  const decay = Math.pow(0.5, ageDays / i.halfLifeDays);
  const adj = r2(-raw * (1 - decay));
  const factors: Factor[] = [
    { key: "open_alerts", label: "Open alert priorities (led by urgency)", contribution: alerts, inputs: { top_priorities: used, ...(i.alertUrgencies ? { top_urgencies: order.map((o) => o.u) } : {}), basis: "Each priority is led by the alert's urgency (severity moved by the host's criticality), not by severity alone.", weights: m.alert_weights, points: m.alert_points } },
    { key: "criticality", label: "Asset criticality", contribution: crit, inputs: { level: i.criticality, points_per_level: m.criticality_points_per_level } },
    { key: "rare_processes", label: "Rare processes", contribution: rare, inputs: { count: i.rareCount, points_each: m.rare_points_each, cap: m.rare_points_cap } },
    { key: "recency_decay", label: "Recency decay", contribution: adj, inputs: { age_days: r2(ageDays), half_life_days: i.halfLifeDays, multiplier: Math.round(decay * 1000) / 1000 } },
  ];
  const score = Math.max(0, r2(factors.reduce((s, f) => s + f.contribution, 0)));
  return { score, factors };
}

/** Keyset cursor over (ts desc, "type:id" desc). */
export function encodeCursor(ts: string, key: string): string { return Buffer.from(JSON.stringify([ts, key])).toString("base64url"); }
export function decodeCursor(c: string): { ts: string; key: string } | null {
  try {
    const v = JSON.parse(Buffer.from(c, "base64url").toString("utf8"));
    if (Array.isArray(v) && v.length === 2 && typeof v[0] === "string" && typeof v[1] === "string" && v[0].length <= 40 && v[1].length <= 200) return { ts: v[0], key: v[1] };
  } catch { /* fall through */ }
  return null;
}

export interface TreeEvent { id: string; ts: string; guid: string; parentGuid: string; image: string; parentImage: string; command: string; user: string }
export interface TreeNode { id: string; ts: string; image: string; command: string; user: string; children: TreeNode[] }
const lc = (s: string) => s.toLowerCase();

/**
 * Process tree from ProcessGuid / ParentProcessGuid. Roots are events whose parent guid is not in the set. Cycle safe
 * (each node is placed once), depth and node caps. Returns null when no event carries a guid.
 */
export function buildTree(events: TreeEvent[], depthCap: number, nodeCap: number): { roots: TreeNode[]; nodes: number; truncated: boolean } | null {
  if (!events.some((e) => e.guid)) return null;
  const byGuid = new Map<string, TreeEvent>();
  for (const e of events) if (e.guid && !byGuid.has(lc(e.guid))) byGuid.set(lc(e.guid), e);
  const kids = new Map<string, TreeEvent[]>();
  const rootsE: TreeEvent[] = [];
  for (const e of events) {
    const p = e.parentGuid ? byGuid.get(lc(e.parentGuid)) : undefined;
    if (p && p !== e) { const l = kids.get(p.id) ?? []; l.push(e); kids.set(p.id, l); } else rootsE.push(e);
  }
  const placed = new Set<string>();
  let nodes = 0; let truncated = false;
  const mk = (e: TreeEvent, depth: number): TreeNode | null => {
    if (placed.has(e.id)) return null;
    if (nodes >= nodeCap) { truncated = true; return null; }
    placed.add(e.id); nodes++;
    const n: TreeNode = { id: e.id, ts: e.ts, image: e.image, command: e.command, user: e.user, children: [] };
    if (depth >= depthCap) { if (kids.get(e.id)?.length) truncated = true; return n; }
    for (const c of (kids.get(e.id) ?? []).sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0))) { const cn = mk(c, depth + 1); if (cn) n.children.push(cn); }
    return n;
  };
  const roots: TreeNode[] = [];
  for (const e of rootsE.sort((a, b) => (a.ts < b.ts ? 1 : -1))) { const n = mk(e, 1); if (n) roots.push(n); }
  // Events left unplaced sit on a pure guid cycle: show each as a root rather than dropping it.
  for (const e of events) { if (!placed.has(e.id)) { const n = mk(e, 1); if (n) roots.push(n); } }
  return { roots, nodes, truncated };
}

/** Without GUIDs: image-to-parent edges with counts. */
export function approxEdges(events: TreeEvent[], cap: number): { parent: string; image: string; count: number }[] {
  const m = new Map<string, { parent: string; image: string; count: number }>();
  for (const e of events) {
    const k = `${lc(e.parentImage)}\u0000${lc(e.image)}`;
    const c = m.get(k);
    if (c) c.count++; else m.set(k, { parent: e.parentImage, image: e.image, count: 1 });
  }
  return [...m.values()].sort((a, b) => b.count - a.count || (a.image < b.image ? -1 : 1)).slice(0, cap);
}

export function likeOf(s: string): string { return `%${s.replace(/[\\%_]/g, (c) => `\\${c}`)}%`; }
export function globMatch(glob: string, text: string): boolean {
  const g = glob.toLowerCase().replace(/\*+/g, "*"); const t = text.toLowerCase();
  let gi = 0, ti = 0, star = -1, mark = 0;
  while (ti < t.length) {
    if (gi < g.length && (g[gi] === "?" || g[gi] === t[ti])) { gi++; ti++; }
    else if (gi < g.length && g[gi] === "*") { star = gi++; mark = ti; }
    else if (star >= 0) { gi = star + 1; ti = ++mark; }
    else return false;
  }
  while (gi < g.length && g[gi] === "*") gi++;
  return gi === g.length;
}
