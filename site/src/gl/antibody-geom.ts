// The antibody's geometry, shared by the WebGL hero, the SVG mark, the favicon and the reduced editions.
// An IgG Y: two Fab arms (heavy + light chain, constant + variable domain each) and an Fc stem (CH2 + CH3 pairs).
// Its paratopes (the arm tips) carry the live rule: one loop per rule condition, mirrored on both arms,
// because both paratopes of a real antibody are identical.

import { hash01 } from '../lib/motion';

export interface Condition {
  field: string;
  modifier: string; // '' for an exact match
  value: string;
}

export interface Domain {
  c: [number, number];   // centre (local units, y up, hinge at origin)
  a: [number, number];   // unit axis of the long radius
  ra: number;            // long radius
  rs: number;            // short radius
  h: number;             // dome height
  chain: 0 | 1;          // 0 heavy, 1 light
  stage: number;         // 0..1: when it appears while budding (stem first, tips last)
}

export interface Loop {
  c: [number, number];   // centre of the loop ring
  r: number;             // ring radius
  t: number;             // tube radius
  dir: [number, number]; // unit direction the loop points (away from the tip)
  open: number;          // 0 closed ring .. 0.45 open hook: the modifier
  chain: 0 | 1 | 2;      // emerges from heavy (0), light (1) or between (2)
  index: number;         // condition index
}

export interface Strand { a: [number, number]; b: [number, number]; r: number; stage: number; }

export interface YGeometry {
  domains: Domain[];
  loops: Loop[];
  strands: Strand[];
  /** tip anchor (right arm) for annotations, in local units */
  tipRight: [number, number];
  tipLeft: [number, number];
  /** bounds in local units */
  bounds: { minX: number; maxX: number; minY: number; maxY: number };
}

export const ARM_ANGLE = (40 * Math.PI) / 180;

const HEAVY_FIELDS = /^(image|originalfilename|product|company|description|fileversion|hashes|imphash)/i;
const LIGHT_FIELDS = /^(parent)/i;

/** Accepts the engine's condition objects in a few likely shapes and normalises them. */
export function normaliseCondition(c: unknown): Condition {
  if (typeof c === 'string') {
    const m = c.match(/^\s*([A-Za-z]+)((?:\|[a-z0-9]+)*)\s*[:=]\s*(.*)$/);
    if (m) return { field: m[1], modifier: m[2].replace(/^\|/, ''), value: m[3].replace(/^['"]|['"]$/g, '') };
    return { field: 'CommandLine', modifier: 'contains', value: c };
  }
  const o = (c || {}) as Record<string, unknown>;
  const field = String(o.field ?? o.key ?? o.name ?? 'CommandLine');
  let modifier = o.modifier ?? o.modifiers ?? o.op ?? o.operator ?? '';
  if (Array.isArray(modifier)) modifier = modifier.join('|');
  let value = o.value ?? o.values ?? o.pattern ?? '';
  // the engine's WinnerCondition carries alternatives: the loop takes the longest one
  if (Array.isArray(value)) value = value.map(String).sort((a, b) => b.length - a.length)[0] ?? '';
  return { field, modifier: String(modifier), value: String(value) };
}

function rot(v: [number, number], ang: number): [number, number] {
  const c = Math.cos(ang), s = Math.sin(ang);
  return [v[0] * c - v[1] * s, v[0] * s + v[1] * c];
}

const n = (x: number, s: number, S: number) => Math.min(1, Math.log1p(Math.max(0, x) / s) / Math.log1p(S / s));

export function layoutY(conditions: Condition[], seed = 'mithridate'): YGeometry {
  const domains: Domain[] = [];
  const strands: Strand[] = [];
  const loops: Loop[] = [];

  // Fc stem: CH2 pair (slightly splayed) then CH3 pair
  const fc = [
    { y: -0.2, x: 0.07, ra: 0.118, rs: 0.079, tilt: 0.12, stage: 0.0 },
    { y: -0.418, x: 0.064, ra: 0.11, rs: 0.076, tilt: 0.03, stage: 0.0 },
  ];
  for (const f of fc) {
    for (const side of [-1, 1]) {
      const axis = rot([0, 1], -side * f.tilt);
      domains.push({ c: [side * f.x, f.y], a: axis, ra: f.ra, rs: f.rs, h: 0.072, chain: 0, stage: f.stage });
    }
  }

  const arms: { a: [number, number]; s: [number, number]; side: number }[] = [];
  for (const side of [-1, 1]) {
    const a: [number, number] = [side * Math.sin(ARM_ANGLE), Math.cos(ARM_ANGLE)];
    const s: [number, number] = [side * Math.cos(ARM_ANGLE), -Math.sin(ARM_ANGLE)]; // toward the arm's outer side
    arms.push({ a, s, side });
    const rows = [
      { along: 0.2, stage: 0.25 },  // constant domains CH1 / CL
      { along: 0.415, stage: 0.5 }, // variable domains VH / VL
    ];
    for (const row of rows) {
      for (const chain of [0, 1] as const) {
        const off = (chain === 0 ? -1 : 1) * 0.067; // heavy chain inside, light chain outside
        const c: [number, number] = [a[0] * row.along + s[0] * off, a[1] * row.along + s[1] * off];
        domains.push({ c, a, ra: 0.118, rs: 0.079, h: chain === 0 ? 0.074 : 0.066, chain, stage: row.stage });
      }
    }
    // hinge: the heavy chain of this arm joins the core
    strands.push({ a: [side * 0.012, -0.02], b: [a[0] * 0.15 - s[0] * 0.067, a[1] * 0.15 - s[1] * 0.067], r: 0.036, stage: 0.18 });
  }
  // the hinge core above the Fc
  strands.push({ a: [0, -0.115], b: [0, -0.01], r: 0.05, stage: 0.12 });

  // paratope loops: ordered heavy, between, light across the tip; mirrored on both arms
  const conds = conditions.slice(0, 8);
  const placed = conds.map((c, i) => ({
    c, i,
    chain: (HEAVY_FIELDS.test(c.field) ? 0 : LIGHT_FIELDS.test(c.field) ? 1 : 2) as 0 | 1 | 2,
  }));
  const order = { 0: 0, 2: 1, 1: 2 } as const;
  placed.sort((p, q) => order[p.chain] - order[q.chain] || p.i - q.i);
  const N = Math.max(1, placed.length);
  for (const arm of arms) {
    placed.forEach((p, k) => {
      const across = N === 1 ? 0 : -1 + (2 * k) / (N - 1); // -1 heavy side .. +1 light side
      const spread = Math.min(0.105, 0.05 + N * 0.012);
      const len = n(p.c.value.length, 3, 48);
      const r = 0.024 + 0.03 * len;
      const lean = across * (0.42 + N * 0.03) + (hash01(seed + p.c.value) - 0.5) * 0.18;
      const dir = rot(arm.a, -arm.side * lean);
      const base: [number, number] = [arm.a[0] * 0.52 + arm.s[0] * across * spread, arm.a[1] * 0.52 + arm.s[1] * across * spread];
      const mod = p.c.modifier.toLowerCase();
      const open = /re|regex/.test(mod) ? 0.0 : /contains/.test(mod) ? 0.16 : /startswith|endswith/.test(mod) ? 0.3 : 0.0;
      loops.push({
        c: [base[0] + dir[0] * r * 0.92, base[1] + dir[1] * r * 0.92],
        r, t: 0.0115 + 0.003 * len, dir, open, chain: p.chain, index: p.i,
      });
    });
  }

  const tipRight: [number, number] = [arms[1].a[0] * 0.6, arms[1].a[1] * 0.6];
  const tipLeft: [number, number] = [arms[0].a[0] * 0.6, arms[0].a[1] * 0.6];
  let minX = Infinity, maxX = -Infinity, minY = Infinity, maxY = -Infinity;
  for (const d of domains) {
    minX = Math.min(minX, d.c[0] - d.ra); maxX = Math.max(maxX, d.c[0] + d.ra);
    minY = Math.min(minY, d.c[1] - d.ra); maxY = Math.max(maxY, d.c[1] + d.ra);
  }
  for (const l of loops) {
    minX = Math.min(minX, l.c[0] - l.r - l.t); maxX = Math.max(maxX, l.c[0] + l.r + l.t);
    minY = Math.min(minY, l.c[1] - l.r - l.t); maxY = Math.max(maxY, l.c[1] + l.r + l.t);
  }
  return { domains, loops, strands, tipRight, tipLeft, bounds: { minX, maxX, minY, maxY } };
}

/** SVG path data for the mark: a single gold Y whose arms end in two soft loops (BRAND.md §8). */
export function markSvg(size = 64, stroke = '#E8B04B'): string {
  const s = size;
  const cx = s / 2, top = s * 0.16, hinge = s * 0.52, bottom = s * 0.9;
  const ax = Math.sin(ARM_ANGLE), ay = Math.cos(ARM_ANGLE);
  const L = (hinge - top) / ay;
  const tipL: [number, number] = [cx - ax * L * 0.8, hinge - ay * L * 0.8];
  const tipR: [number, number] = [cx + ax * L * 0.8, hinge - ay * L * 0.8];
  const lr = s * 0.085;
  const sw = s * 0.085;
  const loop = (t: [number, number], side: number) => {
    const c: [number, number] = [t[0] + side * ax * lr, t[1] - ay * lr];
    return `<circle cx="${c[0].toFixed(2)}" cy="${c[1].toFixed(2)}" r="${lr.toFixed(2)}" fill="none" stroke="${stroke}" stroke-width="${(sw * 0.62).toFixed(2)}"/>`;
  };
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${s} ${s}" width="${s}" height="${s}">` +
    `<path d="M${cx} ${bottom} L${cx} ${hinge} M${cx} ${hinge} L${tipL[0].toFixed(2)} ${tipL[1].toFixed(2)} M${cx} ${hinge} L${tipR[0].toFixed(2)} ${tipR[1].toFixed(2)}" fill="none" stroke="${stroke}" stroke-width="${sw.toFixed(2)}" stroke-linecap="round"/>` +
    loop(tipL, -1) + loop(tipR, 1) + `</svg>`;
}

/** Reads the detection items of a Sigma rule's YAML for a candidate's loops (visual only; the engine decides). */
export function conditionsFromYaml(yaml: string): Condition[] {
  const out: Condition[] = [];
  const lines = yaml.split('\n');
  let inDetection = false;
  let pending: { field: string; modifier: string; values: string[] } | null = null;
  const flush = () => {
    if (pending) {
      const v = pending.values.sort((a, b) => b.length - a.length)[0] || '';
      out.push({ field: pending.field, modifier: pending.modifier, value: v });
      pending = null;
    }
  };
  for (const raw of lines) {
    if (/^detection:/.test(raw)) { inDetection = true; continue; }
    if (inDetection && /^\S/.test(raw)) { flush(); inDetection = false; }
    if (!inDetection) continue;
    const item = raw.match(/^\s+([A-Za-z]+)((?:\|[a-z0-9]+)*):\s*(.*)$/);
    if (item && item[1] !== 'condition' && /^[A-Z]/.test(item[1])) {
      flush();
      pending = { field: item[1], modifier: item[2].replace(/^\|/, ''), values: [] };
      const v = item[3].trim().replace(/^['"]|['"]$/g, '');
      if (v) pending.values.push(v);
      continue;
    }
    const li = raw.match(/^\s+-\s+(.*)$/);
    if (li && pending) pending.values.push(li[1].trim().replace(/^['"]|['"]$/g, ''));
  }
  flush();
  return out;
}
