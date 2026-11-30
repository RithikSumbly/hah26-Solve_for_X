// Loads data/corpus-web (served at ./corpus-web/) and the SigmaHQ bundle (./rules/sigmahq.json).
// Runs inside the engine worker. Never edits, never samples differently from the data builder.

import type { ProcEvent, CellEvent } from './types';
import { toCellEvent } from './types';

export interface CorpusManifest {
  seed?: number;
  files: Record<string, { from?: string; full_events?: number; events: number; sha256: string; sampled?: boolean; gzip_bytes?: number }>;
  note?: string;
  [k: string]: unknown;
}

export interface LoadedCorpus {
  manifest: CorpusManifest;
  self: ProcEvent[];
  holdout: ProcEvent[];
  attacks: Record<string, ProcEvent[]>;
  ruleFiles: { name: string; yaml: string }[];
  notices: { name: string; text: string }[];
}

export function parseJsonl(text: string): ProcEvent[] {
  const out: ProcEvent[] = [];
  for (const line of text.split('\n')) {
    const s = line.trim();
    if (!s) continue;
    try {
      out.push(JSON.parse(s) as ProcEvent);
    } catch {
      /* a malformed line is skipped, never repaired */
    }
  }
  return out;
}

/**
 * onSelf runs as soon as normal activity is parsed, before the holdout, the attacks and the rules arrive,
 * so the first screen can paint its cells while the rest loads behind it.
 */
export async function loadCorpus(base: string, onProgress: (stage: string, done: number, total: number) => void, onSelf?: (self: ProcEvent[]) => void): Promise<LoadedCorpus> {
  const get = async (rel: string) => {
    const r = await fetch(new URL(rel, base).href);
    if (!r.ok) throw new Error(`${rel}: ${r.status}`);
    return r;
  };
  onProgress('Reading the corpus manifest', 0, 1);
  const manifest = (await (await get('corpus-web/manifest.json')).json()) as CorpusManifest;
  const names = Object.keys(manifest.files);
  const total = names.length + 1;
  let done = 0;
  const self: ProcEvent[] = [];
  const holdout: ProcEvent[] = [];
  const attacks: Record<string, ProcEvent[]> = {};
  const tick = (stage: string) => onProgress(stage, ++done, total);
  const selfName = names.find((n) => /self/.test(n) && !n.startsWith('attacks/'));
  const holdName = names.find((n) => /holdout/.test(n) && !n.startsWith('attacks/'));
  // self first: the cells need it
  if (selfName) {
    self.push(...parseJsonl(await (await get('corpus-web/' + selfName)).text()));
    tick('Reading normal activity');
    onSelf?.(self);
  }
  const rest = names.filter((n) => n !== selfName);
  await Promise.all(rest.map(async (n) => {
    const evs = parseJsonl(await (await get('corpus-web/' + n)).text());
    if (n === holdName) holdout.push(...evs);
    else if (n.startsWith('attacks/')) attacks[n.replace(/^attacks\//, '').replace(/\.jsonl$/, '')] = evs;
    tick(n === holdName ? 'Reading held-out activity' : 'Reading attack recordings');
  }));
  let ruleFiles: { name: string; yaml: string }[] = [];
  const notices: { name: string; text: string }[] = [];
  try {
    // the engine's own browser bundle of the SigmaHQ process_creation rules (engine/out/web)
    const files = (await (await get('engine-out/web/sigmahq.rules.json')).json()) as { path: string; text: string }[];
    ruleFiles = files.map((f) => ({ name: f.path, yaml: f.text }));
  } catch (e) {
    console.warn('[corpus] SigmaHQ bundle unavailable', e);
  }
  tick('Reading SigmaHQ rules');
  return { manifest, self, holdout, attacks, ruleFiles, notices };
}

const base = (p: string) => p.split(/[\\/]/).pop() || p;

/** A deterministic, varied set of real benign events for the pearl cells. */
export function pickCells(events: ProcEvent[], n: number, seed = 20261129): CellEvent[] {
  const freq = new Map<string, number>();
  for (const e of events) {
    const b = base(e.Image || '').toLowerCase();
    freq.set(b, (freq.get(b) || 0) + 1);
  }
  let maxF = 1;
  freq.forEach((v) => { if (v > maxF) maxF = v; });
  // group by image, shuffle deterministically, then take round-robin so the plasma is varied
  let s = seed >>> 0;
  const rnd = () => ((s = (Math.imul(s ^ (s >>> 15), 2246822519) + 0x9e3779b9) >>> 0) / 4294967296);
  const groups = new Map<string, ProcEvent[]>();
  const seenCmd = new Set<string>();
  for (const e of events) {
    if (!e.CommandLine || seenCmd.has(e.CommandLine)) continue;
    seenCmd.add(e.CommandLine);
    const b = base(e.Image || '').toLowerCase();
    const g = groups.get(b) || [];
    g.push(e);
    groups.set(b, g);
  }
  const keys = [...groups.keys()].sort();
  for (let i = keys.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [keys[i], keys[j]] = [keys[j], keys[i]]; }
  for (const k of keys) {
    const g = groups.get(k)!;
    for (let i = g.length - 1; i > 0; i--) { const j = Math.floor(rnd() * (i + 1)); [g[i], g[j]] = [g[j], g[i]]; }
  }
  const out: CellEvent[] = [];
  let round = 0;
  while (out.length < n) {
    let added = false;
    for (const k of keys) {
      const g = groups.get(k)!;
      if (round < g.length && round < 6) {
        const e = g[round];
        out.push(toCellEvent(e, Math.log1p(freq.get(k) || 1) / Math.log1p(maxF)));
        added = true;
        if (out.length >= n) break;
      }
    }
    if (!added) break;
    round++;
  }
  return out;
}
