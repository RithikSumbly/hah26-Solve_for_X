// Build-time facts: every number the page prints that the engine does not compute live in the browser.
// They come from the engine's own output (engine/out/bench.json, engine/keys/public.json, the bench
// certificates) and the data builder's manifests (data/corpus/manifest.json, data/corpus-web/manifest.json).
//
// Used by vite.config.ts (the virtual module "virtual:engine-facts" and the numbers prerendered into
// index.html) and by scripts/check-numbers.ts, which fails the build when a number on the built page
// differs from its source. Nothing here is typed by hand: a number on the page is a named fact below,
// read from a file the engine or the data builder writes.
//
// Plain TypeScript with erasable syntax only, so Node runs it directly (node scripts/check-numbers.ts).

import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { formatNumber, type NumberFormat } from '../src/lib/numbers.ts';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

export interface VariantInfo {
  certificate: string;
  eventId: string;
  parentId: string;
  family: string;
  seed: number;
  file: string;
  verdict: string | null;
}

export interface Sources {
  project: string;
  benchPath: string;
  bench: Json;
  publicKey: Json | null;
  variant: VariantInfo | null;
  manifest: Json | null;
  webManifest: Json | null;
}

const readJson = (p: string): Json | null => (fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : null);

/**
 * Reads every source file once. MITHRIDATE_BENCH points the check at another copy of bench.json (used to
 * prove the check fails when the bench and the built page disagree, without touching the engine's file).
 */
export function readSources(project: string, env: Record<string, string | undefined> = process.env): Sources {
  const benchPath = env.MITHRIDATE_BENCH ? path.resolve(env.MITHRIDATE_BENCH) : path.join(project, 'engine', 'out', 'bench.json');
  const bench = readJson(benchPath);
  if (!bench) throw new Error(`facts: ${benchPath} is missing; run the engine bench first`);
  let variant: VariantInfo | null = null;
  const certDir = path.join(project, 'engine', 'out', 'bench', 'certificates');
  if (fs.existsSync(certDir)) {
    const vf = fs.readdirSync(certDir).sort().find((n) => /__variant\.json$/.test(n));
    if (vf) {
      const c = readJson(path.join(certDir, vf));
      const d = c?.body?.incident?.derivedFrom?.[0];
      if (d) variant = { certificate: vf, eventId: d.eventId, parentId: d.parentId, family: d.family, seed: d.seed, file: vf.replace(/__variant\.json$/, ''), verdict: c.body.gate?.verdict ?? null };
    }
  }
  return {
    project,
    benchPath,
    bench,
    publicKey: readJson(path.join(project, 'engine', 'keys', 'public.json')),
    variant,
    manifest: readJson(path.join(project, 'data', 'corpus', 'manifest.json')),
    webManifest: readJson(path.join(project, 'data', 'corpus-web', 'manifest.json')),
  };
}

// ------------------------------------------------------------------ the comparison split

interface Side { tested: number; caught: number; recall: number | null }
const side = (tested: number, caught: number): Side => ({ tested, caught, recall: tested > 0 ? caught / tested : null });
const sum = (xs: Side[]) => side(xs.reduce((a, x) => a + (x?.tested ?? 0), 0), xs.reduce((a, x) => a + (x?.caught ?? 0), 0));

/**
 * Like-for-like rows are the attack recordings SigmaHQ already catches (verdict "known": the rule is bred for
 * comparison only). Gap rows are the ones where SigmaHQ missed at least one original event (shadow or
 * reject), where its low recall on the variants is by construction. Both are summed from the bench's own
 * per-file rows; the like-for-like sums must equal the bench summary (checked by check-numbers).
 */
export function split(bench: Json) {
  const all: Json[] = bench?.rows ?? [];
  // file counts cover every recording; variant sums cover the recordings where a rule was bred (the engine's definitions)
  const rows: Json[] = all.filter((r: Json) => r.ruleId);
  const like = rows.filter((r) => r.verdict === 'known');
  const gap = rows.filter((r) => r.verdict !== 'known');
  const likeFiles = all.filter((r) => r.verdict === 'known').length;
  const gapFiles = all.filter((r) => r.verdict !== 'known').length;
  const tally = (rs: Json[]) => ({
    ours: rs.filter((r) => r.result === 'ours better').length,
    ties: rs.filter((r) => r.result === 'tie').length,
    sigmahq: rs.filter((r) => r.result === 'SigmaHQ better').length,
  });
  return {
    bred: rows.length,
    like: { files: likeFiles, bred: like.length, ours: sum(like.map((r) => r.ours)), sigmahq: sum(like.map((r) => r.sigmahqAny)), sigmahqMed: sum(like.map((r) => r.sigmahqMediumPlus)), better: tally(like) },
    gap: { files: gapFiles, bred: gap.length, ours: sum(gap.map((r) => r.ours)), sigmahq: sum(gap.map((r) => r.sigmahqAny)), sigmahqMed: sum(gap.map((r) => r.sigmahqMediumPlus)), better: tally(gap) },
  };
}

// ------------------------------------------------------------------ named facts

export interface FactDef {
  /** Where the number comes from, in words a reader can follow to the file. */
  from: string;
  get: (s: Sources) => number | null | undefined;
  /** Shown only inside a data-if-fact block, so a bench without it is not an error. */
  optional?: boolean;
}

const S = (s: Sources) => s.bench?.summary ?? {};
/** Engine round 3 writes the split itself (summary.headline); earlier benches are split here from their rows. */
const H = (s: Sources) => S(s).headline ?? null;
const T = (s: Sources) => S(s).trees ?? null;
const trainFile = (s: Sources) => s.manifest?.files?.['benign.train.jsonl'];
const holdFile = (s: Sources) => s.manifest?.files?.['benign.holdout.jsonl'];

export const FACTS: Record<string, FactDef> = {
  'bench.files': { from: 'engine/out/bench.json summary.files', get: (s) => S(s).files },
  'bench.events': { from: 'engine/out/bench.json summary.attackEvents', get: (s) => S(s).attackEvents },
  'bench.known': { from: 'engine/out/bench.json summary.verdicts.known', get: (s) => S(s).verdicts?.known },
  'bench.shadow': { from: 'engine/out/bench.json summary.verdicts.shadow', get: (s) => S(s).verdicts?.shadow },
  'bench.reject': { from: 'engine/out/bench.json summary.verdicts.reject', get: (s) => S(s).verdicts?.reject },
  'bench.bred': { from: 'engine/out/bench.json summary.headline.holdout.oursAllBred.rules (else rows with a ruleId)', get: (s) => H(s)?.holdout?.oursAllBred?.rules ?? split(s.bench).bred },

  'like.files': { from: 'engine/out/bench.json summary.headline.likeForLike.files (else rows with verdict known)', get: (s) => H(s)?.likeForLike?.files ?? split(s.bench).like.files },
  'like.bred': { from: 'engine/out/bench.json rows with verdict known and a bred rule', get: (s) => split(s.bench).like.bred },
  'gap.bred': { from: 'engine/out/bench.json rows with verdict shadow or reject and a bred rule', get: (s) => split(s.bench).gap.bred },
  'like.ours.tested': { from: 'engine/out/bench.json summary.headline.likeForLike.ours.tested (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.ours?.tested ?? S(s).freshVariantsKnownRows?.ours?.tested },
  'like.ours.caught': { from: 'engine/out/bench.json summary.headline.likeForLike.ours.caught (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.ours?.caught ?? S(s).freshVariantsKnownRows?.ours?.caught },
  'like.ours.recall': { from: 'engine/out/bench.json summary.headline.likeForLike.ours.recall (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.ours?.recall ?? S(s).freshVariantsKnownRows?.ours?.recall },
  'like.sigmahq.tested': { from: 'engine/out/bench.json summary.headline.likeForLike.sigmahqAny.tested (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.sigmahqAny?.tested ?? S(s).freshVariantsKnownRows?.sigmahqAny?.tested },
  'like.sigmahq.caught': { from: 'engine/out/bench.json summary.headline.likeForLike.sigmahqAny.caught (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.sigmahqAny?.caught ?? S(s).freshVariantsKnownRows?.sigmahqAny?.caught },
  'like.sigmahq.recall': { from: 'engine/out/bench.json summary.headline.likeForLike.sigmahqAny.recall (else freshVariantsKnownRows)', get: (s) => H(s)?.likeForLike?.sigmahqAny?.recall ?? S(s).freshVariantsKnownRows?.sigmahqAny?.recall },
  'like.better.sigmahq': { from: 'engine/out/bench.json summary.headline.likeForLike.perFile.sigmahqBetter (else perFileComparison.knownRows)', get: (s) => H(s)?.likeForLike?.perFile?.sigmahqBetter ?? S(s).perFileComparison?.knownRows?.sigmahqBetter },
  'like.better.ties': { from: 'engine/out/bench.json summary.headline.likeForLike.perFile.ties (else perFileComparison.knownRows)', get: (s) => H(s)?.likeForLike?.perFile?.ties ?? S(s).perFileComparison?.knownRows?.ties },
  'like.better.ours': { from: 'engine/out/bench.json summary.headline.likeForLike.perFile.oursBetter (else perFileComparison.knownRows)', get: (s) => H(s)?.likeForLike?.perFile?.oursBetter ?? S(s).perFileComparison?.knownRows?.oursBetter },

  'gap.files': { from: 'engine/out/bench.json summary.headline.gaps.files (else rows with verdict shadow or reject)', get: (s) => H(s)?.gaps?.files ?? split(s.bench).gap.files },
  'gap.ours.tested': { from: 'engine/out/bench.json summary.headline.gaps.ours.tested (else gap rows summed)', get: (s) => H(s)?.gaps?.ours?.tested ?? split(s.bench).gap.ours.tested },
  'gap.ours.caught': { from: 'engine/out/bench.json summary.headline.gaps.ours.caught (else gap rows summed)', get: (s) => H(s)?.gaps?.ours?.caught ?? split(s.bench).gap.ours.caught },
  'gap.ours.recall': { from: 'engine/out/bench.json summary.headline.gaps.ours.recall (else gap rows summed)', get: (s) => H(s)?.gaps?.ours?.recall ?? split(s.bench).gap.ours.recall },
  'gap.sigmahq.caught': { from: 'engine/out/bench.json summary.headline.gaps.sigmahqAny.caught (else gap rows summed)', get: (s) => H(s)?.gaps?.sigmahqAny?.caught ?? split(s.bench).gap.sigmahq.caught },
  'gap.sigmahq.recall': { from: 'engine/out/bench.json summary.headline.gaps.sigmahqAny.recall (else gap rows summed)', get: (s) => H(s)?.gaps?.sigmahqAny?.recall ?? split(s.bench).gap.sigmahq.recall },

  'holdout.events': { from: 'engine/out/bench.json summary.headline.holdout.events (else summary.holdout.events)', get: (s) => H(s)?.holdout?.events ?? S(s).holdout?.events },
  'holdout.ours': { from: 'engine/out/bench.json summary.headline.holdout.oursAllBred.hits (else summary.holdout.oursTotalHits)', get: (s) => H(s)?.holdout?.oursAllBred?.hits ?? S(s).holdout?.oursTotalHits },
  'holdout.sigmahqMed': { from: 'engine/out/bench.json summary.headline.holdout.sigmahqMediumPlus.uniqueEventsHit (else summary.holdout)', get: (s) => H(s)?.holdout?.sigmahqMediumPlus?.uniqueEventsHit ?? S(s).holdout?.sigmahqMediumPlusUniqueEventsHit },
  'holdout.sigmahqAny': { from: 'engine/out/bench.json summary.headline.holdout.sigmahqAll.uniqueEventsHit (else summary.holdout)', get: (s) => H(s)?.holdout?.sigmahqAll?.uniqueEventsHit ?? S(s).holdout?.sigmahqAnyRuleUniqueEventsHit },

  // process trees (engine round 3): misses covered one process later
  'trees.missed': { from: 'engine/out/bench.json summary.trees.sigmahqMissedEvents', get: (s) => T(s)?.sigmahqMissedEvents , optional: true },
  'trees.missedWithDescendant': { from: 'engine/out/bench.json summary.trees.sigmahqMissedWithCaughtDescendant', get: (s) => T(s)?.sigmahqMissedWithCaughtDescendant , optional: true },
  'trees.coveredLaterFiles': { from: 'engine/out/bench.json summary.trees.gapFilesMissesCoveredLater (count)', get: (s) => T(s)?.gapFilesMissesCoveredLater?.length , optional: true },
  'trees.gapFiles': { from: 'engine/out/bench.json summary.trees.gapFiles', get: (s) => T(s)?.gapFiles , optional: true },

  'self.hosts': { from: 'data/corpus/manifest.json files["benign.train.jsonl"].hosts (count)', get: (s) => trainFile(s)?.hosts?.length },
  'self.events': { from: 'data/corpus/manifest.json files["benign.train.jsonl"].events', get: (s) => trainFile(s)?.events },
  'holdout.hosts': { from: 'data/corpus/manifest.json files["benign.holdout.jsonl"].hosts (count)', get: (s) => holdFile(s)?.hosts?.length },
  'rules.sigmahq': { from: 'data/corpus/manifest.json rules.count', get: (s) => s.manifest?.rules?.count },
};

export function factValue(s: Sources, name: string): number {
  const def = FACTS[name];
  if (!def) throw new Error(`facts: unknown fact "${name}"`);
  const v = def.get(s);
  if (typeof v !== 'number' || !Number.isFinite(v)) throw new Error(`facts: "${name}" (${def.from}) is missing from ${s.benchPath}`);
  return v;
}

/** The exact text a fact span carries: the formatted number, then its unit in the right number. */
export function factText(s: Sources, name: string, fmt: NumberFormat, unit: string | null): string {
  const v = factValue(s, name);
  const text = formatNumber(fmt, v);
  if (!unit) return text;
  const [one, many] = unit.split('|');
  return `${text} ${v === 1 ? one : (many ?? one)}`;
}

/** A fact span in index.html: <span class="n" data-fact="like.ours.recall" data-fmt="pct" data-unit="event|events"></span> */
export const FACT_SPAN = /<span\b([^>]*?)\bdata-fact="([^"]+)"([^>]*)>([\s\S]*?)<\/span>/g;

function attr(attrs: string, name: string): string | null {
  const m = attrs.match(new RegExp(`\\b${name}="([^"]*)"`));
  return m ? m[1] : null;
}

export function parseFactSpan(before: string, after: string): { fmt: NumberFormat; unit: string | null } {
  const attrs = `${before} ${after}`;
  const fmt = (attr(attrs, 'data-fmt') || 'int') as NumberFormat;
  if (fmt !== 'int' && fmt !== 'pct') throw new Error(`facts: unknown data-fmt "${fmt}"`);
  return { fmt, unit: attr(attrs, 'data-unit') };
}

const escapeHtml = (t: string) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');

/** A paragraph shown only when its fact exists in the sources: <p data-if-fact="trees.missed">...</p> (not nested). */
export const IF_BLOCK = /<p\b[^>]*\bdata-if-fact="([^"]+)"[^>]*>[\s\S]*?<\/p>/g;

export function hasFact(s: Sources, name: string): boolean {
  const v = FACTS[name]?.get(s);
  return typeof v === 'number' && Number.isFinite(v);
}

/** Fills every fact span in the page with its number (build and dev server). Throws on an unknown fact. */
export function prerender(html: string, s: Sources): string {
  html = html.replace(IF_BLOCK, (block, name: string) => (hasFact(s, name) ? block : ''));
  return html.replace(FACT_SPAN, (_m, before: string, name: string, after: string) => {
    const { fmt, unit } = parseFactSpan(before, after);
    return `<span${before}data-fact="${name}"${after}>${escapeHtml(factText(s, name, fmt, unit))}</span>`;
  });
}

// ------------------------------------------------------------------ what the page's code reads at run time

/** The subset of the bench the page's code needs at run time, with a digest the check finds in the bundle. */
export function runtimeFacts(s: Sources) {
  const b = s.bench;
  const rows = (b?.rows ?? []).map((r: Json) => ({
    file: String(r.file).replace(/\.jsonl$/, ''),
    technique: r.technique ?? null,
    verdict: r.verdict,
    seedProgram: r.seedProgram ?? null,
    ruleId: r.ruleId ?? null,
    certificate: typeof r.certificate === 'string' ? path.basename(r.certificate) : null,
  }));
  const body = {
    publicKey: s.publicKey,
    summary: { seed: b?.summary?.seed ?? 1, engine: b?.summary?.engine ?? null, generatedAt: b?.summary?.generatedAt ?? null },
    rows,
    variant: s.variant,
  };
  const digest = crypto.createHash('sha256').update(JSON.stringify(body)).digest('hex').slice(0, 32);
  return { ...body, digest };
}

/** Source of the virtual module "virtual:engine-facts". */
export function runtimeFactsModule(s: Sources): string {
  return `export default ${JSON.stringify(runtimeFacts(s))};`;
}
