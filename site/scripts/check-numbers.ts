// npm run check:numbers (also the last step of npm run build).
//
// Fails when a number on the built page differs from its source, or when a number was typed by hand:
//   1. every <span data-fact> in dist/index.html equals its fact, read now from engine/out/bench.json and the
//      data manifests (a stale build after a new bench, or a number edited in dist, fails here);
//   2. the run-time facts baked into the JavaScript bundles carry the digest of the current sources;
//   3. no other digit appears in the page's visible text (dist/index.html), outside named tokens such as
//      Ed25519 or a technique id;
//   4. no digit is typed into the page's copy in the source (index.html and the text the code writes into
//      the page), so every other number on screen is one the engine computes at run time.
// The like-for-like sums in the page must also equal the bench's own summary.
//
// MITHRIDATE_BENCH=<path> checks the built page against another copy of bench.json (to prove the check
// fails when they disagree, without touching the engine's file).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { FACTS, FACT_SPAN, IF_BLOCK, factText, factValue, hasFact, parseFactSpan, readSources, runtimeFacts, split } from './facts.ts';

const site = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const project = path.resolve(site, '..');
const dist = path.join(site, 'dist');
const errors: string[] = [];
const notes: string[] = [];

/** Names that contain digits but are not measurements. Each one is a name a reader can look up. */
const NAMED: { re: RegExp; why: string }[] = [
  { re: /\bEd25519\b/g, why: 'signature scheme' },
  { re: /\bsha-?256\b/gi, why: 'hash function' },
  { re: /\b(?:SIL )?OFL 1\.1\b/g, why: 'font licence' },
  { re: /\bDetection Rule License 1\.1\b/g, why: 'SigmaHQ rule licence' },
  { re: /\bDRL 1\.1\b/g, why: 'SigmaHQ rule licence' },
  { re: /\bT1\d{3}(?:\.\d{3})?\b/g, why: 'MITRE ATT&CK technique id' },
  { re: /\\u[0-9A-Fa-f]{4}/g, why: 'character escape in source' },
  { re: /\bUTF-8\b/gi, why: 'encoding' },
  { re: /\bCC0\b/g, why: 'Creative Commons Zero licence' },
  { re: /\b95% upper bound\b/g, why: 'confidence level that defines the rule-of-three bound, not a measurement' },
];

function stripNamed(t: string): string {
  let out = t;
  for (const n of NAMED) out = out.replace(n.re, ' ');
  return out;
}

const decode = (t: string) => t.replace(/&nbsp;/g, ' ').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");

/** Visible text and reader-facing attributes of an HTML page, with fact spans and non-visible parts removed. */
function visibleText(html: string): { where: string; text: string }[] {
  const out: { where: string; text: string }[] = [];
  let h = html
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<script\b[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style\b[\s\S]*?<\/style>/gi, ' ')
    .replace(/<svg\b[\s\S]*?<\/svg>/gi, ' ');
  // reader-facing attributes
  const metaDesc = h.match(/<meta\s+name="description"\s+content="([^"]*)"/i);
  if (metaDesc) out.push({ where: 'meta description', text: decode(metaDesc[1]) });
  for (const m of h.matchAll(/\b(aria-label|title|alt|placeholder)="([^"]*)"/gi)) out.push({ where: m[1], text: decode(m[2]) });
  h = h.replace(FACT_SPAN, ' ');
  h = h.replace(/<head\b[\s\S]*?<\/head>/i, (head) => (head.match(/<title>([\s\S]*?)<\/title>/i)?.[1] ?? ''));
  const text = decode(h.replace(/<[^>]+>/g, ' ')).replace(/\s+/g, ' ');
  out.push({ where: 'text', text });
  return out;
}

function digitsIn(where: string, text: string, file: string) {
  const rest = stripNamed(text);
  for (const m of rest.matchAll(/\d[\d,.]*%?/g)) {
    const i = m.index ?? 0;
    const ctx = rest.slice(Math.max(0, i - 40), i + 40).trim();
    errors.push(`${file}: a number typed by hand in ${where}: "${m[0]}" in "...${ctx}..."`);
  }
}

// ------------------------------------------------------------------ 1 to 3: the built page
const sources = readSources(project);
const indexPath = path.join(dist, 'index.html');
if (!fs.existsSync(indexPath)) {
  errors.push('dist/index.html is missing: run npm run build first');
} else {
  const html = fs.readFileSync(indexPath, 'utf8');
  let spans = 0;
  for (const m of html.matchAll(FACT_SPAN)) {
    spans++;
    const [, before, name, after, inner] = m;
    if (!FACTS[name]) { errors.push(`dist/index.html: unknown fact "${name}"`); continue; }
    try {
      const { fmt, unit } = parseFactSpan(before, after);
      const want = factText(sources, name, fmt, unit);
      const got = decode(inner.replace(/<[^>]+>/g, '')).trim();
      if (got !== want) errors.push(`dist/index.html: ${name} shows "${got}" but ${FACTS[name].from} gives "${want}" (${path.relative(project, sources.benchPath)})`);
    } catch (e) {
      errors.push(`dist/index.html: ${name}: ${(e as Error).message}`);
    }
  }
  if (spans === 0) errors.push('dist/index.html has no fact spans: the proof numbers are missing');
  notes.push(`${spans} prerendered numbers in dist/index.html match their sources`);
  for (const v of visibleText(html)) digitsIn(v.where, v.text, 'dist/index.html');

  // run-time facts baked into the bundles
  const want = runtimeFacts(sources).digest;
  const assets = path.join(dist, 'assets');
  const js = fs.existsSync(assets) ? fs.readdirSync(assets).filter((n) => n.endsWith('.js')) : [];
  const carrying = js.filter((n) => fs.readFileSync(path.join(assets, n), 'utf8').includes('"digest"') || fs.readFileSync(path.join(assets, n), 'utf8').includes('digest:'));
  const current = js.filter((n) => fs.readFileSync(path.join(assets, n), 'utf8').includes(want));
  if (carrying.length === 0) errors.push('dist/assets: no bundle carries the run-time facts');
  else if (current.length < carrying.length) errors.push(`dist/assets: ${carrying.length - current.length} bundle(s) carry run-time facts from another bench (digest ${want} not found in ${carrying.filter((n) => !current.includes(n)).join(', ')})`);
  else notes.push(`run-time facts digest ${want} found in ${current.length} bundle(s)`);
}

// the page's like-for-like sums must equal the bench's own summary
{
  const sp = split(sources.bench);
  const sm = sources.bench?.summary?.freshVariantsKnownRows;
  if (sm) {
    for (const [k, a, b] of [
      ['like.ours.caught', sp.like.ours.caught, sm.ours?.caught],
      ['like.ours.tested', sp.like.ours.tested, sm.ours?.tested],
      ['like.sigmahq.caught', sp.like.sigmahq.caught, sm.sigmahqAny?.caught],
    ] as [string, number, number][]) if (a !== b) errors.push(`bench.json: ${k} summed from rows is ${a}, but its summary says ${b}`);
  }
  const all = sources.bench?.summary?.freshVariants;
  if (all && sm) {
    if (sp.gap.ours.caught !== all.ours.caught - sm.ours.caught) errors.push('bench.json: gap rows do not sum to all rows minus like-for-like rows (ours)');
    if (sp.gap.sigmahq.caught !== all.sigmahqAny.caught - sm.sigmahqAny.caught) errors.push('bench.json: gap rows do not sum to all rows minus like-for-like rows (SigmaHQ)');
  }
  // the engine's own split (round 3, summary.headline) must equal the per-file rows
  const H = sources.bench?.summary?.headline;
  if (H) {
    const pairs: [string, number | undefined, number][] = [
      ['headline.likeForLike.ours.caught', H.likeForLike?.ours?.caught, sp.like.ours.caught],
      ['headline.likeForLike.sigmahqAny.caught', H.likeForLike?.sigmahqAny?.caught, sp.like.sigmahq.caught],
      ['headline.gaps.ours.caught', H.gaps?.ours?.caught, sp.gap.ours.caught],
      ['headline.gaps.ours.tested', H.gaps?.ours?.tested, sp.gap.ours.tested],
      ['headline.gaps.sigmahqAny.caught', H.gaps?.sigmahqAny?.caught, sp.gap.sigmahq.caught],
      ['headline.gaps.files', H.gaps?.files, sp.gap.files],
    ];
    for (const [k, a, b] of pairs) if (a !== b) errors.push(`bench.json: ${k} is ${a}, but the per-file rows sum to ${b}`);
  }
  // every fact the page needs resolves; optional ones only matter where the page shows them
  for (const name of Object.keys(FACTS)) {
    if (FACTS[name].optional) continue;
    try { factValue(sources, name); } catch (e) { errors.push((e as Error).message); }
  }
}

// a paragraph that depends on a fact is in the built page exactly when the bench carries that fact
{
  const src = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
  const built = fs.existsSync(indexPath) ? fs.readFileSync(indexPath, 'utf8') : '';
  for (const m of src.matchAll(IF_BLOCK)) {
    const name = m[1];
    const inSources = hasFact(sources, name);
    const inBuilt = built.includes(`data-if-fact="${name}"`);
    if (inSources && !inBuilt) errors.push(`dist/index.html: the bench now has ${name} (${FACTS[name]?.from}), but the built page leaves out the paragraph that shows it: rebuild`);
    if (!inSources && inBuilt) errors.push(`dist/index.html: shows a paragraph on ${name}, which the current bench does not carry: rebuild`);
  }
}

// ------------------------------------------------------------------ 4: no number typed into the copy
{
  const src = fs.readFileSync(path.join(site, 'index.html'), 'utf8');
  for (const v of visibleText(src)) digitsIn(v.where, v.text, 'index.html');
}

/**
 * String literals and the fixed parts of template literals in the code that writes the page's text.
 * A small tokenizer: comments, strings, templates (nested), and regular expression literals.
 */
function literals(code: string): { text: string; line: number }[] {
  const out: { text: string; line: number }[] = [];
  let i = 0;
  let line = 1;
  let prev = '';
  const n = code.length;
  const regexAllowed = () => prev === '' || /[(,=:[!&|?{};+\-*%<>~^]$/.test(prev) || /\b(return|typeof|case|in|of|delete|void|throw|new|do|else)$/.test(prev);
  const push = (t: string, l: number) => out.push({ text: t, line: l });
  function readTemplate(): void {
    // at the opening backtick
    i++;
    let buf = '';
    let startLine = line;
    while (i < n) {
      const c = code[i];
      if (c === '\\') { buf += code.slice(i, i + 2); i += 2; continue; }
      if (c === '`') { i++; push(buf, startLine); return; }
      if (c === '$' && code[i + 1] === '{') {
        push(buf, startLine);
        buf = '';
        i += 2;
        let depth = 1;
        while (i < n && depth > 0) {
          const d = code[i];
          if (d === '\n') line++;
          if (d === '`') { readTemplate(); continue; }
          if (d === "'" || d === '"') { readString(d); continue; }
          if (d === '{') depth++;
          if (d === '}') depth--;
          i++;
        }
        startLine = line;
        continue;
      }
      if (c === '\n') line++;
      buf += c;
      i++;
    }
  }
  function readString(q: string): void {
    const l = line;
    i++;
    let buf = '';
    while (i < n && code[i] !== q) {
      if (code[i] === '\\') { buf += code.slice(i, i + 2); i += 2; continue; }
      if (code[i] === '\n') break;
      buf += code[i];
      i++;
    }
    i++;
    push(buf, l);
  }
  while (i < n) {
    const c = code[i];
    if (c === '\n') { line++; i++; continue; }
    if (c === ' ' || c === '\t' || c === '\r') { i++; continue; }
    if (c === '/' && code[i + 1] === '/') { while (i < n && code[i] !== '\n') i++; continue; }
    if (c === '/' && code[i + 1] === '*') { const e = code.indexOf('*/', i + 2); for (let k = i; k < (e < 0 ? n : e); k++) if (code[k] === '\n') line++; i = e < 0 ? n : e + 2; continue; }
    if (c === "'" || c === '"') { readString(c); prev = 'x'; continue; }
    if (c === '`') { readTemplate(); prev = 'x'; continue; }
    if (c === '/' && regexAllowed()) {
      // regular expression literal: skip it, classes included
      i++;
      let inClass = false;
      while (i < n) {
        const d = code[i];
        if (d === '\\') { i += 2; continue; }
        if (d === '[') inClass = true;
        else if (d === ']') inClass = false;
        else if (d === '/' && !inClass) { i++; break; }
        else if (d === '\n') break;
        i++;
      }
      while (i < n && /[a-z]/i.test(code[i])) i++;
      prev = 'x';
      continue;
    }
    // identifiers and punctuation
    if (/[A-Za-z0-9_$]/.test(c)) {
      let j = i;
      while (j < n && /[A-Za-z0-9_$]/.test(code[j])) j++;
      prev = code.slice(i, j);
      i = j;
      continue;
    }
    prev = c;
    i++;
  }
  return out;
}

/** Prose: words with spaces, not markup, selectors, CSS values or identifiers. */
const isProse = (t: string) => /[A-Za-z]{2,}[^\w]+[A-Za-z]{2,}/.test(t) && !/<svg|<path|viewBox|stroke-|translate|rgba?\(|var\(--|^[#.[]|^https?:\/\//.test(t);

const COPY_FILES = ['src/scenes/director.ts', 'src/scenes/format.ts', 'src/engine/real.ts', 'src/engine/worker.ts', 'src/engine/client.ts', 'src/engine/corpus.ts', 'src/ui/chrome.ts', 'src/ui/curtain.ts', 'src/ui/hold.ts', 'src/main.ts', 'src/lib/sound.ts'];
let literalCount = 0;
for (const rel of COPY_FILES) {
  const f = path.join(site, rel);
  if (!fs.existsSync(f)) continue;
  const code = fs.readFileSync(f, 'utf8');
  const lines = code.split('\n');
  for (const lit of literals(code)) {
    if (!isProse(lit.text)) continue;
    literalCount++;
    if (/check-numbers:\s*allow/.test(lines[lit.line - 1] ?? '')) continue;
    digitsIn(`line ${lit.line}`, lit.text, rel);
  }
}
notes.push(`${literalCount} pieces of copy in ${COPY_FILES.length} source files carry no hand-typed number`);

// ------------------------------------------------------------------ report
if (errors.length) {
  console.error(`check:numbers FAILED (${errors.length})`);
  for (const e of errors) console.error('  ' + e);
  process.exit(1);
}
console.log('check:numbers passed');
for (const n of notes) console.log('  ' + n);
console.log(`  sources: ${path.relative(project, sources.benchPath)} (${sources.bench?.summary?.generatedAt ?? 'no time'}), data/corpus/manifest.json`);
