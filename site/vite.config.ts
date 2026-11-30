import { defineConfig, type Plugin } from 'vite';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import fs from 'node:fs';
import { readSources, runtimeFactsModule, prerender } from './scripts/facts.ts';

const root = path.dirname(fileURLToPath(import.meta.url));
const project = path.resolve(root, '..');

/**
 * Serves read-only project data (owned by the data and engine builders) to the
 * browser without copying it into site/: /corpus-web/* comes from
 * data/corpus-web/*. On build the same files are copied into dist/.
 */
const MOUNTS: { url: string; dir: string }[] = [
  { url: '/corpus-web/', dir: path.join(project, 'data', 'corpus-web') },
  // engine outputs the page reads (the engine builder's files, never edited here)
  { url: '/engine-out/web/', dir: path.join(project, 'engine', 'out', 'web') },
  { url: '/engine-out/bench/certificates/', dir: path.join(project, 'engine', 'out', 'bench', 'certificates') },
];

/**
 * Build-time facts (scripts/facts.ts): the numbers the page prints that the engine does not compute live,
 * read from engine/out/bench.json and the data manifests. Exposed as the virtual module
 * "virtual:engine-facts" and prerendered into every <span data-fact> of index.html. The page never
 * hardcodes a result; scripts/check-numbers.ts fails the build when a built number differs from its source.
 */
const facts = () => readSources(project);

const TYPES: Record<string, string> = {
  '.json': 'application/json; charset=utf-8',
  '.jsonl': 'application/x-ndjson; charset=utf-8',
  '.yml': 'text/yaml; charset=utf-8',
  '.yaml': 'text/yaml; charset=utf-8',
  '.txt': 'text/plain; charset=utf-8',
  '.md': 'text/markdown; charset=utf-8',
  '.gz': 'application/gzip',
};

/**
 * The SigmaHQ process_creation rules (DRL 1.1, data/rules/sigmahq/) bundled into one JSON file for the
 * browser engine: { files: [{ name, yaml }] }. Generated from the data builder's directory, never edited.
 */
const RULES_DIR = path.join(project, 'data', 'rules', 'sigmahq');
const RULES_URL = '/rules/sigmahq.json';
function rulesBundle(): string | null {
  if (!fs.existsSync(RULES_DIR)) return null;
  const files = fs.readdirSync(RULES_DIR)
    .filter((n) => /\.ya?ml$/i.test(n))
    .sort()
    .map((name) => ({ name, yaml: fs.readFileSync(path.join(RULES_DIR, name), 'utf8') }));
  const extra = ['ATTRIBUTION.md', 'LICENSE-DRL-1.1.txt']
    .filter((n) => fs.existsSync(path.join(RULES_DIR, n)))
    .map((name) => ({ name, text: fs.readFileSync(path.join(RULES_DIR, name), 'utf8') }));
  return JSON.stringify({ source: 'SigmaHQ (DRL 1.1)', files, notices: extra });
}

function serveMounts(req: { url?: string }, res: import('node:http').ServerResponse, next: () => void) {
  const url = decodeURIComponent((req.url || '').split('?')[0]);
  if (url === RULES_URL || url.endsWith(RULES_URL)) {
    const body = rulesBundle();
    if (!body) { res.statusCode = 404; res.end('not found'); return; }
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache');
    res.end(body);
    return;
  }
  for (const m of MOUNTS) {
    const at = url.indexOf(m.url);
    if (at < 0) continue;
    const rel = url.slice(at + m.url.length);
    const file = path.resolve(m.dir, rel);
    if (!file.startsWith(m.dir) || !fs.existsSync(file) || !fs.statSync(file).isFile()) {
      res.statusCode = 404;
      res.end('not found');
      return;
    }
    res.setHeader('Content-Type', TYPES[path.extname(file)] || 'application/octet-stream');
    res.setHeader('Cache-Control', 'no-cache');
    fs.createReadStream(file).pipe(res);
    return;
  }
  next();
}

function copyDir(src: string, dst: string) {
  if (!fs.existsSync(src)) return;
  fs.mkdirSync(dst, { recursive: true });
  for (const e of fs.readdirSync(src, { withFileTypes: true })) {
    const s = path.join(src, e.name);
    const d = path.join(dst, e.name);
    if (e.isDirectory()) copyDir(s, d);
    else if (e.isFile()) fs.copyFileSync(s, d);
  }
}

function engineFactsPlugin(): Plugin {
  const id = 'virtual:engine-facts';
  return {
    name: 'mithridate-engine-facts',
    resolveId(source) { return source === id ? '\0' + id : null; },
    load(rid) { return rid === '\0' + id ? runtimeFactsModule(facts()) : null; },
  };
}

/** Every <span data-fact> in index.html gets its number from the engine's output, in dev and in the build. */
function factSpans(): Plugin {
  return {
    name: 'mithridate-fact-spans',
    transformIndexHtml: { order: 'pre', handler: (html) => prerender(html, facts()) },
  };
}

function projectData(): Plugin {
  let outDir = path.join(root, 'dist');
  let isBuild = false;
  return {
    name: 'mithridate-project-data',
    configResolved(c) {
      outDir = path.resolve(c.root, c.build.outDir);
      isBuild = c.command === 'build';
    },
    configureServer(server) {
      server.middlewares.use(serveMounts);
    },
    configurePreviewServer(server) {
      server.middlewares.use(serveMounts);
    },
    closeBundle() {
      if (!isBuild) return;
      for (const m of MOUNTS) copyDir(m.dir, path.join(outDir, m.url.replace(/^\/|\/$/g, '')));
      // only the SigmaHQ notices travel with the build (attribution); the ruleset itself is engine/out/web
      const body = rulesBundle();
      if (body) {
        fs.mkdirSync(path.join(outDir, 'rules'), { recursive: true });
        const notices = JSON.parse(body).notices;
        fs.writeFileSync(path.join(outDir, 'rules', 'NOTICES.json'), JSON.stringify(notices));
      }
    },
  };
}

export default defineConfig({
  root,
  base: './',
  resolve: {
    alias: {
      '@engine': path.join(project, 'engine', 'src'),
    },
  },
  server: {
    port: 5173,
    strictPort: true,
    fs: { allow: [root, path.join(project, 'engine'), path.join(project, 'data')] },
  },
  preview: { port: 4173, strictPort: true },
  worker: { format: 'es', plugins: () => [engineFactsPlugin()] },
  build: {
    target: 'es2022',
    sourcemap: false,
    assetsInlineLimit: 0,
  },
  plugins: [projectData(), engineFactsPlugin(), factSpans()],
});
