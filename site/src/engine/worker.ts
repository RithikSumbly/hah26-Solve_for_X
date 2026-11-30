// The engine worker: loads the real corpus, runs the engine's respond() off the main thread and streams
// every ImmuneEvent to the page; the visitor's dose runs the engine's evaluateVariant() and respondSecondary().
// In development only, ?fixture=1 swaps in a labelled fixture stream.

import type { ToWorker, FromWorker, CorpusInfo } from './protocol';
import type { ProcEvent } from './types';
import { loadCorpus, pickCells, type LoadedCorpus } from './corpus';
import { createEngineSession, type EngineSession } from './session';

const ctx = self as unknown as { postMessage(m: FromWorker): void; onmessage: ((e: MessageEvent<ToWorker>) => void) | null };
const post = (m: FromWorker) => ctx.postMessage(m);

let corpus: LoadedCorpus | null = null;
let session: EngineSession | null = null;
let queue: Promise<void> = Promise.resolve();

function info(c: LoadedCorpus, rules: number, skipped: number): CorpusInfo {
  const f = c.manifest.files;
  const selfKey = Object.keys(f).find((k) => /self/.test(k) && !k.startsWith('attacks/'));
  const holdKey = Object.keys(f).find((k) => /holdout/.test(k) && !k.startsWith('attacks/'));
  return {
    selfEvents: c.self.length,
    selfFullEvents: selfKey ? f[selfKey].full_events ?? null : null,
    holdoutEvents: c.holdout.length,
    holdoutFullEvents: holdKey ? f[holdKey].full_events ?? null : null,
    attackFiles: Object.keys(c.attacks).length,
    attackEvents: Object.values(c.attacks).reduce((a, b) => a + b.length, 0),
    rules,
    rulesSkipped: skipped,
    sources: [],
  };
}

async function init(base: string, fixture: boolean, incidentId: string | null) {
  // the cells are posted the moment normal activity is parsed, so the curtain can lift before the rest arrives
  let cellsPosted = false;
  corpus = await loadCorpus(base, (stage, done, total) => post({ type: 'progress', stage, done, total }), (self) => {
    cellsPosted = true;
    post({ type: 'cells', cells: pickCells(self, 260) });
  });
  if (!cellsPosted) post({ type: 'cells', cells: pickCells(corpus.self, 260) });
  let fixtureMode = false;
  if (import.meta.env.DEV && fixture) fixtureMode = true;
  if (fixtureMode && import.meta.env.DEV) {
    const fx = await import('./fixture');
    session = fx.createFixtureSession(corpus, post);
  } else {
    post({ type: 'progress', stage: 'Compiling SigmaHQ rules', done: 0, total: 1 });
    session = await createEngineSession(corpus, post, incidentId);
  }
  const s = session;
  if (!s) {
    post({ type: 'ready', corpus: info(corpus, 0, 0), incident: [], provenance: null, engine: 'missing' });
    return;
  }
  post({ type: 'ready', corpus: info(corpus, s.rules, s.rulesSkipped), incident: s.incident, provenance: s.provenance, engine: s.kind, info: s.info ?? null });
  baseUrl = base;
}
let baseUrl = '';

ctx.onmessage = (e) => {
  const m = e.data;
  queue = queue.then(async () => {
    try {
      switch (m.type) {
        case 'init': await init(m.base, m.fixture, m.incidentId); break;
        case 'run':
          await session?.run();
          await session?.released?.(baseUrl);
          break;
        case 'evaluate': await session?.evaluate(m.reqId, m.commandLine); break;
        case 'dose': await session?.dose(m.reqId, m.commandLine); break;
        case 'memory': session?.memory(); break;
        case 'approve': await session?.approve(m.ruleId, m.time); break;
        case 'rollback': await session?.rollback(m.ruleId, m.time); break;
        case 'rerun': await session?.rerun(); break;
        case 'recording': await session?.recording?.(); break;
      }
    } catch (err) {
      console.error('[worker]', err);
      post({ type: 'error', message: err instanceof Error ? err.message : String(err), stage: m.type });
    }
  });
};

export type { ProcEvent };
