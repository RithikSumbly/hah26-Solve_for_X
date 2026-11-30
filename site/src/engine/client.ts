// Main-thread side of the engine worker.

import type { ToWorker, FromWorker, Evaluation } from './protocol';

type Listener = (m: FromWorker) => void;

export class EngineClient {
  private worker: Worker;
  private listeners = new Set<Listener>();
  private reqId = 0;
  private pendingEval = new Map<number, (r: Evaluation) => void>();
  readonly fixture: boolean;

  constructor() {
    const params = new URLSearchParams(location.search);
    this.fixture = import.meta.env.DEV && params.get('fixture') === '1';
    this.worker = new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' });
    this.worker.onmessage = (e: MessageEvent<FromWorker>) => {
      const m = e.data;
      if (m.type === 'evaluated') {
        const r = this.pendingEval.get(m.result.reqId);
        if (r) { this.pendingEval.delete(m.result.reqId); r(m.result); }
      }
      this.listeners.forEach((l) => l(m));
    };
    this.worker.onerror = (e) => {
      console.error('[engine worker]', e.message);
      this.listeners.forEach((l) => l({ type: 'error', message: e.message || 'worker failed', stage: 'worker' }));
    };
    this.send({ type: 'init', base: new URL('./', location.href).href, fixture: this.fixture, incidentId: params.get('incident') });
  }

  on(l: Listener): () => void {
    this.listeners.add(l);
    return () => this.listeners.delete(l);
  }

  send(m: ToWorker) {
    this.worker.postMessage(m);
  }

  /** The primary response to the incident, with the bench's response seed (the worker reads it from the bench). */
  run() {
    this.send({ type: 'run' });
  }

  evaluate(commandLine: string): Promise<Evaluation> {
    const reqId = ++this.reqId;
    return new Promise((res) => {
      this.pendingEval.set(reqId, res);
      this.send({ type: 'evaluate', reqId, commandLine });
    });
  }

  dose(commandLine: string): number {
    const reqId = ++this.reqId;
    this.send({ type: 'dose', reqId, commandLine });
    return reqId;
  }
}
