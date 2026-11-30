// One engine session in the worker: the incident, the response, the visitor's doses, approvals and memory.
// Everything here calls the real engine (engine/src/index.ts). Nothing is computed for show.

import type { FromWorker, IncidentInfo } from './protocol';
import type { ProcEvent } from './types';
import type { LoadedCorpus } from './corpus';

export interface EngineSession {
  kind: 'real' | 'fixture';
  rules: number;
  rulesSkipped: number;
  incident: ProcEvent[];
  provenance: string | null;
  info?: IncidentInfo | null;
  run(): Promise<void>;
  /** Loads and verifies the certificates signed at build time with the release key. */
  released?(base: string): Promise<void>;
  /** Posts the antibody in memory (engine worker message "memory"). */
  memory(): void;
  evaluate(reqId: number, commandLine: string): Promise<void>;
  dose(reqId: number, commandLine: string): Promise<void>;
  approve(ruleId: string, time: string): Promise<void>;
  rollback(ruleId: string, time: string): Promise<void>;
  rerun(): Promise<void>;
  /** Responds to a whole attack recording (engine round 4: every antigen group bred on its own). */
  recording?(): Promise<void>;
}

export async function createEngineSession(corpus: LoadedCorpus, post: (m: FromWorker) => void, incidentId: string | null = null): Promise<EngineSession | null> {
  const { createRealSession } = await import('./real');
  return createRealSession(corpus, post, incidentId);
}
