// The site's view of the engine's types. The engine is the source of truth (engine/src/types.ts,
// CONTRACT.md §3-4); the site only adds the small shapes it keeps on the main thread.

export type {
  ProcEvent, ImmuneEvent, Novelty, NoveltyComponent, Atom, WinnerCondition, ExperimentMetrics, FamilyRecall,
  Certificate, CertificateBody, GateResult, GateCheck, GateVerdict, LedgerEntry, InjectionFinding, Ring,
  MutationFamily, Mutant, DetectedEvent, InjectionFoundEvent, AntigenEvent, CandidateBornEvent,
  CandidateDestroyedEvent, DoseRoundEvent, GenerationEvent, WinnerEvent, ExperimentEvent, CertificateEvent,
  GateEvent, RingEvent, BoundEvent, TraceEvent,
} from '@engine/index.ts';

import type { ProcEvent } from '@engine/index.ts';

/** What the main thread keeps of a benign event for a pearl cell. */
export interface CellEvent {
  id: string;
  image: string;
  commandLine: string;
  parentImage?: string;
  user?: string;
  computer?: string;
  utc?: string;
  /** how common this process image is in the organisation's normal activity, 0..1 */
  commonness: number;
}

export function toCellEvent(e: ProcEvent, commonness: number): CellEvent {
  return {
    id: e.id,
    image: e.Image,
    commandLine: e.CommandLine,
    parentImage: e.ParentImage,
    user: e.User,
    computer: e.Computer,
    utc: e.UtcTime,
    commonness,
  };
}
