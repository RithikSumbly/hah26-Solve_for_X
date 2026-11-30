// Messages between the main thread and the engine worker.
//
// The visitor's dose uses the engine's round-2 worker vocabulary (engine/src/worker.ts): "evaluate" answers
// with the engine's evaluateVariant() verdict on the antibody in memory, "dose" evaluates and, when the
// antibody misses, runs the engine's secondary response (respondSecondary) from that memory, and "memory"
// reports the antibody in memory. The site runs them in its own worker because the visit's rings, ledger,
// approval key and the release certificates share one long-lived engine context.

import type { CellEvent, ImmuneEvent, ProcEvent, Certificate, LedgerEntry, InjectionFinding } from './types';

export interface CorpusInfo {
  selfEvents: number;          // benign self sample events loaded (the "self" the engine selects against)
  selfFullEvents: number | null;
  holdoutEvents: number;
  holdoutFullEvents: number | null;
  attackFiles: number;
  attackEvents: number;
  rules: number;               // SigmaHQ rules loaded into the engine
  rulesSkipped: number;        // rules the engine refused (unsupported features), never silently matched
  sources: { name: string; licence?: string; url?: string }[];
}

export type ToWorker =
  | { type: 'init'; base: string; fixture: boolean; incidentId: string | null }
  | { type: 'run' }
  | { type: 'evaluate'; reqId: number; commandLine: string }
  | { type: 'dose'; reqId: number; commandLine: string }
  | { type: 'memory' }
  | { type: 'approve'; ruleId: string; time: string }
  | { type: 'rollback'; ruleId: string; time: string }
  | { type: 'rerun' }
  | { type: 'recording' };

/**
 * A piece of the attack (an antigen atom of group 0) that the engine's own self check found in normal activity:
 * Atom.selfHits of Atom.selfTotal self events, and the first of those events, found in the worker by compiling
 * the atom alone through the engine's Sigma path (antigen.ts compileGene).
 */
export interface SelfSeen {
  field: string;
  value: string;
  hits: number;
  total: number;
  example: { Image: string; CommandLine: string } | null;
}

/** The engine's verdict on a visitor's command line (evaluateVariant), as the page shows it. */
export interface Evaluation {
  reqId: number;
  commandLine: string;
  /** The antibody in memory that was evaluated (null when the incident left none). */
  memory: { version: number; ruleId: string } | null;
  /** The antibody in memory binds the event this command line would produce, and it counts (the gate passed it). */
  bound: boolean;
  /** The engine's VariantVerdict.counts (round 3): bound by an antibody the gate did not reject. Null before round 3. */
  counts: boolean | null;
  /** The engine's relatedness verdict (round 3): is this still the incident's attack. Null when the engine has none. */
  related: boolean | null;
  relation: { reason: string; same: boolean; source: string; variant: string; missing: string[]; renamed: boolean } | null;
  /** Per condition of the antibody in memory (its paratope loops): does it match the variant. */
  conditions: { field: string; text: string; bound: boolean }[];
  /** Deployed antibodies (gate verdict shadow) that bind it, and those it slips past. Rejected ones never count. */
  caughtBy: { version: number; ruleId: string }[];
  missedBy: number[];
  /** Existing SigmaHQ rules that fire on it. */
  knownBy: string[];
  injections: InjectionFinding[];
  /** When the visitor changed the program, the event's Image; OriginalFileName stays the real binary's. */
  image: string | null;
  originalFileName: string | null;
  /** Versions in caughtBy that catch it only because OriginalFileName is kept: with OriginalFileName set to the
   * named program's own file name, they would not match. Empty when the line names the incident's program. */
  ofnDecides: number[];
  /** Per epitope on the attack body (the incident's antigen atoms): still present in this variant. */
  epitopes: boolean[];
  ms: number;
}

export interface Antibody {
  version: number;
  ruleId: string;
  title: string;
  yaml: string;
  conditions: unknown[];
  certificate: Certificate | null;
  bodySha256: string;
  verified: boolean | null;     // signature checked in this browser
  technique: string | null;
  verdict: string;              // always "shadow": only deployable antibodies are learned
  learnedFrom: string;          // "the incident", or "your dose" when the visitor's event is one of its seeds
  maturedFrom: number | null;   // version of the memory antibody it matured from (secondary response)
  seeds: number;
}

/** What a dose did, in the engine's own terms. */
export interface DoseOutcome {
  reqId: number;
  commandLine: string;
  /** caught: the antibody in memory binds it; none: no antibody in memory; unrelated: no longer the attack, nothing
   * learned (engine round 3); response: a secondary response ran. */
  kind: 'caught' | 'none' | 'unrelated' | 'response';
  /** The engine's own outcome (DoseOutcome.outcome): bound, unrelated (the worker's not_learned reply), learned,
   * not-learned (the matured antibody failed the gate) or known. Null when no dose ran. */
  outcome: 'bound' | 'unrelated' | 'learned' | 'not-learned' | 'known' | null;
  /** The engine's own sentence for the outcome. */
  message: string;
  /** The evasion the engine named and learned (round 3): the edits, the families trained on every seed, how many. */
  evasion: { classes: string[]; families: string[]; trained: number } | null;
  /** Fresh variants of the learned class (certificate set, every seed) the new antibody was dosed with. */
  ofClass: { tested: number; caught: number } | null;
  run: number | null;
  verdict: 'shadow' | 'reject' | 'known' | null;
  reasons: string[];
  /** The engine's relatedness verdict, when it gives one: false means "no longer the same attack". */
  related: boolean | null;
  /** The new antibody in memory (only when the gate passed it). */
  antibody: Antibody | null;
  /** The visitor's event is one of the seeds the response bound. */
  fromVisitor: boolean;
  /** Fresh variants the certificate dosed the rule with (all seeds), and those made from the visitor's variant. */
  dosed: { tested: number; caught: number } | null;
  ofVisitor: { tested: number; caught: number } | null;
  /** One fresh variant that still slips past the antibody now in memory, when there is one. */
  slip: { commandLine: string; family: string; description: string; fromVisitor: boolean; sigmahq: number } | null;
  matured: { from: number; generations: number; born: number; oldSeeds: number; newSeeds: number; fromMemory: boolean } | null;
  ms: number;
}

/** An epitope on the attack body: one antigen atom of the incident, as the engine extracted it. */
export interface Epitope {
  id: string;
  field: string;
  value: string;
  /** 0 behaviour (switch, argument, token), 1 identity (which program), 2 instance (a path, URL or name), 3 parent */
  kind: number;
  /** 0..1, how foreign: 1 never seen in normal activity */
  rarity: number;
}

export interface MemoryInfo {
  version: number;
  ruleId: string;
  seeds: number;
  exposures: number;
}

/** An antibody signed at build time with the release key and verified here with the public key. */
export interface ReleasedAntibody {
  file: string;
  technique: string | null;
  program: string | null;
  verdict: string;
  ruleId: string;
  title: string;
  yaml: string;
  keyId: string;
  bodySha256: string;
  verified: boolean;
  reason: string;
  variants: { tested: number; caught: number } | null;
  holdout: { hits: number; events: number; upper95: number | null } | null;
  derived: boolean;
  /** The certificate's own statement of self (engine round 4, body.corpus.self), when it carries one. */
  self: SelfStatement | null;
}

/** What a certificate says about self, the benign events its rule was selected against (engine round 4). */
export interface SelfStatement {
  events: number;
  sources: { source: string; events: number }[];
  provenance: string;
}

/** One antigen group of a response (engine round 4): the worker's done.groups entry, with what the page shows. */
export interface GroupInfo {
  group: number;
  verdict: 'shadow' | 'reject' | 'known';
  reasons: string[];
  ruleId: string | null;
  title: string | null;
  seedEventIds: string[];
  /** Program file names of the seed events, and their command lines, as logged. */
  seedPrograms: string[];
  seedLines: string[];
  /** Signed for release (only a shadow verdict is signed); otherwise the engine's unsignedReason. */
  signed: boolean;
  unsignedReason: string | null;
}

/** Per incident event: the group that seeded it and the rules that bind it (engine round 4, CoverageEntry). */
export interface Coverage {
  eventId: string;
  knownBy: string[];
  group: number | null;
  verdict: 'shadow' | 'reject' | 'known' | null;
  boundBy: string[];
}

/** A whole attack recording responded to live in this browser, to show every antigen group bred on its own. */
export interface RecordingResponse {
  file: string;
  technique: string | null;
  events: number;
  groups: GroupInfo[];
  skipped: { group: number; eventIds: string[]; boundBy: string[] }[];
  coverage: Coverage[];
  uncovered: string[];
  ms: number;
}

/** How the demo incident was made, in the engine's words. */
export interface IncidentInfo {
  kind: 'variant' | 'real';
  parentId: string | null;
  parentKnownBy: number;          // SigmaHQ rules that fire on the original event
  parentCommandLine: string | null;
  family: string | null;
  description: string | null;     // what the mutation changed (engine)
  reason: string | null;          // why it preserves behaviour on Windows (engine)
  source: string;
}

export type FromWorker =
  | { type: 'progress'; stage: string; done: number; total: number }
  | { type: 'cells'; cells: CellEvent[] }
  | { type: 'ready'; corpus: CorpusInfo; incident: ProcEvent[]; provenance: string | null; engine: 'real' | 'fixture' | 'missing'; info?: IncidentInfo | null }
  | { type: 'released'; entries: ReleasedAntibody[]; keyId: string | null }
  | { type: 'memory'; memory: MemoryInfo | null }
  | { type: 'epitopes'; atoms: Epitope[]; present: boolean[] }
  | { type: 'event'; run: number; ev: ImmuneEvent }
  /** verdict and reasons are group 0's (the most novel antigen group); groups, coverage and uncovered as the engine worker's done. */
  | { type: 'run-done'; run: number; ms: number; antibody: Antibody | null; verdict: string; reasons: string[]; groups: GroupInfo[]; coverage: Coverage[]; uncovered: string[]; qualityPass: boolean; selfSeen: SelfSeen[] }
  | { type: 'recording-done'; result: RecordingResponse }
  | { type: 'evaluated'; result: Evaluation }
  | { type: 'dose-done'; outcome: DoseOutcome }
  | { type: 'ledger'; entries: LedgerEntry[]; verified: boolean }
  | { type: 'rerun-done'; ms: number; bodySha256: string; same: boolean; signatureOk: boolean | null; differs?: string[] }
  | { type: 'error'; message: string; stage: string };
