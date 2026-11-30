// Shared types for the Mithridate engine. The event schema and the ImmuneEvent union follow
// CONTRACT.md sections 3 and 4. Additions beyond the contract are marked "extension".

export interface ProcEvent {
  id: string;
  UtcTime: string;
  Computer?: string;
  ProcessGuid?: string;
  ProcessId?: number;
  Image: string;
  OriginalFileName?: string;
  Product?: string;
  Company?: string;
  Description?: string;
  FileVersion?: string;
  CommandLine: string;
  CurrentDirectory?: string;
  User?: string;
  IntegrityLevel?: string;
  Hashes?: string;
  LogonId?: string;
  ParentProcessGuid?: string;
  ParentProcessId?: number;
  ParentImage?: string;
  ParentCommandLine?: string;
  ParentUser?: string;
  _source: string;
  _label: "benign" | "attack" | "unknown";
  _technique?: string | null;
  _split?: "train" | "holdout";
  /** Number of raw occurrences collapsed into this unique benign row (data builder dedupe). */
  _count?: number;
  /** extension: present on mutated events; names the real event it was derived from. */
  _mutation?: { parentId: string; family: MutationFamily; seed: number };
  /** extension: present on events built from a visitor's edit; every field not listed came from the source event unchanged. */
  _visitor?: { sourceId: string; fields: string[] };
  /**
   * extension (intel to rules): true on events simulated from a threat-intelligence report. Such an
   * event is never benign evidence and never enters a number measured on real data (createContext
   * and the intel pipeline both refuse it).
   */
  _synthetic?: true;
  /** extension (intel): id of the threat detection opportunity the synthetic event simulates. */
  _tdo?: string;
  /** extension (intel): per field, where its value came from: "report", "benign-corpus", "default" or "synthetic". */
  _fieldBasis?: Record<string, string>;
}

/** Sysmon EID 1 fields a Sigma rule may reference, in their canonical spelling. */
export const PROC_FIELDS = [
  "UtcTime",
  "Computer",
  "ProcessGuid",
  "ProcessId",
  "Image",
  "OriginalFileName",
  "Product",
  "Company",
  "Description",
  "FileVersion",
  "CommandLine",
  "CurrentDirectory",
  "User",
  "IntegrityLevel",
  "Hashes",
  "LogonId",
  "ParentProcessGuid",
  "ParentProcessId",
  "ParentImage",
  "ParentCommandLine",
  "ParentUser",
] as const;
export type ProcField = (typeof PROC_FIELDS)[number];

// ---------------------------------------------------------------- mutation

export const MUTATION_FAMILIES = [
  "case",
  "caret",
  "psparam",
  "whitespace",
  "pathalias",
  "rename",
  "argorder",
  "encode",
  "backtick",
  /** extension (round 3): paired double quotes inside an argument, removed by the C runtime and CommandLineToArgvW. */
  "quote",
  /** extension (round 3): the same child relaunched from another launcher (shell, Explorer, WMI, service host, web server, renamed loader). */
  "parent",
] as const;
export type MutationFamily = (typeof MUTATION_FAMILIES)[number];

export interface MutationEdit {
  field: string;
  before: string;
  after: string;
}

export interface Mutant {
  /** Stable id of the mutated event (also event.id). */
  id: string;
  family: MutationFamily;
  seed: number;
  parentId: string;
  /** False when the family cannot be applied to this event without changing what it does. */
  applicable: boolean;
  event: ProcEvent;
  edits: MutationEdit[];
  /** What was changed, in plain words. */
  description: string;
  /** Why the change preserves behaviour on Windows (or why the family does not apply). */
  reason: string;
}

// ---------------------------------------------------------------- novelty

/** The first four are the v2 components; location, indicators and context are extensions (model v3). */
export type NoveltyComponentName = "image" | "pair" | "tokens" | "shape" | "location" | "indicators" | "context";

export interface NoveltyComponent {
  name: NoveltyComponentName;
  /** Raw component value: surprisal in bits for every component except shape (isolation score). */
  value: number;
  /** Conformal p-value against out-of-fold benign training scores (small = rare among benign). */
  p: number;
  detail: string;
  /** extension: false when the component is reported but does not count toward the score (ablations). */
  included?: boolean;
}

export interface Novelty {
  /** Combined score in bits (higher is more foreign); see Baseline.combine for the rule. */
  score: number;
  threshold: number;
  novel: boolean;
  components: NoveltyComponent[];
  /** Strongest evidence first (model v3); the last line is always the verdict against the threshold. */
  reasons: string[];
  /** extension: baseline model that produced the score. */
  model?: "v2" | "v3";
  /** extension: how component p-values were combined (model v3). */
  combine?: "cauchy" | "fisher" | "tippett" | "surprisal";
  /** extension: share of out-of-fold benign training events at least this foreign (model v3). */
  benignShare?: number;
}

// ---------------------------------------------------------------- antigen and genome

export type AtomSource =
  | "image"
  | "original"
  | "parent"
  | "flag"
  | "flagvalue"
  | "token"
  | "decoded"
  | "injection"
  /** extension (round 3): a program the command line runs (the logged program, or one cmd.exe /c runs). */
  | "program"
  /** extension: a renamed binary, OriginalFileName is a program whose file name the Image does not carry (field-comparison gene). */
  | "mismatch";

export interface Atom {
  id: string;
  field: string;
  modifiers: string[];
  value: string;
  source: AtomSource;
  /** Seed events this atom matches. */
  seedHits: number;
  seedTotal: number;
  /** Benign training events this atom matches ("self-reactivity"). */
  selfHits: number;
  selfTotal: number;
  selfFreq: number;
  specificity: "high" | "medium" | "low";
  /** identity: which program; general: what it does; instance: a value of this one run (URL, path, name, password). */
  generality: "identity" | "general" | "instance";
  /**
   * extension (round 3): id of the atom-policy entry (src/policy.ts) that marks the atom as context
   * (a parent process) or generic syntax. Such an atom may join a rule but never anchor it.
   */
  policy?: string;
}

/** One Sigma detection item: field|modifiers: values (OR across values unless modifiers has "all"). */
export interface Gene {
  field: string;
  modifiers: string[];
  values: string[];
}

/** OR across genes. */
export interface Clause {
  genes: Gene[];
}

/** AND across clauses. */
export interface Genome {
  clauses: Clause[];
}

/** "memory" (extension): a candidate re-entering selection from a memory antibody (secondary response). */
export type ProposerName = "immune" | "model" | "memory";

export interface Candidate {
  id: string;
  genome: Genome;
  yaml: string;
  parentId: string | null;
  proposer: ProposerName;
  /** How it was made: "combination", "model", or the maturation operator name. */
  operator: string;
  generation: number;
}

export interface WinnerCondition {
  id: string;
  field: string;
  modifiers: string[];
  values: string[];
  /** True when the values are alternatives (OR), false when all must hold. */
  any: boolean;
  text: string;
}

// ---------------------------------------------------------------- experiment, gate, certificate

export interface FamilyRecall {
  family: MutationFamily;
  heldOut: boolean;
  applicable: boolean;
  generated: number;
  duplicatesRemoved: number;
  tested: number;
  caught: number;
  recall: number | null;
  sigmahqCaught: number;
  sigmahqRecall: number | null;
  note?: string;
}

export interface RecallCount {
  tested: number;
  caught: number;
  recall: number | null;
}

export interface ExperimentMetrics {
  seedEvents: { total: number; caught: number; recall: number | null; ids: string[] };
  incidentEvents: { total: number; caught: number; recall: number | null };
  mutants: {
    seedSet: "B";
    perFamily: FamilyRecall[];
    all: RecallCount;
    trainingFamilies: RecallCount;
    heldOutFamily: MutationFamily | null;
    heldOut: RecallCount;
  };
  holdout: {
    events: number;
    hits: number;
    per10k: number;
    upper95: number | null;
    upper95Method: "rule-of-three" | "clopper-pearson" | "none";
    hitIds: string[];
    /** Same hits weighted by _count (raw occurrences behind each unique row); no bound, see note. */
    weighted: { events: number; hits: number; per10k: number; note: string };
  };
  sigmahq: {
    rules: number;
    seedsCaught: number;
    seedRuleIds: string[];
    mutantsCaught: number;
    mutantsTested: number;
    mutantRecall: number | null;
    onlyCandidate: number;
    onlySigmahq: number;
    both: number;
    neither: number;
    coverageDelta: number;
    /** SigmaHQ split by rule level, with the holdout hits of the rules that fired here. */
    byLevel: {
      group: "informational/low" | "medium/high/critical";
      rules: number;
      seedsCaught: number;
      mutantsCaught: number;
      mutantRecall: number | null;
      firingRules: string[];
      holdoutHits: number;
    }[];
  };
  cost: {
    eventsTimed: number;
    repeats: number;
    ruleMsPer100k: number;
    rulesetMsPer100k: number | null;
    share: number | null;
    note: string;
  };
  rule: { complexity: number; genes: number; values: number };
}

export type GateVerdict = "reject" | "shadow" | "known";

export interface GateCheck {
  name: string;
  pass: boolean;
  value: string;
  threshold: string;
  detail: string;
}

export interface GateResult {
  verdict: GateVerdict;
  reasons: string[];
  checks: GateCheck[];
}

export interface CorpusFileRef {
  name: string;
  sha256: string;
  events: number;
}

export interface CertificateBody {
  schema: "mithridate.certificate/1";
  engine: { name: string; version: string };
  rule: { id: string; title: string; sha256: string; yaml: string };
  incident: {
    sha256: string;
    events: number;
    seedEventIds: string[];
    technique: string | null;
    source: string | null;
    /** Present when the incident is a mutant: the real event it was derived from. */
    derivedFrom: { eventId: string; parentId: string; family: MutationFamily; seed: number }[];
    /** "reported" (analyst or visitor handed it in) or "novel" (the innate layer had to flag it). */
    policy: "reported" | "novel";
    /** extension: events built from a visitor's edit of a real event (only CommandLine, or the listed fields, changed). */
    visitorDerived?: { eventId: string; sourceId: string; fields: string[] }[];
  };
  corpus: {
    files: CorpusFileRef[];
    rulesetSha256: string;
    rulesetRules: number;
    baselineDigest: string;
    /**
     * extension (round 4, security pass N10): where self (the negative-selection set) came from.
     * Zero self hits mean nothing about software that self never saw.
     */
    self?: { events: number; sources: { source: string; events: number }[]; provenance: string };
  };
  seeds: {
    response: number;
    trainingSeeds: number[];
    certificateSeeds: number[];
    heldOutFamily: MutationFamily | null;
    trainingFamilies: MutationFamily[];
  };
  selection: { generations: number; populationSize: number; candidatesBorn: number; destroyedSelf: number; destroyedInvalid: number };
  /**
   * extension (round 6): per mutation family, recall on the fresh variants (seed set B), and the
   * families this rule is blind to (variants tested, none caught). Additive: an older certificate
   * has no such field and still verifies. The same numbers are in metrics.mutants.perFamily; this
   * is the form a reader or a re-run compares against.
   */
  familyRecall?: {
    perFamily: { family: MutationFamily; heldOut: boolean; tested: number; caught: number; recall: number | null }[];
    blindFamilies: MutationFamily[];
    /** One line per blind family, e.g. "blind family: caret (0 of 12 fresh variants caught)". Empty when none. */
    warnings: string[];
  };
  /**
   * extension (round 7): the rule's Summiting the Pyramid robustness level (see src/stp.ts for the
   * method and sources). Additive: an older certificate has no such field and still verifies.
   */
  stp?: import("./stp.ts").StpScore;
  /**
   * extension (round 7): the 95% upper bound on the false-positive rate from the holdout result and
   * the false alerts per day it implies at fixed volumes (see src/baserate.ts). Additive.
   */
  baseRate?: import("./baserate.ts").BaseRate;
  /**
   * extension (round 6): what this certificate was measured on, from the run's own data, so the ADS
   * can say when it stops applying. Hosts are the Computer values of the benign events.
   */
  scope?: {
    telemetry: { source: "Sysmon EID 1"; platform: "Windows" };
    baseline: {
      train: { events: number; rawOccurrences: number; hosts: string[] };
      holdout: { events: number; rawOccurrences: number; hosts: string[] };
    };
    familiesTested: MutationFamily[];
    familiesNotApplicable: MutationFamily[];
  };
  /**
   * extension (round 6): the ATT&CK techniques the rule is tagged with and where they came from:
   * "intel-tdo" (the threat-report opportunity the events simulate), "incident-label" (a technique
   * label the incident events carry) or "sigmahq" (tags of the SigmaHQ rules that fire on the
   * seed events; viaRules names them). Absent when no technique is known.
   */
  attack?: { techniques: string[]; source: "intel-tdo" | "incident-label" | "sigmahq"; viaRules?: string[] };
  model: { id: string; promptSha256: string | null };
  metrics: ExperimentMetrics;
  gate: GateResult & { configSha256: string };
  time: string;
  /** extension: present when the rule matured from a memory antibody (secondary response). */
  lineage?: {
    response: "secondary";
    memoryRuleId: string;
    memoryRuleSha256: string;
    memoryCertificateSha256: string | null;
    /** Seed events carried over from the memory antibody, then those added by this response. */
    memorySeedIds: string[];
    newSeedIds: string[];
    /** Proposer at the root of the winner's lineage: "memory" when it descends from the memory antibody. */
    winnerOrigin: ProposerName;
    /** True for the naive control run (same seeds, no memory). */
    naiveControl: boolean;
    /** extension (round 3): evasion-class families learned from a dose (never held out, trained on every seed). */
    learnedFamilies?: MutationFamily[];
  };
}

export interface Certificate {
  body: CertificateBody;
  bodySha256: string;
  alg: "Ed25519";
  publicKey: string;
  keyId: string;
  signature: string;
}

export interface LedgerEntry {
  seq: number;
  time: string;
  kind: string;
  data: unknown;
  prevHash: string;
  hash: string;
}

// ---------------------------------------------------------------- injection

export interface InjectionFinding {
  eventId: string;
  field: string;
  /** The matched text with invisible characters made visible as <U+XXXX>. */
  excerpt: string;
  /** Raw matched text, used to build an antigen atom. */
  match: string;
  pattern: string;
  description: string;
  /** "oversize" (extension): the field is longer than the evaluation cap (MAX_FIELD_CHARS); match is empty. */
  kind: "instruction" | "invisible" | "tag-smuggling" | "bidi" | "oversize";
}

// ---------------------------------------------------------------- rings

export type Ring = "proposed" | "shadow" | "canary" | "enforce" | "retired";

// ---------------------------------------------------------------- immune events (CONTRACT section 4)

export interface DetectedEvent {
  type: "detected";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  event: ProcEvent;
  novelty: Novelty;
  knownBy: string[];
  /** extension: whether this event became a seed of the response. */
  target: boolean;
}
export interface InjectionFoundEvent {
  type: "injection_found";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  eventId: string;
  field: string;
  excerpt: string;
  pattern: string;
}
export interface AntigenEvent {
  type: "antigen";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  atoms: Atom[];
  seedEventIds: string[];
}
export interface CandidateBornEvent {
  type: "candidate_born";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  id: string;
  yaml: string;
  parentId: string | null;
  proposer: ProposerName;
  operator: string;
  generation: number;
}
export interface CandidateDestroyedEvent {
  type: "candidate_destroyed";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  id: string;
  reason: "self" | "invalid";
  detail: string;
  benignEvent?: { id: string; Image: string; CommandLine: string; ParentImage?: string };
}
export interface DoseRoundEvent {
  type: "dose_round";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  generation: number;
  family: MutationFamily;
  tested: number;
  caught: number;
  candidateId: string;
}
export interface GenerationEvent {
  type: "generation";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  generation: number;
  survivors: { id: string; fitness: number; recall: number; complexity: number }[];
}
export interface WinnerEvent {
  type: "winner";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  id: string;
  ruleId: string;
  yaml: string;
  conditions: WinnerCondition[];
  fitness: number;
}
export interface ExperimentEvent {
  type: "experiment";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  metrics: ExperimentMetrics;
}
export interface CertificateEvent {
  type: "certificate";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  certificate: Certificate | null;
  /** Present when the body is not signed (no signing key, or a verdict other than shadow): it is still computed and hashed. */
  unsignedBody?: CertificateBody;
  bodySha256: string;
  /** extension (round 3): why the body is not signed. Only rules the gate releases to shadow are signed. */
  unsignedReason?: string;
}
export interface GateEvent {
  type: "gate";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  verdict: GateVerdict;
  reasons: string[];
  checks: GateCheck[];
}
export interface RingEvent {
  type: "ring";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  ruleId: string;
  from: Ring;
  to: Ring;
  needsHuman: boolean;
}
export interface BoundEvent {
  type: "bound";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  eventId: string;
  ruleId: string;
  /** extension: "candidate" for the bred rule, "existing" for a SigmaHQ rule, "memory" for a memory antibody. */
  by: "candidate" | "existing" | "memory";
}
/**
 * extension (secondary response): the memory antibody met a new incident. bound: events it already
 * binds; escaped: events it misses, which the response matures it to cover.
 */
export interface MemoryRecallEvent {
  type: "memory_recall";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  memoryRuleId: string;
  yaml: string;
  conditions: WinnerCondition[];
  bound: string[];
  escaped: string[];
  memorySeeds: number;
}
/** extension (secondary response): the matured antibody, and how fast it covered old and new seeds. */
export interface MemoryMaturedEvent {
  type: "memory_matured";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  fromRuleId: string;
  toRuleId: string;
  yaml: string;
  conditions: WinnerCondition[];
  /** Seeds of the memory antibody still bound, and new seeds now bound. */
  coveredOld: { caught: number; total: number };
  coveredNew: { caught: number; total: number };
  generations: number;
  /** First generation whose best candidate bound every seed (old and new), or null. */
  firstBindingGeneration: number | null;
  /** First generation whose best candidate bound every seed and every training variant, or null. */
  firstCompleteGeneration: number | null;
  born: number;
  /** True for the control run that breeds from the naive repertoire only (a primary response to the same seeds). */
  naive: boolean;
  /** Proposer at the root of the winner's lineage, and whether that root was the memory antibody. */
  winnerOrigin: ProposerName;
  fromMemory: boolean;
}
/** extension: audit trail lines (rejected model proposals, skipped clusters, timings). */
export interface TraceEvent {
  type: "trace";
  t: number;
  /** extension (round 4, N1): the antigen group of the response this event belongs to (0 is the most novel). */
  group?: number;
  stage: string;
  message: string;
  data?: unknown;
}

export type ImmuneEvent =
  | DetectedEvent
  | InjectionFoundEvent
  | AntigenEvent
  | CandidateBornEvent
  | CandidateDestroyedEvent
  | DoseRoundEvent
  | GenerationEvent
  | WinnerEvent
  | ExperimentEvent
  | CertificateEvent
  | GateEvent
  | RingEvent
  | BoundEvent
  | TraceEvent
  | MemoryRecallEvent
  | MemoryMaturedEvent;

type DistributiveOmit<T, K extends PropertyKey> = T extends unknown ? Omit<T, K> : never;
/** An ImmuneEvent before respond() stamps it with t. */
export type ImmuneEventBody = DistributiveOmit<ImmuneEvent, "t">;
