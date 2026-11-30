// Public API of the Mithridate engine (CONTRACT section 4). Browser-safe: nothing here imports
// Node modules; Node-only code lives under src/cli/.
export type * from "./types.ts";
export { MUTATION_FAMILIES, PROC_FIELDS } from "./types.ts";

// Sigma
export { parseSigma, compile, compileRule, knownBy, loadRuleset, renderRule, EventView, SigmaError, SigmaInvalid, SigmaUnsupported } from "./sigma/index.ts";
export { MAX_FIELD_CHARS, capField } from "./sigma/view.ts";
export { LinearRegex, RegexUnsupported } from "./sigma/linre.ts";
export { genomeFromYaml } from "./sigma/genome.ts";
export type { CompiledRule, SigmaRule, Ruleset, RulesetIssue } from "./sigma/index.ts";

// Innate layer
export { fitBaseline, noveltyScore, DEFAULT_COMBINE, DEFAULT_PAIR, V3_COMPONENTS } from "./baseline/index.ts";
export type { Baseline, BaselineOptions, BaselineV2, BaselineV3, CombineRule, PairMode } from "./baseline/index.ts";
export { scanInjection } from "./inject.ts";

// Antigen, proposers, mutation, selection
export { extractAntigen } from "./antigen.ts";
export { immuneProposer } from "./proposers/immune.ts";
export { modelProposer, selectModelProvider, validateProposal } from "./proposers/model.ts";
export type { Proposer } from "./proposers/types.ts";
export { mutate, generateMutants, FAMILY_REASONS } from "./mutate/index.ts";
export { germinalCentre, DEFAULT_GC } from "./select/index.ts";
export { OPERATORS, addAlternative } from "./select/operators.ts";

// Experiment, gate, certificates, ledger, rings, ADS
export { runExperiment, guardHoldout, measureRuleset } from "./experiment.ts";
export type { HoldoutAccess } from "./experiment.ts";
export { evaluateGate, DEFAULT_GATE } from "./gate.ts";
export type { GateConfig } from "./gate.ts";
export { signCertificate, verifyCertificate, verifyCertificateDetailed, generateKeyPair, publicKeyFor, keyId } from "./cert/index.ts";
export { appendLedger, verifyLedger, verifyLedgerDetailed } from "./cert/ledger.ts";
export { newRingState, promote, pause, resume, pin, unpin, rollback, offerVersion, issueApproval, checkApproval, recommendContainment } from "./cert/rings.ts";
export type { RingState, ApprovalToken, Containment } from "./cert/rings.ts";
export { toADS } from "./cert/ads.ts";
export { scoreStp, stpSummary, STP_FIELD_TABLE, STP_ATOM_KINDS, STP_LEVEL_NAMES } from "./stp.ts";
export type { StpScore, StpLevel, StpFieldRow, StpObservable } from "./stp.ts";
export { projectBaseRate, baseRateOf, BASE_RATE_VOLUMES } from "./baserate.ts";
export type { BaseRate, BaseRateProjection } from "./baserate.ts";

// Orchestration
export { respond, programIdentity, familyRecallOf } from "./respond.ts";
export { attackTags, tagOf } from "./attack.ts";
export type { AttackTags } from "./attack.ts";
export type { ImmuneContext, ResponseSummary } from "./respond.ts";
// Secondary immune response and the visitor's dose (round 2, additive).
export { respondSecondary, memoryFromSummary, memoryProposer, qualityPass, variantEvent, evaluateVariant } from "./secondary.ts";
export type { MemoryAntibody, SecondaryOptions, SecondaryReport, SecondarySummary, VariantVerdict } from "./secondary.ts";
// Round 3 (additive): atom policy, dose semantics (relatedness, evasion class, gate-only counting), process trees.
export { ATOM_POLICY, LAUNCHER_PARENTS, atomPolicy, isGeneric, isRunValue } from "./policy.ts";
export type { PolicyRule, PolicyKind, PolicyAction, PolicyVerdict } from "./policy.ts";
export { respondDose, doseEvent, relatedness, evasionClass, canonicalTokens, normaliseForRelatedness, antibodyCounts } from "./dose.ts";
export type { DoseOutcome, Relatedness, EvasionClass, CanonicalTokens } from "./dose.ts";
export { QUOTE_INSERTABLE } from "./mutate/index.ts";
export { insertionTolerantPattern, INSERTION_GAP, hasAnchor, isAnchorGene } from "./select/operators.ts";
export { INSTANCE_PENALTY } from "./select/index.ts";
export { valueClass, isAnchorAtom, ENCODED_STRUCTURE_RX, verbPhrasePattern } from "./antigen.ts";
export { commandStructure } from "./util/cmdline.ts";
export { processTrees, treeCoverage, childIndex } from "./trees.ts";
export type { ProcessTree, TreeCoverage } from "./trees.ts";
export type { CommandStructure, SubCommand } from "./util/cmdline.ts";
export { createContext } from "./context.ts";
export type { ContextInputs } from "./context.ts";
export { ENGINE_NAME, ENGINE_VERSION } from "./version.ts";
// Rule algebra (backend v2, additive): decidable subsumption, overlap and narrowing of Sigma rules,
// every non-subsumption and overlap proved by a witness event the compiled rules are run on.
export {
  AlgebraUndecided,
  SCHEMA_DOMAIN,
  algebraFaults,
  benignNarrowings,
  compareRules,
  formatReport,
  narrowingDiff,
  prepareRule,
  relateToRuleset,
  reportJson,
  ruleSat,
  showWitness,
  unionCoverage,
  witnessEvent,
} from "./algebra/index.ts";
export type {
  AlgebraOptions,
  Coverage,
  Domain,
  Narrowing,
  PairJson,
  PairVerdict,
  PreparedRule,
  QueryResult,
  Relation,
  ReportJson,
  RulesetReport,
  WitnessEvent,
} from "./algebra/index.ts";
