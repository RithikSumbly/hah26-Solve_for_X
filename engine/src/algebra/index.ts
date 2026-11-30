// Rule algebra (Backend v2 item 4): decidable subsumption, overlap and narrowing for the Sigma
// rules this engine accepts, with witness events run through the engine's compiled rules.
//
// Why it is decidable: the parser refuses every non-regular construct (lookaround, backreferences,
// aggregations, correlations), so every accepted rule is a boolean formula over per-field regular
// languages. Values become deterministic automata over all of Unicode (charset.ts, automata.ts)
// with the engine's exact case folding (casemap.ts); a field's question is a product search with
// a BDD for its boolean structure (lang.ts, bdd.ts); a rule's is a DPLL search over its
// disjunctions (solve.ts); verdicts, union coverage and narrowing are in relate.ts.
export { AlgebraUndecided } from "./errors.ts";
export { SCHEMA_DOMAIN, ruleFormula, simplify, negate, formulaSize } from "./formula.ts";
export type { Atom, Domain, FieldAtom, FieldPred, Formula, RefAtom } from "./formula.ts";
export { solve, clearSolveCache } from "./solve.ts";
export type { SolveBudget, SolveResult } from "./solve.ts";
export { findString, langAccepts } from "./lang.ts";
export type { Found, Lang } from "./lang.ts";
export { globMachine, regexMachine, machineAccepts } from "./automata.ts";
export type { Machine } from "./automata.ts";
export {
  algebraFaults,
  benignNarrowings,
  compareRules,
  exclusionsOf,
  narrowingDiff,
  prepareRule,
  relateToRuleset,
  ruleSat,
  unionCoverage,
  witnessEvent,
} from "./relate.ts";
export type {
  AlgebraFault,
  AlgebraOptions,
  Coverage,
  Narrowing,
  PairVerdict,
  PreparedRule,
  QueryResult,
  Relation,
  RuleRef,
  RulesetReport,
  WitnessEvent,
} from "./relate.ts";
export { coverageLine, formatReport, narrowingJson, pairJson, queryJson, reportJson, showValue, showWitness, witnessJson } from "./report.ts";
export type { NarrowingJson, PairJson, QueryJson, ReportJson, WitnessJson } from "./report.ts";
