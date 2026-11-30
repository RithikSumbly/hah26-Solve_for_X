// Build an ImmuneContext from plain inputs (events and rule texts), the same way in Node, a
// server or a Web Worker.
import { type Baseline, type BaselineOptions, fitBaseline } from "./baseline/index.ts";
import { assertNoSynthetic } from "./synthetic.ts";
import { guardHoldout } from "./experiment.ts";
import type { GateConfig } from "./gate.ts";
import type { Proposer } from "./proposers/types.ts";
import type { ImmuneContext } from "./respond.ts";
import { type Ruleset, loadRuleset } from "./sigma/ruleset.ts";
import type { CorpusFileRef, LedgerEntry, ProcEvent } from "./types.ts";

export interface ContextInputs {
  /** Response seed (default 1). */
  seed?: number;
  benignTrain: readonly ProcEvent[];
  benignHoldout: readonly ProcEvent[];
  /** Compiled ruleset, or rule files ({path, text}) to compile. */
  rules: Ruleset | { path: string; text: string }[];
  /** A baseline fitted earlier on the same benignTrain; fitted here when absent. */
  baseline?: Baseline;
  baselineOptions?: BaselineOptions;
  signingKey?: string | Uint8Array | null;
  gate?: GateConfig;
  corpus?: CorpusFileRef[];
  proposers?: Proposer[];
  policy?: "reported" | "novel";
  ledger?: LedgerEntry[];
  onHoldoutRead?: (stage: string) => void;
  /** Round 4 (N10): where benignTrain came from, stated in every certificate. */
  selfProvenance?: string;
}

export { assertNoSynthetic, isSyntheticEvent } from "./synthetic.ts";

export function createContext(inp: ContextInputs): ImmuneContext {
  // The holdout is checked when the experiment first reads it (guardHoldout), never before.
  assertNoSynthetic(inp.benignTrain, "benignTrain");
  const baseline = inp.baseline ?? fitBaseline(inp.benignTrain, { seed: 1, ...inp.baselineOptions });
  const ruleset = Array.isArray(inp.rules) ? loadRuleset(inp.rules) : (inp.rules as Ruleset);
  const ctx: ImmuneContext = {
    seed: inp.seed ?? 1,
    baseline,
    self: inp.benignTrain,
    holdout: guardHoldout(inp.benignHoldout, inp.onHoldoutRead),
    ruleset,
    cache: {},
  };
  if (inp.signingKey !== undefined) ctx.signingKey = inp.signingKey;
  if (inp.gate) ctx.gate = inp.gate;
  if (inp.corpus) ctx.corpus = inp.corpus;
  if (inp.proposers) ctx.proposers = inp.proposers;
  if (inp.policy) ctx.policy = inp.policy;
  if (inp.ledger) ctx.ledger = inp.ledger;
  if (inp.selfProvenance) ctx.selfProvenance = inp.selfProvenance;
  return ctx;
}
