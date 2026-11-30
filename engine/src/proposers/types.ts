import type { Atom, Genome, InjectionFinding, ProcEvent, ProposerName } from "../types.ts";
import type { Rng } from "../util/prng.ts";

export interface ProposerInput {
  seeds: readonly ProcEvent[];
  atoms: readonly Atom[];
  injection: readonly InjectionFinding[];
  rng: Rng;
  count: number;
  generation: number;
}

export interface Proposal {
  genome: Genome;
  note?: string;
}

export interface Proposer {
  name: ProposerName;
  /** "immune" or "<provider>:<model>" for the certificate. */
  id: string;
  propose(input: ProposerInput): Promise<Proposal[]>;
  /** sha256 of the prompt template, for the certificate (null when no model is used). */
  promptSha256?: string | null;
}
