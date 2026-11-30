// Operator-side helper: turn a bundle into a log entry and a proof package a verifier can check.
import { attestRule, logEntryData, type AttestationBundle, type AttestOptions, type CertificateLike } from "./attest.ts";
import type { TransparencyLog } from "./log.ts";
import { PROOF_PACKAGE_SCHEMA, type ProofPackage } from "./verify.ts";

/** Attest one certificate and append the bundle's leaf to the log. Returns the bundle and its index. */
export function publishRule(log: TransparencyLog, cert: CertificateLike, opts: AttestOptions): { bundle: AttestationBundle; index: number } {
  const bundle = attestRule(cert, opts);
  const { index } = log.append(logEntryData(bundle));
  return { bundle, index };
}

/**
 * Build the proof package for entry `index` against a checkpoint. `checkpointNote` should be the
 * signed (and, if available, witness-cosigned) note for tree size `size`.
 */
export function buildProofPackage(log: TransparencyLog, bundle: AttestationBundle, index: number, checkpointNote: string, size: number): ProofPackage {
  return { schema: PROOF_PACKAGE_SCHEMA, bundle, checkpoint: checkpointNote, inclusion: log.inclusionProof(index, size) };
}
