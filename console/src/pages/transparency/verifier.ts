/**
 * The browser's check of a proof, with no DOM and no network: the transparency package's verifier, given the keys the viewer
 * pinned. The page and the server's node test run this same module. Keys in the response are never used.
 */
import { verifyCheckpointConsistency, verifyProofPackage, openCheckpoint, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519, parseVkey, type ConsistencyProof, type ProofPackage, type VerifyReport } from "mithridate-transparency";

export interface PinnedKeys {
  /** Log checkpoint verifier key (note vkey). */
  log: string;
  /** Witness cosignature verifier keys (note vkey). Empty means no witness is required. */
  witnesses: string[];
  /** Ed25519 public key, hex, that signs the attestations. */
  attestation: string;
  /** Ed25519 public key, hex, that signed the certificate. Omitted: the certificate's own key (weaker, and the report says so). */
  certificate?: string;
  origin?: string;
}

export interface ProofResponse { rule_id: string; index: number; size: number; package: unknown }
export interface ConsistencyResponse { from: number; to: number; hashes: string[]; from_checkpoint: string | null; to_checkpoint: string | null }

/** Checks inclusion, the log's signature, the witness cosignature, the DSSE signature and the certificate binding. */
export function verifyProof(resp: ProofResponse, pinned: PinnedKeys): VerifyReport {
  const need = pinned.witnesses.length ? 1 : 0;
  const rep = verifyProofPackage(resp.package as ProofPackage, {
    log: pinned.log, witnesses: pinned.witnesses, witnessQuorum: need, attestation: pinned.attestation,
    ...(pinned.certificate ? { certificate: pinned.certificate } : {}), ...(pinned.origin ? { origin: pinned.origin } : {}),
  });
  if (!pinned.certificate) rep.checks.push({ name: "certificate key", ok: true, detail: "no certificate key is pinned: the certificate's own key was used, which proves it is self-consistent and not who signed it" });
  return rep;
}

/** Checks that a newer checkpoint extends an older one, both signed by the pinned log key. */
export function verifyConsistency(resp: ConsistencyResponse, pinned: PinnedKeys): VerifyReport {
  if (!resp.from_checkpoint || !resp.to_checkpoint) return { ok: false, checks: [{ name: "checkpoints", ok: false, detail: "the service has no signed checkpoint of one of these sizes to check against" }] };
  return verifyCheckpointConsistency(resp.from_checkpoint, resp.to_checkpoint, { from: resp.from, to: resp.to, hashes: resp.hashes } satisfies ConsistencyProof, pinned.log);
}

/** Checks one signed note: the pinned log key signed it, and how many pinned witnesses cosigned it. */
export function verifyCheckpointNote(note: string, pinned: PinnedKeys): VerifyReport {
  try {
    const vs = [parseVkey(pinned.log), ...pinned.witnesses.map(parseVkey)];
    const o = openCheckpoint(note, vs, pinned.origin);
    const logOk = o.verified.some((v) => v.name === vs[0]!.name && v.sigType === SIG_TYPE_ED25519);
    const wit = new Set(o.verified.filter((v) => v.sigType === SIG_TYPE_COSIGNATURE_V1).map((v) => v.name));
    const need = pinned.witnesses.length ? 1 : 0;
    const checks = [
      { name: "log signature", ok: logOk, detail: logOk ? `signed by ${vs[0]!.name}, size ${o.checkpoint.size}` : "the pinned log key did not sign this checkpoint" },
      { name: "witness cosignature", ok: wit.size >= need, detail: `${wit.size} of ${need} required witness cosignatures verify${wit.size ? ": " + [...wit].join(", ") : ""}` },
    ];
    return { ok: checks.every((c) => c.ok), checks };
  } catch (e) {
    return { ok: false, checks: [{ name: "checkpoint", ok: false, detail: (e as Error).message }] };
  }
}

export type { VerifyReport };
