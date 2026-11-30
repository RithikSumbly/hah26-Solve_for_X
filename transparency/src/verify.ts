// The browser verifier. Everything here runs client-side with no network and no Node imports: give
// it a bundle, a signed checkpoint, an inclusion proof and the public keys YOU trust, and it checks
// the attestation signature, the certificate binding, the checkpoint signatures (log and witnesses),
// and that the bundle's leaf is in the tree the checkpoint commits to. Keys are never read from the package.
import { b64decode, bytesToHex } from "./bytes.ts";
import { openCheckpoint, parseCheckpointText } from "./checkpoint.ts";
import { decodeHashes, type ConsistencyProof, type InclusionProof } from "./log.ts";
import { hashLeaf, verifyConsistency, verifyInclusion } from "./merkle.ts";
import { parseVkey, SIG_TYPE_COSIGNATURE_V1, SIG_TYPE_ED25519, openNote, type NoteVerifier } from "./note.ts";
import { logEntryData, verifyBundle, type AttestationBundle, type CertificateLike, type Check } from "./attest.ts";

export const PROOF_PACKAGE_SCHEMA = "mithridate.proof-package/1";

/** What a log operator publishes per rule: everything except the keys. */
export interface ProofPackage {
  schema: typeof PROOF_PACKAGE_SCHEMA;
  bundle: AttestationBundle;
  /** Signed checkpoint note (log signature plus any witness cosignatures). */
  checkpoint: string;
  inclusion: InclusionProof;
}

/** Keys the verifier trusts. These come from the verifier's own configuration, never from the package. */
export interface TrustedKeys {
  /** Log checkpoint key, in note vkey format ("name+hash+base64"). */
  log: string;
  /** Witness cosignature keys, in note vkey format. */
  witnesses?: string[];
  /** How many distinct trusted witnesses must have cosigned. Default 0. */
  witnessQuorum?: number;
  /** Attestation (DSSE) public key, hex. */
  attestation: string;
  /** Certificate public key, hex. Defaults to the key the certificate names about itself (weaker). */
  certificate?: string;
  /** Required checkpoint origin. */
  origin?: string;
}

export interface VerifyReport { ok: boolean; checks: Check[] }

const finish = (checks: Check[]): VerifyReport => ({ ok: checks.length > 0 && checks.every((c) => c.ok), checks });

/** Never throws: malformed input becomes a failed check. */
export function verifyProofPackage(pkg: ProofPackage, keys: TrustedKeys, certificate?: CertificateLike): VerifyReport {
  try { return verifyProofPackageInner(pkg, keys, certificate); }
  catch (e) { return finish([{ name: "malformed input", ok: false, detail: (e as Error).message }]); }
}

function verifyProofPackageInner(pkg: ProofPackage, keys: TrustedKeys, certificate?: CertificateLike): VerifyReport {
  const checks: Check[] = [];
  if (pkg?.schema !== PROOF_PACKAGE_SCHEMA) return finish([{ name: "package schema", ok: false, detail: `expected ${PROOF_PACKAGE_SCHEMA}` }]);

  checks.push(...verifyBundle(pkg.bundle, keys.attestation, certificate, keys.certificate));
  if (!checks.every((c) => c.ok)) return finish(checks);

  let verifiers: NoteVerifier[];
  try {
    verifiers = [parseVkey(keys.log), ...(keys.witnesses ?? []).map(parseVkey)];
    if (verifiers[0]!.sigType !== SIG_TYPE_ED25519) throw new Error("log key must be an Ed25519 (type 0x01) key");
    for (const w of verifiers.slice(1)) if (w.sigType !== SIG_TYPE_COSIGNATURE_V1) throw new Error(`witness key ${w.name} must be a cosignature (type 0x04) key`);
  } catch (e) {
    return finish([...checks, { name: "trusted keys", ok: false, detail: (e as Error).message }]);
  }
  const logKey = verifiers[0]!;

  let opened;
  try { opened = openCheckpoint(pkg.checkpoint, verifiers, keys.origin); }
  catch (e) { return finish([...checks, { name: "checkpoint signature", ok: false, detail: (e as Error).message }]); }
  const cp = opened.checkpoint;
  const logSigned = opened.verified.some((v) => v.name === logKey.name && v.sigType === SIG_TYPE_ED25519);
  checks.push({ name: "checkpoint signature", ok: logSigned, detail: logSigned ? `signed by log ${logKey.name} for origin ${cp.origin}, size ${cp.size}` : "the log key did not sign this checkpoint" });
  const need = keys.witnessQuorum ?? 0;
  const wit = new Set(opened.verified.filter((v) => v.sigType === SIG_TYPE_COSIGNATURE_V1).map((v) => v.name));
  checks.push({ name: "witness quorum", ok: wit.size >= need, detail: `${wit.size} of ${need} required witness cosignatures verify${wit.size ? ": " + [...wit].join(", ") : ""}` });

  try {
    const leaf = hashLeaf(logEntryData(pkg.bundle));
    const inc = pkg.inclusion;
    const sizeOk = inc.size === cp.size;
    checks.push({ name: "proof size", ok: sizeOk, detail: sizeOk ? `inclusion proof is for tree size ${cp.size}` : `proof is for size ${inc.size} but the checkpoint is size ${cp.size}` });
    const r = verifyInclusion(leaf, inc.index, cp.size, decodeHashes(inc.hashes), cp.rootHash);
    checks.push({ name: "inclusion proof", ok: r.ok, detail: r.ok ? `leaf ${inc.index} (${bytesToHex(leaf).slice(0, 16)}...) is in the tree with root ${bytesToHex(cp.rootHash).slice(0, 16)}...` : r.reason });
  } catch (e) {
    checks.push({ name: "inclusion proof", ok: false, detail: (e as Error).message });
  }
  return finish(checks);
}

/** Check that a newer checkpoint extends an older one (both signed by the log key). Proves the log is append-only between two views. */
export function verifyCheckpointConsistency(olderNote: string, newerNote: string, proof: ConsistencyProof, logVkey: string): VerifyReport {
  const checks: Check[] = [];
  try {
    const v = parseVkey(logVkey);
    const a = openCheckpoint(olderNote, [v]).checkpoint;
    const b = openCheckpoint(newerNote, [v], a.origin).checkpoint;
    checks.push({ name: "checkpoints signed", ok: true, detail: `sizes ${a.size} and ${b.size}, origin ${a.origin}` });
    const ok = proof.from === a.size && proof.to === b.size;
    checks.push({ name: "proof sizes", ok, detail: ok ? "proof spans the two checkpoints" : "proof sizes do not match the checkpoints" });
    const r = verifyConsistency(a.size, b.size, a.rootHash, b.rootHash, decodeHashes(proof.hashes));
    checks.push({ name: "consistency proof", ok: r.ok, detail: r.reason });
  } catch (e) {
    checks.push({ name: "checkpoints", ok: false, detail: (e as Error).message });
  }
  return finish(checks);
}

export { openNote, parseCheckpointText, b64decode };
