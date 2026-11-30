// A local witness (C2SP tlog-witness behaviour, tlog-cosignature signatures). It cosigns a log's
// checkpoint only after (1) the checkpoint verifies under a configured log key, (2) the consistency
// proof links the last checkpoint it cosigned for that origin to the new one, and (3) the new tree is
// not smaller than the last. The state it keeps is the whole defence: persist `state()` between runs.
import { b64decode, b64encode, equalBytes } from "./bytes.ts";
import { cosignCheckpoint, openCheckpoint } from "./checkpoint.ts";
import { decodeHashes } from "./log.ts";
import { verifyConsistency } from "./merkle.ts";
import { cosignerSigner, formatVkey, parseVkey, SIG_TYPE_COSIGNATURE_V1, signatureLine, type NoteSigner, type NoteVerifier } from "./note.ts";

export type WitnessErrorKind = "unknown-origin" | "bad-signature" | "size-mismatch" | "rollback" | "inconsistent" | "split-view";

export class WitnessError extends Error {
  readonly kind: WitnessErrorKind;
  readonly latestSize: number | undefined;
  constructor(kind: WitnessErrorKind, message: string, latestSize?: number) {
    super(message);
    this.kind = kind;
    this.latestSize = latestSize;
    this.name = "WitnessError";
  }
}

export interface WitnessState { [origin: string]: { size: number; rootHash: string } }

export interface WitnessOptions {
  /** Cosignature key name, e.g. "mithridate.example/witness-1". */
  name: string;
  secretKey: Uint8Array;
  /** Logs this witness serves: verifier-key strings (note vkey format) of each log's checkpoint key. */
  logs: { origin: string; vkey: string }[];
  state?: WitnessState;
  now?: () => number;
}

export interface CosignRequest {
  /** The signed checkpoint note as the log published it. */
  checkpoint: string;
  /** Tree size of the last checkpoint the log has from this witness (0 for first contact). */
  oldSize: number;
  /** Consistency proof hashes from oldSize to the checkpoint size (base64). */
  proof: string[];
}

export interface CosignResult {
  /** Only the witness's signature line, ready to append to the checkpoint note. */
  cosignatureLine: string;
  /** The checkpoint note with the cosignature line added. */
  note: string;
}

export class Witness {
  private readonly signer: NoteSigner;
  private readonly logs = new Map<string, NoteVerifier>();
  private readonly latest = new Map<string, { size: number; rootHash: Uint8Array }>();

  constructor(opts: WitnessOptions) {
    this.signer = cosignerSigner(opts.name, opts.secretKey, opts.now);
    for (const l of opts.logs) this.logs.set(l.origin, parseVkey(l.vkey));
    for (const [origin, s] of Object.entries(opts.state ?? {})) this.latest.set(origin, { size: s.size, rootHash: b64decode(s.rootHash) });
  }

  get name(): string { return this.signer.name; }
  /** Verifier-key string (cosignature/v1 type) that clients configure to trust this witness. */
  get vkey(): string { return formatVkey(this.signer.name, SIG_TYPE_COSIGNATURE_V1, this.signer.publicKey); }
  get publicKey(): Uint8Array { return this.signer.publicKey; }

  /** Serializable record of the last cosigned checkpoint per origin. Save it after every cosign. */
  state(): WitnessState {
    const out: WitnessState = {};
    for (const [o, s] of this.latest) out[o] = { size: s.size, rootHash: b64encode(s.rootHash) };
    return out;
  }

  latestSize(origin: string): number { return this.latest.get(origin)?.size ?? 0; }

  cosign(req: CosignRequest): CosignResult {
    // Find the origin from the unverified text first, then verify under that origin's log key only.
    const firstLine = req.checkpoint.split("\n", 1)[0] ?? "";
    const logKey = this.logs.get(firstLine);
    if (!logKey) throw new WitnessError("unknown-origin", `this witness does not serve ${JSON.stringify(firstLine)}`);
    let opened;
    try { opened = openCheckpoint(req.checkpoint, [logKey], firstLine); }
    catch (e) { throw new WitnessError("bad-signature", `checkpoint did not verify under the log key: ${(e as Error).message}`); }
    const cp = opened.checkpoint;
    const prev = this.latest.get(cp.origin);
    const prevSize = prev?.size ?? 0;

    if (req.oldSize !== prevSize) throw new WitnessError("size-mismatch", `old size ${req.oldSize} is not the witness's latest ${prevSize}`, prevSize);
    if (cp.size < prevSize) throw new WitnessError("rollback", `checkpoint size ${cp.size} is smaller than the cosigned size ${prevSize}`, prevSize);
    let proof;
    try { proof = decodeHashes(req.proof); } catch (e) { throw new WitnessError("inconsistent", `malformed proof: ${(e as Error).message}`, prevSize); }

    if (prev) {
      if (cp.size === prev.size) {
        if (!equalBytes(cp.rootHash, prev.rootHash)) throw new WitnessError("split-view", "same size as the cosigned checkpoint but a different root: the log is showing two histories", prevSize);
      } else {
        const r = verifyConsistency(prev.size, cp.size, prev.rootHash, cp.rootHash, proof);
        if (!r.ok) throw new WitnessError("inconsistent", `consistency check failed: ${r.reason}`, prevSize);
      }
    } else if (proof.length !== 0) {
      throw new WitnessError("inconsistent", "first contact takes an empty proof", 0);
    }

    this.latest.set(cp.origin, { size: cp.size, rootHash: cp.rootHash });
    const text = opened.text;
    return { cosignatureLine: signatureLine(this.signer, text), note: cosignCheckpoint(req.checkpoint, this.signer) };
  }
}
