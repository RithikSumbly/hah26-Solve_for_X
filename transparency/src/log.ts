// Append-only transparency log (RFC 6962 tree, C2SP signed checkpoints). In-memory and
// deterministic; persistence is the caller's job via `entries()` and `TransparencyLog.restore`.
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64decode, b64encode, bytesToHex } from "./bytes.ts";
import { signCheckpoint, type Checkpoint } from "./checkpoint.ts";
import { hashLeaf, TreeHasher, type Hash } from "./merkle.ts";
import { ed25519Signer, formatVkey, SIG_TYPE_ED25519, type NoteSigner } from "./note.ts";

/** A proof that a leaf is in the tree of `size` leaves. Hashes are standard base64. */
export interface InclusionProof { index: number; size: number; hashes: string[] }
/** A proof that the tree of `from` leaves is a prefix of the tree of `to` leaves. */
export interface ConsistencyProof { from: number; to: number; hashes: string[] }

export interface LogOptions {
  /** Checkpoint origin line, for example "mithridate.example/log/v1". Names the log; unique per log. */
  origin: string;
  /** Key name in the signature line; defaults to the origin. */
  keyName?: string;
  /** 32-byte Ed25519 secret key. */
  secretKey: Uint8Array;
}

export class TransparencyLog {
  readonly origin: string;
  private readonly signer: NoteSigner;
  private readonly tree = new TreeHasher();
  private readonly data: Uint8Array[] = [];

  constructor(opts: LogOptions) {
    this.origin = opts.origin;
    this.signer = ed25519Signer(opts.keyName ?? opts.origin.replace(/[\s+]/gu, "_"), opts.secretKey);
  }

  /** Rebuild a log from stored entries (leaf data, in order). The tree is recomputed, never trusted. */
  static restore(opts: LogOptions, entries: Uint8Array[]): TransparencyLog {
    const log = new TransparencyLog(opts);
    for (const e of entries) log.append(e);
    return log;
  }

  get size(): number { return this.tree.size; }
  get publicKey(): Uint8Array { return this.signer.publicKey; }
  get keyName(): string { return this.signer.name; }
  /** Verifier-key string clients configure to trust this log's checkpoints. */
  get vkey(): string { return formatVkey(this.signer.name, SIG_TYPE_ED25519, this.signer.publicKey); }

  /** Append one entry (opaque leaf data). Returns its index and RFC 6962 leaf hash. */
  append(entry: Uint8Array): { index: number; leafHash: Hash } {
    const leafHash = hashLeaf(entry);
    const index = this.tree.appendLeafHash(leafHash);
    this.data.push(entry);
    return { index, leafHash };
  }

  entry(index: number): Uint8Array {
    const e = this.data[index];
    if (!e) throw new Error(`no entry ${index}`);
    return e;
  }
  entries(): Uint8Array[] { return this.data.slice(); }
  leafHash(index: number): Hash { return this.tree.leafHash(index); }
  rootHash(size: number = this.size): Hash { return this.tree.root(size); }

  checkpointOf(size: number = this.size): Checkpoint {
    if (!Number.isInteger(size) || size < 0 || size > this.size) throw new Error("size out of range");
    return { origin: this.origin, size, rootHash: this.tree.root(size), extensions: [] };
  }

  /** A signed checkpoint note for the current (or an earlier) size. */
  signedCheckpoint(size: number = this.size): string {
    return signCheckpoint(this.checkpointOf(size), this.signer);
  }

  inclusionProof(index: number, size: number = this.size): InclusionProof {
    return { index, size, hashes: this.tree.inclusionProof(index, size).map(b64encode) };
  }

  consistencyProof(from: number, to: number = this.size): ConsistencyProof {
    return { from, to, hashes: this.tree.consistencyProof(from, to).map(b64encode) };
  }
}

export function decodeHashes(hashes: string[]): Hash[] {
  return hashes.map((h) => {
    const b = b64decode(h);
    if (b.length !== 32) throw new Error("proof hash must be 32 bytes");
    return b;
  });
}

/** Generate a fresh Ed25519 key pair for a log or witness. Callers store the secret key safely. */
export function generateKey(): { secretKey: Uint8Array; publicKeyHex: string } {
  const secretKey = ed25519.utils.randomSecretKey();
  return { secretKey, publicKeyHex: bytesToHex(ed25519.getPublicKey(secretKey)) };
}
