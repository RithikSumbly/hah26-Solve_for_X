// RFC 6962 section 2 Merkle tree: hashing, audit (inclusion) proofs and consistency proofs, and the
// verification algorithms of RFC 9162 section 2.1.3.2 and 2.1.4.2. Pure functions over 32-byte hashes.
import { concat, equalBytes, sha256Bytes } from "./bytes.ts";

export type Hash = Uint8Array;

const LEAF_PREFIX = new Uint8Array([0x00]);
const NODE_PREFIX = new Uint8Array([0x01]);

/** MTH({d}) = SHA-256(0x00 || d). */
export function hashLeaf(data: Uint8Array): Hash {
  return sha256Bytes(concat(LEAF_PREFIX, data));
}
/** MTH(D[n]) = SHA-256(0x01 || left || right). */
export function hashChildren(left: Hash, right: Hash): Hash {
  return sha256Bytes(concat(NODE_PREFIX, left, right));
}
/** MTH({}) = SHA-256(""): the root of the empty tree. */
export function emptyRoot(): Hash {
  return sha256Bytes(new Uint8Array(0));
}

/** Largest power of two strictly less than n (n >= 2). */
function split(n: number): number {
  let k = 1;
  while (k * 2 < n) k *= 2;
  return k;
}

/**
 * Computes subtree hashes over a growing list of leaf hashes. Aligned complete subtrees are
 * memoised, so appending and re-reading roots stays cheap; the cache never changes a result
 * because a complete subtree's hash is final once its leaves exist.
 */
export class TreeHasher {
  private leaves: Hash[] = [];
  private cache = new Map<string, Hash>();

  get size(): number { return this.leaves.length; }
  leafHash(i: number): Hash {
    const h = this.leaves[i];
    if (!h) throw new Error(`leaf ${i} out of range`);
    return h;
  }
  appendLeafHash(h: Hash): number {
    if (h.length !== 32) throw new Error("leaf hash must be 32 bytes");
    this.leaves.push(h);
    return this.leaves.length - 1;
  }

  /** MTH over leaves [start, end). */
  hash(start: number, end: number): Hash {
    const n = end - start;
    if (n < 0 || end > this.leaves.length) throw new Error("range out of bounds");
    if (n === 0) return emptyRoot();
    if (n === 1) return this.leaves[start]!;
    const complete = (n & (n - 1)) === 0 && start % n === 0;
    const key = complete ? `${start}:${n}` : "";
    if (complete) {
      const c = this.cache.get(key);
      if (c) return c;
    }
    const k = split(n);
    const h = hashChildren(this.hash(start, start + k), this.hash(start + k, end));
    if (complete) this.cache.set(key, h);
    return h;
  }

  /** Root of the tree of the first `size` leaves. */
  root(size: number = this.leaves.length): Hash {
    return this.hash(0, size);
  }

  /** RFC 6962 PATH(m, D[n]): audit path for leaf index m in the tree of the first `size` leaves. */
  inclusionProof(index: number, size: number = this.leaves.length): Hash[] {
    if (!Number.isInteger(index) || index < 0 || index >= size || size > this.leaves.length) throw new Error("index out of range for tree size");
    return this.path(index, 0, size);
  }
  private path(m: number, start: number, end: number): Hash[] {
    const n = end - start;
    if (n === 1) return [];
    const k = split(n);
    if (m < k) return [...this.path(m, start, start + k), this.hash(start + k, end)];
    return [...this.path(m - k, start + k, end), this.hash(start, start + k)];
  }

  /** RFC 6962 PROOF(m, D[n]): proof that the tree of size `first` is a prefix of the tree of size `second`. */
  consistencyProof(first: number, second: number = this.leaves.length): Hash[] {
    if (!Number.isInteger(first) || !Number.isInteger(second) || first < 0 || first > second || second > this.leaves.length) throw new Error("invalid tree sizes");
    if (first === 0 || first === second) return [];
    return this.subproof(first, 0, second, true);
  }
  private subproof(m: number, start: number, end: number, complete: boolean): Hash[] {
    const n = end - start;
    if (m === n) return complete ? [] : [this.hash(start, end)];
    const k = split(n);
    if (m <= k) return [...this.subproof(m, start, start + k, complete), this.hash(start + k, end)];
    return [...this.subproof(m - k, start + k, end, false), this.hash(start, start + k)];
  }
}

/** Root of a list of leaf hashes (convenience for one-shot use and tests). */
export function merkleRoot(leafHashes: Hash[]): Hash {
  const t = new TreeHasher();
  for (const h of leafHashes) t.appendLeafHash(h);
  return t.root();
}

export interface VerifyOutcome { ok: boolean; reason: string }
const fail = (reason: string): VerifyOutcome => ({ ok: false, reason });

/** RFC 9162 2.1.3.2: verify that `leafHash` is leaf `index` of the tree of `size` leaves with root `root`. */
export function verifyInclusion(leafHash: Hash, index: number, size: number, proof: Hash[], root: Hash): VerifyOutcome {
  if (!Number.isInteger(index) || !Number.isInteger(size) || index < 0 || index >= size) return fail("leaf index is outside the tree");
  let fn = index, sn = size - 1;
  let r = leafHash;
  for (const p of proof) {
    if (sn === 0) return fail("proof is longer than the tree allows");
    if (p.length !== 32) return fail("proof element is not 32 bytes");
    if ((fn & 1) === 1 || fn === sn) {
      r = hashChildren(p, r);
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
      }
    } else {
      r = hashChildren(r, p);
    }
    fn >>= 1; sn >>= 1;
  }
  if (sn !== 0) return fail("proof is shorter than the tree requires");
  return equalBytes(r, root) ? { ok: true, reason: "inclusion proof recomputes the checkpoint root" } : fail("recomputed root differs from the checkpoint root");
}

/** RFC 9162 2.1.4.2: verify that the tree (first, firstRoot) is a prefix of the tree (second, secondRoot). */
export function verifyConsistency(first: number, second: number, firstRoot: Hash, secondRoot: Hash, proof: Hash[]): VerifyOutcome {
  if (!Number.isInteger(first) || !Number.isInteger(second) || first < 0 || first > second) return fail("invalid tree sizes");
  if (first === second) {
    if (proof.length !== 0) return fail("equal sizes need an empty proof");
    return equalBytes(firstRoot, secondRoot) ? { ok: true, reason: "same size, same root" } : fail("same size but different roots");
  }
  if (first === 0) {
    if (proof.length !== 0) return fail("the empty tree needs an empty proof");
    return { ok: true, reason: "every tree extends the empty tree" };
  }
  for (const p of proof) if (p.length !== 32) return fail("proof element is not 32 bytes");
  const nodes = (first & (first - 1)) === 0 ? [firstRoot, ...proof] : [...proof];
  if (nodes.length === 0) return fail("proof is empty");
  let fn = first - 1, sn = second - 1;
  while ((fn & 1) === 1) { fn >>= 1; sn >>= 1; }
  let fr = nodes[0]!, sr = nodes[0]!;
  for (const c of nodes.slice(1)) {
    if (sn === 0) return fail("proof is longer than the tree allows");
    if ((fn & 1) === 1 || fn === sn) {
      fr = hashChildren(c, fr);
      sr = hashChildren(c, sr);
      if ((fn & 1) === 0) {
        while ((fn & 1) === 0 && fn !== 0) { fn >>= 1; sn >>= 1; }
      }
    } else {
      sr = hashChildren(sr, c);
    }
    fn >>= 1; sn >>= 1;
  }
  if (sn !== 0) return fail("proof is shorter than the tree requires");
  if (!equalBytes(fr, firstRoot)) return fail("proof does not rebuild the older root");
  if (!equalBytes(sr, secondRoot)) return fail("proof does not rebuild the newer root");
  return { ok: true, reason: "the newer tree extends the older one; no entry was changed or removed" };
}
