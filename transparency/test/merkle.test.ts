import { describe, expect, it } from "vitest";
import { bytesToHex, hexToBytes } from "../src/bytes.ts";
import { emptyRoot, hashLeaf, TreeHasher, verifyConsistency, verifyInclusion } from "../src/merkle.ts";
import { treeOf } from "./helpers.ts";

// Well-known Certificate Transparency test tree (RFC 6962 test data used by certificate-transparency-go).
const CT_LEAVES = ["", "00", "10", "2021", "3031", "40414243", "5051525354555657", "606162636465666768696a6b6c6d6e6f"];
const CT_ROOTS = [
  "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
  "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
  "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
  "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
  "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
  "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
  "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
  "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

describe("RFC 6962 tree", () => {
  it("empty tree root is SHA-256 of the empty string", () => {
    expect(bytesToHex(emptyRoot())).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });
  it("matches the published CT test roots for 1..8 leaves", () => {
    const t = new TreeHasher();
    CT_LEAVES.forEach((h, i) => {
      t.appendLeafHash(hashLeaf(hexToBytes(h)));
      expect(bytesToHex(t.root())).toBe(CT_ROOTS[i]);
    });
  });
  it("uses 0x00 / 0x01 domain separation (a leaf can never be read as a node)", () => {
    const t = treeOf(2);
    // A forged "leaf" whose bytes are left||right of a real node hashes differently from that node.
    const forged = hashLeaf(new Uint8Array([...t.leafHash(0), ...t.leafHash(1)]));
    expect(bytesToHex(forged)).not.toBe(bytesToHex(t.root()));
  });
  it("every inclusion and consistency proof verifies, for all sizes up to 70", () => {
    const t = treeOf(70);
    for (let n = 1; n <= 70; n++) {
      const root = t.root(n);
      for (let i = 0; i < n; i++) {
        expect(verifyInclusion(t.leafHash(i), i, n, t.inclusionProof(i, n), root).ok).toBe(true);
      }
      for (let m = 0; m <= n; m++) {
        expect(verifyConsistency(m, n, t.root(m), root, t.consistencyProof(m, n)).ok).toBe(true);
      }
    }
  });
  it("rejects wrong leaf, wrong index, wrong size, truncated and padded proofs", () => {
    const t = treeOf(13);
    const root = t.root();
    const p = t.inclusionProof(5);
    expect(verifyInclusion(t.leafHash(6), 5, 13, p, root).ok).toBe(false);
    expect(verifyInclusion(t.leafHash(5), 4, 13, p, root).ok).toBe(false);
    expect(verifyInclusion(t.leafHash(5), 5, 6, p, root).ok).toBe(false);
    expect(verifyInclusion(t.leafHash(5), 5, 13, p.slice(1), root).ok).toBe(false);
    expect(verifyInclusion(t.leafHash(5), 5, 13, [...p, p[0]!], root).ok).toBe(false);
    expect(verifyInclusion(t.leafHash(5), 13, 13, p, root).ok).toBe(false);
    const flipped = p.map((h, i) => (i === 1 ? h.map((b, j) => (j === 0 ? b ^ 1 : b)) : h));
    expect(verifyInclusion(t.leafHash(5), 5, 13, flipped, root).ok).toBe(false);
  });
  it("rejects a consistency proof for a forked history and for wrong sizes", () => {
    const a = treeOf(9);
    const forked = treeOf(9);
    // Build a different 12-leaf tree sharing no history past leaf 3.
    const other = new TreeHasher();
    for (let i = 0; i < 12; i++) other.appendLeafHash(hashLeaf(new Uint8Array([i < 3 ? i : 200 + i])));
    const root12 = other.root();
    expect(verifyConsistency(9, 12, a.root(), root12, other.consistencyProof(9, 12)).ok).toBe(false);
    const t = treeOf(12);
    const proof = t.consistencyProof(9, 12);
    expect(verifyConsistency(9, 12, forked.root(), t.root(), proof).ok).toBe(true);
    expect(verifyConsistency(8, 12, t.root(8), t.root(), proof).ok).toBe(false);
    expect(verifyConsistency(9, 12, t.root(9), t.root(), proof.slice(0, -1)).ok).toBe(false);
    expect(verifyConsistency(12, 9, t.root(), t.root(9), []).ok).toBe(false);
  });
});
