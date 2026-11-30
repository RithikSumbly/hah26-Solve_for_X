import { ed25519 } from "@noble/curves/ed25519.js";
import { utf8ToBytes } from "../src/bytes.ts";
import { hashLeaf, TreeHasher } from "../src/merkle.ts";

export const leafData = (i: number): Uint8Array => utf8ToBytes(`mithridate-test-leaf-${i}`);

export function treeOf(n: number): TreeHasher {
  const t = new TreeHasher();
  for (let i = 0; i < n; i++) t.appendLeafHash(hashLeaf(leafData(i)));
  return t;
}

/** Deterministic test keys: generated in memory, never written anywhere, never printed. */
export function testKey(tag: number): { secretKey: Uint8Array; publicKey: Uint8Array } {
  const secretKey = Uint8Array.from({ length: 32 }, (_, i) => (tag + i) & 255);
  return { secretKey, publicKey: ed25519.getPublicKey(secretKey) };
}
