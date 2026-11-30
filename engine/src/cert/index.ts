// Ed25519 certificates over canonical JSON (CONTRACT section 5, rule 7). The signature covers the
// exact canonical bytes of the body; bodySha256 is carried for display and checked on verify.
import { ed25519 } from "@noble/curves/ed25519.js";
import type { Certificate, CertificateBody } from "../types.ts";
import { bytesToHex, canonicalJson, hexToBytes, sha256Hex, utf8ToBytes } from "../util/hash.ts";

export type KeyInput = Uint8Array | string;

function keyBytes(k: KeyInput, len: number, what: string): Uint8Array {
  const b = typeof k === "string" ? hexToBytes(k) : k;
  if (b.length !== len) throw new Error(`${what} must be ${len} bytes`);
  return b;
}

export function publicKeyFor(secretKey: KeyInput): string {
  return bytesToHex(ed25519.getPublicKey(keyBytes(secretKey, 32, "secret key")));
}

/** Key id: first 16 hex characters of sha256(public key bytes). */
export function keyId(publicKey: KeyInput): string {
  return sha256Hex(keyBytes(publicKey, 32, "public key")).slice(0, 16);
}

export function generateKeyPair(): { secretKey: string; publicKey: string } {
  const sk = ed25519.utils.randomSecretKey();
  return { secretKey: bytesToHex(sk), publicKey: bytesToHex(ed25519.getPublicKey(sk)) };
}

export function signCertificate(body: CertificateBody, secretKey: KeyInput): Certificate {
  const sk = keyBytes(secretKey, 32, "secret key");
  const canon = canonicalJson(body);
  const pub = bytesToHex(ed25519.getPublicKey(sk));
  return {
    body,
    bodySha256: sha256Hex(canon),
    alg: "Ed25519",
    publicKey: pub,
    keyId: keyId(pub),
    signature: bytesToHex(ed25519.sign(utf8ToBytes(canon), sk)),
  };
}

export interface VerifyResult {
  ok: boolean;
  reason: string;
}

export function verifyCertificateDetailed(cert: Certificate, publicKey: KeyInput): VerifyResult {
  try {
    const pub = keyBytes(publicKey, 32, "public key");
    if (cert.alg !== "Ed25519") return { ok: false, reason: `unsupported algorithm ${cert.alg}` };
    if (cert.publicKey.toLowerCase() !== bytesToHex(pub)) return { ok: false, reason: "certificate names a different public key" };
    const canon = canonicalJson(cert.body);
    if (sha256Hex(canon) !== cert.bodySha256) return { ok: false, reason: "body hash does not match: the body was changed after signing" };
    if (sha256Hex(cert.body.rule.yaml) !== cert.body.rule.sha256) return { ok: false, reason: "rule hash does not match the rule text" };
    const ok = ed25519.verify(hexToBytes(cert.signature), utf8ToBytes(canon), pub);
    return ok ? { ok: true, reason: "signature valid" } : { ok: false, reason: "signature does not verify" };
  } catch (e) {
    return { ok: false, reason: `malformed certificate: ${(e as Error).message}` };
  }
}

/** CONTRACT section 4: verifyCertificate(c, pub) -> boolean. */
export function verifyCertificate(cert: Certificate, publicKey: KeyInput): boolean {
  return verifyCertificateDetailed(cert, publicKey).ok;
}
