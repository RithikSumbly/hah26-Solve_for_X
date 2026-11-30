// DSSE v1 (https://github.com/secure-systems-lab/dsse): signatures cover PAE(payloadType, payload).
import { ed25519 } from "@noble/curves/ed25519.js";
import { b64decode, b64encode, bytesToUtf8, concat, sha256Hex, utf8ToBytes } from "./bytes.ts";

export interface DsseEnvelope {
  payloadType: string;
  /** Standard base64 of the payload bytes. */
  payload: string;
  signatures: { keyid: string; sig: string }[];
}

/** Pre-authentication encoding: "DSSEv1 <len type> <type> <len body> <body>", lengths in ASCII decimal bytes. */
export function pae(payloadType: string, payload: Uint8Array): Uint8Array {
  const t = utf8ToBytes(payloadType);
  return concat(utf8ToBytes(`DSSEv1 ${t.length} `), t, utf8ToBytes(` ${payload.length} `), payload);
}

/** Key id used in DSSE signatures: first 16 hex characters of sha256(public key). Same rule as engine certificates. */
export function dsseKeyId(publicKey: Uint8Array): string {
  return sha256Hex(publicKey).slice(0, 16);
}

export function signDsse(payloadType: string, payload: Uint8Array, secretKey: Uint8Array): DsseEnvelope {
  const pub = ed25519.getPublicKey(secretKey);
  return {
    payloadType,
    payload: b64encode(payload),
    signatures: [{ keyid: dsseKeyId(pub), sig: b64encode(ed25519.sign(pae(payloadType, payload), secretKey)) }],
  };
}

export interface DsseVerification { ok: boolean; reason: string; keyid?: string; payload?: Uint8Array }

/** Verify an envelope under a set of trusted public keys. At least one signature must verify. */
export function verifyDsse(env: DsseEnvelope, trusted: Uint8Array[]): DsseVerification {
  try {
    if (typeof env?.payloadType !== "string" || typeof env.payload !== "string" || !Array.isArray(env.signatures)) return { ok: false, reason: "malformed DSSE envelope" };
    const payload = b64decode(env.payload);
    const msg = pae(env.payloadType, payload);
    for (const s of env.signatures) {
      for (const pub of trusted) {
        if (s.keyid !== dsseKeyId(pub)) continue;
        let sig: Uint8Array;
        try { sig = b64decode(s.sig); } catch { continue; }
        if (sig.length === 64 && ed25519.verify(sig, msg, pub, { zip215: false })) return { ok: true, reason: "DSSE signature valid", keyid: s.keyid, payload };
      }
    }
    return { ok: false, reason: "no signature verifies under a trusted key" };
  } catch (e) {
    return { ok: false, reason: `malformed DSSE envelope: ${(e as Error).message}` };
  }
}

export function payloadText(env: DsseEnvelope): string {
  return bytesToUtf8(b64decode(env.payload));
}
