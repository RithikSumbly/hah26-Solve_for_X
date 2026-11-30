// Small byte helpers. Browser-safe: no Buffer, no Node imports.
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex as nobleHex, utf8ToBytes } from "@noble/hashes/utils.js";

export { utf8ToBytes };
export const bytesToHex = nobleHex;
const B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_REV: Record<string, number> = Object.fromEntries([...B64].map((c, i) => [c, i]));
const dec = new TextDecoder("utf-8", { fatal: true });

export function bytesToUtf8(b: Uint8Array): string {
  return dec.decode(b);
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) throw new Error("invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Standard base64 with padding (the alphabet C2SP notes and DSSE use). */
export function b64encode(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i]! << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0);
    s += B64[(n >> 18) & 63]! + B64[(n >> 12) & 63]! + (i + 1 < b.length ? B64[(n >> 6) & 63]! : "=") + (i + 2 < b.length ? B64[n & 63]! : "=");
  }
  return s;
}

/** Strict decoder: canonical padding, standard alphabet only, rejects non-canonical trailing bits. */
export function b64decode(s: string): Uint8Array {
  if (s.length % 4 !== 0) throw new Error("invalid base64 length");
  const pad = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
  const out = new Uint8Array((s.length / 4) * 3 - pad);
  let o = 0;
  for (let i = 0; i < s.length; i += 4) {
    let n = 0;
    for (let j = 0; j < 4; j++) {
      const c = s[i + j]!;
      if (c === "=") {
        if (i + 4 !== s.length || j < 4 - pad) throw new Error("invalid base64 padding");
        n <<= 6;
      } else {
        const v = B64_REV[c];
        if (v === undefined) throw new Error("invalid base64 character");
        n = (n << 6) | v;
      }
    }
    if (o < out.length) out[o++] = (n >> 16) & 255;
    if (o < out.length) out[o++] = (n >> 8) & 255;
    if (o < out.length) out[o++] = n & 255;
  }
  if (b64encode(out) !== s) throw new Error("non-canonical base64");
  return out;
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}

export function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a[i]! ^ b[i]!;
  return d === 0;
}

export function sha256Bytes(data: string | Uint8Array): Uint8Array {
  return sha256(typeof data === "string" ? utf8ToBytes(data) : data);
}
export function sha256Hex(data: string | Uint8Array): string {
  return bytesToHex(sha256Bytes(data));
}

export function u64be(n: number | bigint): Uint8Array {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(n));
  return out;
}
export function readU64be(b: Uint8Array): bigint {
  return new DataView(b.buffer, b.byteOffset, 8).getBigUint64(0);
}

/**
 * Canonical JSON (RFC 8785 in spirit, identical to the engine's canonicalJson): keys sorted by
 * UTF-16 code units, no whitespace, shortest number form; undefined-valued keys are omitted.
 */
export function canonicalJson(value: unknown): string {
  return canon(value, "$");
}
function canon(v: unknown, path: string): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean": return v ? "true" : "false";
    case "number":
      if (!Number.isFinite(v)) throw new Error(`canonicalJson: non-finite number at ${path}`);
      return JSON.stringify(v);
    case "string": return JSON.stringify(v);
    case "object": {
      if (Array.isArray(v)) {
        return "[" + v.map((x, i) => {
          if (x === undefined) throw new Error(`canonicalJson: undefined in array at ${path}[${i}]`);
          return canon(x, `${path}[${i}]`);
        }).join(",") + "]";
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new Error(`canonicalJson: unsupported object type at ${path}`);
      const obj = v as Record<string, unknown>;
      const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(obj[k], `${path}.${k}`)).join(",") + "}";
    }
    default: throw new Error(`canonicalJson: unsupported type ${typeof v} at ${path}`);
  }
}
