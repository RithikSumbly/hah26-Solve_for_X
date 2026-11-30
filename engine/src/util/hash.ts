// sha256 and canonical JSON. Browser-safe (pure JS from @noble/hashes).
import { sha256 } from "@noble/hashes/sha2.js";
import { sha1 } from "@noble/hashes/legacy.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

export { bytesToHex, utf8ToBytes };

export function sha256Hex(data: string | Uint8Array): string {
  return bytesToHex(sha256(typeof data === "string" ? utf8ToBytes(data) : data));
}

export function sha256Bytes(data: string | Uint8Array): Uint8Array {
  return sha256(typeof data === "string" ? utf8ToBytes(data) : data);
}

export function hexToBytes(hex: string): Uint8Array {
  if (hex.length % 2 !== 0 || /[^0-9a-f]/i.test(hex)) throw new Error("invalid hex string");
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/**
 * Canonical JSON in the spirit of RFC 8785 (JCS): object keys sorted by UTF-16 code units,
 * no insignificant whitespace, numbers in ECMAScript shortest form. Keys whose value is
 * undefined are omitted (as JSON.stringify does); anything else that JSON cannot carry throws.
 */
export function canonicalJson(value: unknown): string {
  return canon(value, "$");
}

function canon(v: unknown, path: string): string {
  if (v === null) return "null";
  switch (typeof v) {
    case "boolean":
      return v ? "true" : "false";
    case "number":
      if (!Number.isFinite(v)) throw new Error(`canonicalJson: non-finite number at ${path}`);
      return JSON.stringify(v);
    case "string":
      return JSON.stringify(v);
    case "object": {
      if (Array.isArray(v)) {
        return "[" + v.map((x, i) => {
          if (x === undefined) throw new Error(`canonicalJson: undefined in array at ${path}[${i}]`);
          return canon(x, `${path}[${i}]`);
        }).join(",") + "]";
      }
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) {
        throw new Error(`canonicalJson: unsupported object type at ${path}`);
      }
      const obj = v as Record<string, unknown>;
      const keys = Object.keys(obj).filter((k) => obj[k] !== undefined).sort();
      return "{" + keys.map((k) => JSON.stringify(k) + ":" + canon(obj[k], `${path}.${k}`)).join(",") + "}";
    }
    default:
      throw new Error(`canonicalJson: unsupported type ${typeof v} at ${path}`);
  }
}

/** Deterministic RFC 4122 version-5 UUID (SHA-1, name-based) in a fixed Mithridate namespace. */
const NAMESPACE = hexToBytes("6d697468726964617465000000000001");
export function uuidV5(name: string): string {
  const nameBytes = utf8ToBytes(name);
  const buf = new Uint8Array(NAMESPACE.length + nameBytes.length);
  buf.set(NAMESPACE, 0);
  buf.set(nameBytes, NAMESPACE.length);
  const h = sha1(buf).slice(0, 16);
  h[6] = (h[6]! & 0x0f) | 0x50;
  h[8] = (h[8]! & 0x3f) | 0x80;
  const hex = bytesToHex(h);
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
