/**
 * Key files for the log. Two kinds, never the same key:
 *  - the service's own keys (checkpoint signing and rule attestation), created on first start in the key directory;
 *  - the witness key, created by `cli.ts witness init` into a directory of its own, normally on another machine.
 * Secrets are read and written here and nowhere else. They are never printed, logged or returned.
 */
import { randomBytes } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const HEX32 = /^[0-9a-f]{64}$/;

export interface KeyFile { secretKey: Uint8Array; created: boolean }

export function hexOf(b: Uint8Array): string { return Buffer.from(b).toString("hex"); }
export function bytesOfHex(h: string): Uint8Array { return Uint8Array.from(Buffer.from(h, "hex")); }

/** Reads `{ "secretKey": "<64 hex>" }`; creates it (mode 0600, never overwrites) when `create` is set. */
export function loadKeyFile(file: string, create: boolean, extra: Record<string, unknown> = {}): KeyFile {
  if (fs.existsSync(file)) {
    // A key readable by group or other is a key that may already be copied: refuse it (the operator fixes the mode, or rotates).
    if (process.platform !== "win32" && (fs.statSync(file).mode & 0o077) !== 0) throw new Error(`The key file ${file} is readable by group or other (mode ${(fs.statSync(file).mode & 0o777).toString(8)}). Run chmod 600 on it, or make a new key if it was ever shared.`);
    let j: { secretKey?: unknown };
    try { j = JSON.parse(fs.readFileSync(file, "utf8")) as { secretKey?: unknown }; } catch { throw new Error(`The key file ${file} is not valid JSON.`); }
    if (typeof j.secretKey !== "string" || !HEX32.test(j.secretKey)) throw new Error(`The key file ${file} has no valid secretKey.`);
    return { secretKey: bytesOfHex(j.secretKey), created: false };
  }
  if (!create) throw new Error(`No key file at ${file}.`);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  const secretKey = randomBytes(32);
  fs.writeFileSync(file, JSON.stringify({ ...extra, secretKey: secretKey.toString("hex") }, null, 2) + "\n", { mode: 0o600, flag: "wx" });
  return { secretKey: Uint8Array.from(secretKey), created: true };
}

/** The service's two keys, from `<dir>/log.key` and `<dir>/attestation.key`. Different files, different keys. */
export function loadServiceKeys(dir: string): { log: Uint8Array; attestation: Uint8Array } {
  const log = loadKeyFile(path.join(dir, "log.key"), true).secretKey;
  const attestation = loadKeyFile(path.join(dir, "attestation.key"), true).secretKey;
  return { log, attestation };
}
