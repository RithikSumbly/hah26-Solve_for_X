// keygen: write a new Ed25519 signing key. The secret key goes to notes/private/ (gitignored)
// and is never printed; the public key goes to engine/keys/public.json for the site and verify.
import { existsSync, mkdirSync, writeFileSync, chmodSync } from "node:fs";
import { join } from "node:path";
import { generateKeyPair, keyId } from "../cert/index.ts";
import { ENGINE_DIR, ROOT_DIR } from "./io.ts";

export const PRIVATE_KEY_PATH = join(ROOT_DIR, "notes", "private", "mithridate-signing-key.json");
export const PUBLIC_KEY_PATH = join(ENGINE_DIR, "keys", "public.json");

export function runKeygen(flags: Record<string, string | true>): number {
  if (existsSync(PRIVATE_KEY_PATH) && flags["force"] !== true) {
    console.error(`A signing key already exists at ${PRIVATE_KEY_PATH}. Use --force to replace it (old certificates will then fail to verify against the new public key).`);
    return 1;
  }
  const kp = generateKeyPair();
  mkdirSync(join(ROOT_DIR, "notes", "private"), { recursive: true });
  writeFileSync(PRIVATE_KEY_PATH, JSON.stringify({ alg: "Ed25519", secretKey: kp.secretKey, publicKey: kp.publicKey, keyId: keyId(kp.publicKey), created: new Date().toISOString() }, null, 2) + "\n", { mode: 0o600 });
  chmodSync(PRIVATE_KEY_PATH, 0o600);
  mkdirSync(join(ENGINE_DIR, "keys"), { recursive: true });
  writeFileSync(PUBLIC_KEY_PATH, JSON.stringify({ alg: "Ed25519", publicKey: kp.publicKey, keyId: keyId(kp.publicKey) }, null, 2) + "\n");
  console.error(`Wrote public key ${keyId(kp.publicKey)} to ${PUBLIC_KEY_PATH}. The secret key was written to notes/private/ and not printed.`);
  return 0;
}
