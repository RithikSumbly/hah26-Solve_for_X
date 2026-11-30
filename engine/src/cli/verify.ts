// verify <certificate.json> [--key <public.json>]
// Exit 0: VALID. 1: INVALID (tampered, wrong key, malformed). 3: UNSIGNED (no signature to check).
import { readFileSync } from "node:fs";
import { verifyCertificateDetailed } from "../cert/index.ts";
import type { Certificate } from "../types.ts";
import { flagStr } from "./io.ts";
import { PUBLIC_KEY_PATH } from "./keygen.ts";

export function runVerify(args: string[], flags: Record<string, string | true>): number {
  const path = args[0];
  if (!path) {
    console.error("usage: verify <certificate.json> [--key <public.json>]");
    return 2;
  }
  const cert = JSON.parse(readFileSync(path, "utf8")) as Certificate & { unsigned?: boolean };
  // respond writes {unsigned: true, body} when there was no signing key, or when the gate did not
  // release the rule (only shadow rules are signed). There is no signature to check.
  if (cert.unsigned === true || (cert.signature === undefined && cert.alg === undefined)) {
    const verdict = cert.body?.gate?.verdict;
    console.log(`UNSIGNED: this certificate has no signature to verify${verdict ? ` (gate verdict ${verdict}${verdict === "shadow" ? "; it was made without a signing key" : "; only rules the gate releases to shadow are signed"})` : ""}.`);
    return 3;
  }
  const key = JSON.parse(readFileSync(flagStr(flags, "key", PUBLIC_KEY_PATH)!, "utf8")) as { publicKey: string };
  const r = verifyCertificateDetailed(cert, key.publicKey);
  console.log(`${r.ok ? "VALID" : "INVALID"}: ${r.reason}`);
  if (r.ok) {
    const b = cert.body;
    console.log(`rule ${b.rule.id} sha256 ${b.rule.sha256.slice(0, 16)} · verdict ${b.gate.verdict} · signed ${b.time} by key ${cert.keyId}`);
  }
  return r.ok ? 0 : 1;
}
