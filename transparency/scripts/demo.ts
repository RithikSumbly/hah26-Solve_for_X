// Demo: build a log from the engine's real certificates, print a checkpoint and one inclusion proof
// that verifies, then show that changing one byte of any certificate breaks verification.
// Keys are generated in memory for this run; no secret key is printed or written.
import { mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { ed25519 } from "@noble/curves/ed25519.js";
import { bytesToHex, canonicalJson, TransparencyLog, Witness, buildProofPackage, publishRule, verifyCertificateSignature, verifyProofPackage, type CertificateLike } from "../src/index.ts";

const certDir = process.argv[2] ?? fileURLToPath(new URL("../../engine/out/certificates/", import.meta.url));
const files = readdirSync(certDir).filter((f) => f.endsWith(".json")).sort();
const raws = files.map((f) => readFileSync(join(certDir, f), "utf8"));
const certs = raws.map((r) => JSON.parse(r) as CertificateLike);
console.log(`certificates read from ${certDir}: ${files.length}\n`);

const logKey = ed25519.utils.randomSecretKey(), attKey = ed25519.utils.randomSecretKey(), witKey = ed25519.utils.randomSecretKey();
const log = new TransparencyLog({ origin: "mithridate.example/log/demo", secretKey: logKey });
const witness = new Witness({ name: "mithridate.example/witness-1", secretKey: witKey, logs: [{ origin: log.origin, vkey: log.vkey }] });
const published = certs.map((c) => publishRule(log, c, { secretKey: attKey, approvals: [{ role: "approver", by: "demo-approver", action: "release to shadow", time: new Date().toISOString() }] }));
const note = witness.cosign({ checkpoint: log.signedCheckpoint(), oldSize: 0, proof: [] }).note;

console.log("== checkpoint (C2SP signed note: log signature, then witness cosignature) ==");
process.stdout.write(note + "\n");
console.log("log verifier key:    ", log.vkey);
console.log("witness verifier key:", witness.vkey);
console.log("attestation key:     ", bytesToHex(ed25519.getPublicKey(attKey)), "\n");

const keys = { log: log.vkey, witnesses: [witness.vkey], witnessQuorum: 1, attestation: bytesToHex(ed25519.getPublicKey(attKey)), origin: log.origin };
const i = 0;
const pkg = buildProofPackage(log, published[i]!.bundle, published[i]!.index, note, log.size);
console.log(`== inclusion proof for rule ${certs[i]!.body.rule.id} (leaf ${pkg.inclusion.index} of ${pkg.inclusion.size}) ==`);
console.log(JSON.stringify(pkg.inclusion, null, 2));
const report = verifyProofPackage(pkg, { ...keys, certificate: certs[i]!.publicKey });
console.log("\n== browser verifier (library call) ==");
for (const c of report.checks) console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.name}: ${c.detail}`);
console.log(report.ok ? "VERIFIED\n" : "NOT VERIFIED\n");

// The same through the CLI, from files, as a third party would run it.
const dir = mkdtempSync(join(tmpdir(), "mithridate-demo-"));
try {
  writeFileSync(join(dir, "package.json"), JSON.stringify(pkg));
  const cli = spawnSync("node", [fileURLToPath(new URL("../src/cli.ts", import.meta.url)), "verify", join(dir, "package.json"),
    "--log-key", keys.log, "--witness-key", witness.vkey, "--quorum", "1", "--attest-key", keys.attestation, "--cert-key", certs[i]!.publicKey, "--origin", log.origin], { encoding: "utf8" });
  console.log(`== CLI: node src/cli.ts verify package.json ... (exit ${cli.status}) ==\n${cli.stdout}`);
} finally { rmSync(dir, { recursive: true, force: true }); }

// Tamper: flip one byte (a character) of each certificate's file content, one position at a time.
console.log("== tamper test: change one byte of each certificate, re-run verification ==");
const flip = (s: string, at: number): string => s.slice(0, at) + (s[at] === "a" ? "b" : "a") + s.slice(at + 1);
for (let k = 0; k < certs.length; k++) {
  const raw = raws[k]!;
  const canonOriginal = canonicalJson(certs[k]);
  let tried = 0, semantic = 0, rejected = 0, unparseable = 0, whitespaceOnly = 0;
  const step = Math.max(1, Math.floor(raw.length / 400));
  for (let at = 0; at < raw.length; at += step) {
    if (/\s/.test(raw[at]!)) { whitespaceOnly++; continue; }
    tried++;
    const mutated = flip(raw, at);
    let c: CertificateLike;
    try { c = JSON.parse(mutated) as CertificateLike; } catch { unparseable++; continue; }
    if (canonicalJson(c) === canonOriginal) { whitespaceOnly++; continue; }
    semantic++;
    // The bundle was attested over the genuine certificate; the verifier is handed the mutated one.
    const certOk = verifyCertificateSignature(c, certs[k]!.publicKey).ok;
    const pkgOk = verifyProofPackage(buildProofPackage(log, published[k]!.bundle, published[k]!.index, note, log.size), { ...keys, certificate: certs[k]!.publicKey }, c).ok;
    if (!certOk && !pkgOk) rejected++;
  }
  console.log(`certificate ${files[k]}: ${tried} one-byte edits tried; ${unparseable} no longer parse (rejected), ${semantic} parse with changed content; verification rejected ${rejected} of ${semantic}`);
  if (rejected !== semantic) { console.error("TAMPER ESCAPED VERIFICATION"); process.exitCode = 1; }
}

// Tamper with the attestation bundle: it is a leaf, so the log catches it even before the signature does.
const b = structuredClone(pkg);
b.bundle.envelope.payload = flip(b.bundle.envelope.payload, 40);
const rb = verifyProofPackage(b, { ...keys, certificate: certs[0]!.publicKey });
console.log(`\nbundle payload with one character changed: ${rb.ok ? "ACCEPTED (bad)" : "rejected"} (${rb.checks.filter((c) => !c.ok).map((c) => c.name + ": " + c.detail).join("; ")})`);
if (rb.ok) process.exitCode = 1;
