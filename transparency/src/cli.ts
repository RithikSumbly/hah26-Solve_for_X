// Tiny verifier CLI (Node only; the verifier itself is src/verify.ts and runs in a browser).
//   node src/cli.ts verify <package.json> --log-key <vkey> --attest-key <hex> [--cert-key <hex>]
//        [--witness-key <vkey>]... [--quorum N] [--origin <origin>]
//   node src/cli.ts consistency <older.note> <newer.note> <proof.json> --log-key <vkey>
// Exit status 0 when every check passes, 1 when any fails, 2 on bad usage. Keys come from flags only.
import { readFileSync } from "node:fs";
import { parseArgs } from "node:util";
import { verifyCheckpointConsistency, verifyProofPackage, type ProofPackage, type VerifyReport } from "./verify.ts";

function print(r: VerifyReport): number {
  for (const c of r.checks) console.log(`${c.ok ? "PASS" : "FAIL"}  ${c.name}: ${c.detail}`);
  console.log(r.ok ? "\nVERIFIED" : "\nNOT VERIFIED");
  return r.ok ? 0 : 1;
}

export function main(argv: string[]): number {
  const [cmd, ...rest] = argv;
  const { values, positionals } = parseArgs({
    args: rest, allowPositionals: true,
    options: {
      "log-key": { type: "string" }, "attest-key": { type: "string" }, "cert-key": { type: "string" },
      "witness-key": { type: "string", multiple: true }, quorum: { type: "string" }, origin: { type: "string" },
    },
  });
  try {
    if (cmd === "verify" && positionals.length === 1 && values["log-key"] && values["attest-key"]) {
      const pkg = JSON.parse(readFileSync(positionals[0]!, "utf8")) as ProofPackage;
      return print(verifyProofPackage(pkg, {
        log: values["log-key"], attestation: values["attest-key"],
        ...(values["cert-key"] ? { certificate: values["cert-key"] } : {}),
        ...(values["witness-key"] ? { witnesses: values["witness-key"] } : {}),
        ...(values.quorum ? { witnessQuorum: Number(values.quorum) } : {}),
        ...(values.origin ? { origin: values.origin } : {}),
      }));
    }
    if (cmd === "consistency" && positionals.length === 3 && values["log-key"]) {
      const [a, b, p] = positionals as [string, string, string];
      return print(verifyCheckpointConsistency(readFileSync(a, "utf8"), readFileSync(b, "utf8"), JSON.parse(readFileSync(p, "utf8")), values["log-key"]));
    }
  } catch (e) {
    console.error(`error: ${(e as Error).message}`);
    return 1;
  }
  console.error("usage: verify <package.json> --log-key <vkey> --attest-key <hex> [--cert-key <hex>] [--witness-key <vkey>]... [--quorum N] [--origin O]\n       consistency <older.note> <newer.note> <proof.json> --log-key <vkey>");
  return 2;
}

if (import.meta.url === `file://${process.argv[1]}` || process.argv[1]?.endsWith("/cli.ts")) process.exitCode = main(process.argv.slice(2));
