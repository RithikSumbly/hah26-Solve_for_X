#!/usr/bin/env node
// Mithridate engine CLI. Run with Node 23.6+ (TypeScript type stripping): node src/cli/main.ts <command>
import { parseArgs } from "./io.ts";
import { runMatch } from "./match.ts";

const USAGE = `mithridate engine
  match   --rules <dir|file> --events <jsonl|dir> [--out <json>]
  respond --incident <jsonl> [--seed N] [--policy novel|reported] [--out <dir>] [--ledger <path>]
  bench   [--seed N] [--out <dir>] [--no-algebra]
  verify  <certificate.json> [--key <public.json>]   (exit 0 valid, 1 invalid, 3 unsigned)
  keygen  [--force]
  intel   --report <file.html|file.txt> [--out <dir>] [--url <url>] [--id <advisory id>] [--seed N] [--no-model]
  export-web [--rules <dir>]
  algebra --rule <file> [--against <dir|file>] [--seeds <jsonl>] [--json <out>] [--all] [--strict]
  algebra --rule <a> --with <b>
  algebra --bench [--bench-json <path>] [--out <dir>]
  algebra --map [--against <dir>] [--out <dir>]`;

async function main(): Promise<number> {
  const [cmd, ...rest] = process.argv.slice(2);
  const { _, flags } = parseArgs(rest);
  switch (cmd) {
    case "match":
      return runMatch(flags);
    case "respond":
      return (await import("./respond.ts")).runRespond(flags);
    case "bench":
      return (await import("./bench.ts")).runBench(flags);
    case "verify":
      return (await import("./verify.ts")).runVerify(_, flags);
    case "keygen":
      return (await import("./keygen.ts")).runKeygen(flags);
    case "intel":
      return (await import("./intel.ts")).runIntelCmd(flags);
    case "export-web":
      return (await import("./exportweb.ts")).runExportWeb(flags);
    case "algebra":
      return (await import("./algebra.ts")).runAlgebra(flags);
    default:
      console.error(USAGE);
      return cmd ? 2 : 0;
  }
}

main().then(
  (code) => process.exit(code),
  (e) => {
    console.error(e instanceof Error ? e.stack ?? e.message : String(e));
    process.exit(1);
  },
);
