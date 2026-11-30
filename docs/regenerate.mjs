#!/usr/bin/env node
// One command that moves every number outside the engine onto the engine's current benchmark:
//
//   node docs/regenerate.mjs                 key moment, README, numbers ledger, deck numbers, deck capture and check
//   node docs/regenerate.mjs --no-capture    the same without the deck's slide capture (about four minutes)
//   node docs/regenerate.mjs --engine-src <dir>   run the key moment on another copy of the engine (passed to fill_numbers)
//
// Run it after `cd engine && npm run bench`. Steps, in order; the first failure stops the run with its exit code:
//   1. copy engine/out/bench.json to docs/history/bench-engine-<version>.json, so the version table keeps this
//      version's column when the next one lands
//   2. node docs/fill_numbers.mjs --key-run   re-runs the key moment in a throwaway copy, then fills README.md,
//      docs/numbers.json and docs/numbers.md (it stops on any missing source, broken invariant or stale sentence)
//   3. node deck/verify.mjs, or node deck/numbers.mjs with --no-capture
//   4. node docs/fill_numbers.mjs --check
// Nothing here touches the network, git or engine/out.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const args = process.argv.slice(2);
const pass = [];
for (const f of ["engine-src", "tmp"]) {
  const i = args.indexOf(`--${f}`);
  if (i >= 0) pass.push(`--${f}`, args[i + 1]);
}

const bench = JSON.parse(fs.readFileSync(path.join(ROOT, "engine/out/bench.json"), "utf8"));
const version = String(bench.summary?.engine ?? "").replace(/^mithridate-engine /, "");
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error(`regenerate: engine/out/bench.json names no engine version (${bench.summary?.engine}).`);
  process.exit(1);
}
const snap = `docs/history/bench-engine-${version}.json`;
fs.copyFileSync(path.join(ROOT, "engine/out/bench.json"), path.join(ROOT, snap));
console.log(`regenerate: engine ${version}, bench generated ${bench.summary.generatedAt}; snapshot ${snap}`);

const steps = [
  ["docs/fill_numbers.mjs", "--key-run", ...pass],
  args.includes("--no-capture") ? ["deck/numbers.mjs"] : ["deck/verify.mjs"],
  ["docs/fill_numbers.mjs", "--check"],
];
for (const s of steps) {
  console.log(`\nregenerate: node ${s.join(" ")}`);
  const r = spawnSync(process.execPath, s, { cwd: ROOT, stdio: "inherit" });
  if (r.status !== 0) {
    console.error(`\nregenerate: node ${s[0]} failed (exit ${r.status}); the steps after it did not run.`);
    process.exit(r.status ?? 1);
  }
}
console.log("\nregenerate: done. To test the judges' copy: node export/export.mjs && node export/coldstart.mjs --proof");
