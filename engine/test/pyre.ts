// Runs Python's re.search (the parity reference) on regex jobs for differential tests. Uses the
// harness's uv project (Python 3.12, the version the pyunicode.ts tables were generated from).
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";

const HARNESS = join(import.meta.dirname, "..", "..", "harness");
const SCRIPT = join(import.meta.dirname, "pyre_search.py");

export const havePython = (() => {
  if (!existsSync(join(HARNESS, "pyproject.toml"))) return false;
  const r = spawnSync("uv", ["run", "--project", HARNESS, "python", "-c", "print(1)"], { encoding: "utf8" });
  return r.status === 0 && r.stdout.trim() === "1";
})();

export type PyResult = { error: string } | { hits: boolean[] };

export function pythonSearch(jobs: { source: string; flags: string; texts: string[] }[]): PyResult[] {
  const r = spawnSync("uv", ["run", "--project", HARNESS, "python", "-I", SCRIPT], { input: JSON.stringify(jobs), encoding: "utf8", maxBuffer: 1 << 30 });
  if (r.status !== 0) throw new Error(`python reference failed: ${r.stderr}`);
  return JSON.parse(r.stdout) as PyResult[];
}
