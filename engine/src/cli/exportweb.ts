// export-web: bundle the existing ruleset as one JSON file for the browser worker
// (engine/out/web/sigmahq.rules.json: [{path, text}]), with its sha256 and gzip size.
import { mkdirSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { join } from "node:path";
import { loadRuleset } from "../sigma/ruleset.ts";
import { DEFAULT_RULES, OUT_DIR } from "./corpus.ts";
import { flagStr, readRuleFiles } from "./io.ts";
import { sha256Hex } from "../util/hash.ts";

export function runExportWeb(flags: Record<string, string | true>): number {
  const rulesPath = flagStr(flags, "rules", DEFAULT_RULES)!;
  const files = readRuleFiles(rulesPath).filter((f) => f.path.endsWith(".yml"));
  const rs = loadRuleset(files);
  const text = JSON.stringify(files);
  const dir = join(OUT_DIR, "web");
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, "sigmahq.rules.json"), text);
  const meta = { files: files.length, compiled: rs.rules.length, refused: rs.issues.length, rulesetSha256: rs.sha256, bytes: text.length, gzipBytes: gzipSync(text).length, sha256: sha256Hex(text), licence: "DRL 1.1 (SigmaHQ); attribution in data/rules/sigmahq/ATTRIBUTION.md" };
  writeFileSync(join(dir, "sigmahq.rules.meta.json"), JSON.stringify(meta, null, 2) + "\n");
  console.error(`export-web: ${files.length} rules, ${meta.bytes} bytes, ${meta.gzipBytes} bytes gzipped -> ${join(dir, "sigmahq.rules.json")}`);
  return 0;
}
