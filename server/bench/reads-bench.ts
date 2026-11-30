/**
 * Read latency of the ledger, events and coverage routes on a large database (security pass 7, F8).
 *   node --disable-warning=ExperimentalWarning bench/reads-bench.ts
 * Events are the lab corpus (data/corpus/*.jsonl) repeated to 60,000 rows; the ledger is 200,000 generated rows; coverage runs with
 * 3,000 stored rules and the real SigmaHQ directory. Medians of 5 calls after a warm-up call, milliseconds, one process, one machine.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { makeFeatureApp } from "../test/features-helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const t = await makeFeatureApp(["coverage"], { rulesDir: path.join(ROOT, "data", "rules") });
const db = t.db;
const lines: string[] = [];
for (const f of ["benign.train.jsonl", "benign.holdout.jsonl", "unknown.background.jsonl"]) lines.push(...fs.readFileSync(path.join(ROOT, "data", "corpus", f), "utf8").split("\n").filter(Boolean));
const ins = db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition) VALUES (?,?,?,?,?,?)");
db.exec("BEGIN");
for (let i = 0; i < 60_000; i++) ins.run(`b${i}`, new Date(Date.now() - (60_000 - i) * 1000).toISOString(), "k", "s", lines[i % lines.length]!, "self");
db.exec("COMMIT");
db.exec(`WITH RECURSIVE c(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM c WHERE n<200000)
  INSERT INTO ledger(json) SELECT json_object('seq', n + 100000, 'kind', 'bulk.k' || (n % 50), 'time', '2026-11-30T00:00:00.000Z', 'data', json_object('actor', 'a' || (n % 20), 'target', 't' || n)) FROM c`);
const rule = (i: number) => `title: Bench ${i}\nlogsource: { category: process_creation, product: windows }\ntags:\n  - attack.t1059.001\ndetection:\n  selection:\n    Image|endswith: '\\b${i}.exe'\n  condition: selection\n`;
const insR = db.prepare("INSERT INTO rules (id, response_id, yaml, title, ring, certificate_id, created_at, yaml_sha256, integrity) VALUES (?,?,?,?,?,?,?,?,?)");
db.exec("BEGIN");
for (let i = 0; i < 3000; i++) insR.run(`mth-bench${i}`, "bench", rule(i), "t", "shadow", "c", new Date().toISOString(), "x", "ok");
db.exec("COMMIT");

const get = (url: string) => t.app.inject({ method: "GET", url, headers: t.h("viewer") });
async function med(label: string, url: string) {
  await get(url);
  const xs: number[] = [];
  for (let i = 0; i < 5; i++) { const a = performance.now(); const r = await get(url); xs.push(performance.now() - a); if (r.statusCode >= 500) throw new Error(`${label}: ${r.statusCode}`); }
  xs.sort((a, b) => a - b);
  console.log(`${label.padEnd(58)} ${xs[2]!.toFixed(1).padStart(8)} ms  (status ${(await get(url)).statusCode})`);
}
await med("ledger kind+actor (200k rows)", "/v1/ledger?kind=bulk.k7&actor=a7&limit=50");
await med("ledger kind only, 4,000 matches", "/v1/ledger?kind=bulk.k7&limit=50");
await med("ledger target exact", "/v1/ledger?target=t77777&limit=50");
await med("ledger since", "/v1/ledger?since=2026-11-30T00:00:00Z&kind=bulk.k9&limit=50");
await med("events text filter (60k rows, nothing matches)", "/v1/events?text=zzznotthere");
await med("events host filter (60k rows)", "/v1/events?host=nothere");
await med("coverage (3,000 rules + SigmaHQ)", "/v1/coverage");
await t.app.close();
