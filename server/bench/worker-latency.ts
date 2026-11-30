/**
 * Latency of the worker pools: start-up (engine load, baseline fit) and a full ingest -> response round,
 * on the real engine and on the fixture engine. Run: node --disable-warning=ExperimentalWarning bench/worker-latency.ts
 * Prints only timings.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defaultEngineEntry } from "../src/engine-adapter.ts";
import { makeApp, FIXTURE_NOVEL_EVENT, nd } from "../test/helpers.ts";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const CORPUS = path.join(ROOT, "data", "corpus");
const RULES = path.join(ROOT, "data", "rules", "sigmahq");
const ATTACK = path.join(CORPUS, "attacks", "T1197__bitsadmin.jsonl");
const med = (a: number[]) => [...a].sort((x, y) => x - y)[Math.floor(a.length / 2)]!;

async function fixtureRun(): Promise<{ start: number; round: number }> {
  const t0 = performance.now();
  const t = await makeApp({ maxConcurrentResponses: 1 });
  await t.app.ready();
  const start = performance.now() - t0;
  const rounds: number[] = [];
  for (let i = 0; i < 10; i++) {
    const t1 = performance.now();
    await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: nd({ ...FIXTURE_NOVEL_EVENT, CommandLine: `cmd.exe /c FIXTURE_NOVEL run${i}`, id: `e${i}` }) });
    await t.svc.idle(30_000);
    rounds.push(performance.now() - t1);
  }
  await t.app.close();
  return { start, round: med(rounds) };
}

async function realRun(): Promise<{ start: number; round: number }> {
  const t0 = performance.now();
  const t = await makeApp({ canaryHosts: ["win-dc-877"], eventBudgetMs: 3000, analysisSpare: true }, { engineEntry: defaultEngineEntry(), source: { kind: "files", corpusDir: CORPUS, rulesDir: RULES } });
  await t.app.ready();
  const start = performance.now() - t0;
  const t1 = performance.now();
  await t.app.inject({ method: "POST", url: "/v1/events", headers: { ...t.h("sensor"), "content-type": "application/x-ndjson" }, payload: fs.readFileSync(ATTACK, "utf8") });
  await t.svc.idle(120_000);
  const round = performance.now() - t1;
  await t.app.close();
  return { start, round };
}

const out: Record<string, number[]> = { fixtureStart: [], fixtureRound: [], realStart: [], realRound: [] };
for (let i = 0; i < 3; i++) {
  const f = await fixtureRun();
  out.fixtureStart!.push(f.start); out.fixtureRound!.push(f.round);
  if (fs.existsSync(ATTACK)) { const r = await realRun(); out.realStart!.push(r.start); out.realRound!.push(r.round); }
}
for (const [k, v] of Object.entries(out)) console.log(k.padEnd(14), "median ms", Math.round(med(v)), "runs", v.map((x) => Math.round(x)).join(" "));
process.exit(0);
