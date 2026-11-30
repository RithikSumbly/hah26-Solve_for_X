/**
 * Retrohunt timing benchmark: npm run bench:retrohunt -- [--sizes 100000,1000000] [--rules 30] [--dir <scratch dir>]
 *
 * THE HISTORY HERE IS REPLICATED. The real corpus (data/corpus: benign train and holdout, background,
 * every attack file: ~14,000 events) is repeated to reach N events, each copy given a new id. Event text
 * is the real text, unchanged, so literal frequencies are the corpus's own, repeated. This measures
 * throughput only. Hit counts here are an artefact of replication and must never be quoted as a
 * detection number.
 *
 * For each size it builds an events table and the FTS5 trigram index the way the service does, then runs
 * a deterministic sample of the SigmaHQ rules (every k-th rule that the engine compiles) twice: with the
 * prefilter and with the prefilter forced off (every stored event run through the engine). The two hit
 * sets must be identical (compared as sorted seq lists); the benchmark stops if they are not.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { openDb } from "../src/db.ts";
import { loadEngine } from "../src/engine-adapter.ts";
import { EventIndex, necessaryCondition, scanHistory } from "../src/retrohunt.ts";
import { ROOT, loadCorpus, loadRuleTexts } from "../test/helpers-corpus.ts";

const arg = (n: string, d: string) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 ? process.argv[i + 1]! : d; };
const sizes = arg("sizes", "100000,1000000").split(",").map(Number);
const nRulesBySize = arg("rules", "30").split(",").map(Number);
const nRules = Math.max(...nRulesBySize);
const dir = fs.mkdtempSync(path.join(arg("dir", os.tmpdir()), "retrohunt-bench-"));

const { engine } = await loadEngine();
if (!engine) throw new Error("engine not loaded");
const corpus = loadCorpus();
const rules = loadRuleTexts();
const sample: { path: string; parsed: unknown; test: (e: never) => boolean }[] = [];
const step = Math.max(1, Math.floor(rules.length / nRules));
for (let i = 0; i < rules.length && sample.length < nRules; i += step) {
  try {
    const parsed = engine.parseSigma(rules[i]!.text);
    sample.push({ path: rules[i]!.path, parsed, test: engine.compile(parsed) as never });
  } catch { /* not compiled by the engine: skipped */ }
}
const pct = (xs: number[], p: number) => { const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]!; };
const lines: string[] = [];
const out = (s: string) => { console.log(s); lines.push(s); };

out(`# Retrohunt benchmark (replicated history)\n`);
out(`Run ${new Date().toISOString()} on ${os.platform()} ${os.arch()}, ${os.cpus()[0]?.model ?? "cpu"}, Node ${process.version}, SQLite ${(openDb(":memory:").prepare("select sqlite_version() v").get() as { v: string }).v}.`);
out(`**The history is replicated**: ${corpus.length} real corpus events repeated to reach each size, every copy with a new id. Throughput only. Hit counts are an artefact of replication and are not detection numbers.`);
out(`Rules: a deterministic sample of the ${rules.length} SigmaHQ rules (every ${step}th; the first k of them for the larger sizes), each run with the prefilter and again with it forced off; hit sets compared (must be identical). The machine was shared with other work, so timings carry noise.\n`);

for (const [si, N] of sizes.entries()) {
  const k = nRulesBySize[Math.min(si, nRulesBySize.length - 1)]!;
  const file = path.join(dir, `h${N}.db`);
  const db = openDb(file);
  db.exec("PRAGMA synchronous = OFF");
  const idx = new EventIndex(db);
  const ins = db.prepare("INSERT INTO events (id, received_at, key_id, signature, json, disposition, novelty, known_by, injection, response_id, findings, source, bytes, priority) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)");
  const t0 = performance.now();
  const base = Date.parse("2026-01-01T00:00:00Z");
  let through = 0;
  for (let start = 0; start < N; start += 50_000) {
    db.exec("BEGIN");
    for (let i = start; i < Math.min(N, start + 50_000); i++) {
      const c = corpus[i % corpus.length]!;
      const e = { ...c.e, id: `rep-${i}` };
      const json = JSON.stringify(e);
      through = Number(ins.run(e.id, new Date(base + i * 100).toISOString(), "k_bench", `s${i % 9973}`, json, c.disposition, null, "[]", "[]", null, "[]", "bench", json.length, 1).lastInsertRowid);
      idx.add(through, e);
    }
    db.exec("COMMIT");
  }
  const buildMs = performance.now() - t0;
  db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
  const bytes = fs.statSync(file).size;
  const ftsBytes = (() => { try { return (db.prepare("SELECT SUM(pgsize) b FROM dbstat WHERE name LIKE 'events_fts%'").get() as { b: number } | undefined)?.b ?? null; } catch { return null; } })();
  out(`## ${N.toLocaleString("en")} events (replicated)\n`);
  out(`Store and index build: ${(buildMs / 1000).toFixed(1)} s (${Math.round(N / (buildMs / 1000)).toLocaleString("en")} events/s including the FTS5 trigram index). Database ${(bytes / 1e6).toFixed(0)} MB${ftsBytes ? `, of which the trigram index ${(ftsBytes / 1e6).toFixed(0)} MB` : ""}.\n`);
  const rows: { path: string; mode: string; cand: number; hits: number; ms: number; fullMs: number; same: boolean }[] = [];
  for (const r of sample.slice(0, k)) {
    const need = necessaryCondition(r.parsed);
    const a = await scanHistory({ db, test: r.test, need, throughSeq: through, indexedThrough: idx.indexedThrough(), collect: true });
    const b = await scanHistory({ db, test: r.test, need: null, throughSeq: through, indexedThrough: idx.indexedThrough(), collect: true });
    const same = a.hits === b.hits && JSON.stringify(a.hit_seqs) === JSON.stringify(b.hit_seqs);
    if (!same) throw new Error(`Retrohunt differs from the full scan for ${r.path} at ${N} events: ${a.hits} vs ${b.hits}`);
    console.log(`  ${N} ${r.path} ${a.prefilter.mode} ${a.candidates} candidates ${a.hits} hits ${a.duration_ms.toFixed(0)} ms vs ${b.duration_ms.toFixed(0)} ms`);
    rows.push({ path: r.path, mode: a.prefilter.mode, cand: a.candidates, hits: a.hits, ms: a.duration_ms, fullMs: b.duration_ms, same });
  }
  const pre = rows.filter((r) => r.mode === "fts");
  const full = rows.filter((r) => r.mode === "full");
  const fmt = (n: number) => (n >= 100 ? n.toFixed(0) : n.toFixed(1));
  out(`| Measure | Value |`);
  out(`|---|---|`);
  out(`| Rules run (prefiltered / full scan) | ${rows.length} (${pre.length} / ${full.length}) |`);
  out(`| Hit sets identical to a full engine scan | ${rows.every((r) => r.same) ? "yes, all " + rows.length : "NO"} |`);
  out(`| Prefiltered rules: median / p95 / max ms | ${fmt(pct(pre.map((r) => r.ms), 0.5))} / ${fmt(pct(pre.map((r) => r.ms), 0.95))} / ${fmt(Math.max(...pre.map((r) => r.ms)))} |`);
  out(`| Prefiltered rules: share of history confirmed (median / p95) | ${(100 * pct(pre.map((r) => r.cand / N), 0.5)).toFixed(2)}% / ${(100 * pct(pre.map((r) => r.cand / N), 0.95)).toFixed(2)}% |`);
  out(`| Prefiltered rules: effective throughput, history events covered per second (median) | ${Math.round(pct(pre.map((r) => N / (r.ms / 1000)), 0.5)).toLocaleString("en")} |`);
  if (full.length) out(`| Full-scan rules: median / max ms | ${fmt(pct(full.map((r) => r.ms), 0.5))} / ${fmt(Math.max(...full.map((r) => r.ms)))} |`);
  out(`| Engine confirmation throughput with the prefilter off (every stored event through the compiled rule), events per second, median | ${Math.round(pct(rows.map((r) => N / (r.fullMs / 1000)), 0.5)).toLocaleString("en")} |`);
  out(`| Same rules with the prefilter off: median / p95 ms | ${fmt(pct(rows.map((r) => r.fullMs), 0.5))} / ${fmt(pct(rows.map((r) => r.fullMs), 0.95))} |`);
  out(`| Speedup of the prefilter, median over prefiltered rules | ${pct(pre.map((r) => r.fullMs / r.ms), 0.5).toFixed(1)}x |`);
  out(`| Whole sample, prefilter on / off, seconds | ${(rows.reduce((a, r) => a + r.ms, 0) / 1000).toFixed(1)} / ${(rows.reduce((a, r) => a + r.fullMs, 0) / 1000).toFixed(1)} |`);
  out("");
  db.close();
  for (const f of fs.readdirSync(dir)) fs.rmSync(path.join(dir, f), { force: true });
}
fs.rmSync(dir, { recursive: true, force: true });
const dest = path.join(ROOT, "docs", "evidence", "retrohunt-bench.md");
fs.mkdirSync(path.dirname(dest), { recursive: true });
fs.writeFileSync(dest, lines.join("\n") + "\n");
console.log(`Wrote ${dest}`);
