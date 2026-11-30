/**
 * Crash proof: starts the REAL server (src/main.ts, the real engine, the real baseline and the real
 * 1,193-rule SigmaHQ ruleset), replays real attack and benign files from data/corpus, and kills it with
 * SIGKILL at 100 random points: during ingest, mid-response, mid-promotion, mid-retrohunt and mid-ledger
 * append. After every kill it restarts the server on the same database and checks the invariants; at
 * the end it drains the queue and proves:
 *
 *   no lost events        every event of every acknowledged batch is stored, and the stored events
 *                         equal the input, once each (batches carry an Idempotency-Key and are sent again
 *                         after a kill until acknowledged)
 *   no duplicate rules or responses, and no duplicate ledger entries
 *   ledger chain intact   GET /v1/ledger/verify is ok after every restart and the signed head is accepted
 *                         (the service is ready, not held)
 *   every queued response completed (none queued, running or failed), and every retrohunt job complete
 *   promotion is atomic   a rule's ring, its history and its ledger entries agree after every kill
 *
 * Run:  npm run crash-proof -- [--kills 100] [--seed 20261130] [--dir <scratch>] [--out ../docs/evidence/crash-proof.md]
 * Exit code 0 only when every invariant holds. Keys and the signing seed are never printed.
 */
import { spawn, type ChildProcess } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";
import { createKey } from "../../src/auth.ts";
import { openDb } from "../../src/db.ts";
import { createSigningSeed } from "../../src/signing.ts";

const SERVER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const ROOT = path.resolve(SERVER, "..");
const CORPUS = path.join(ROOT, "data", "corpus");
const arg = (n: string, d: string) => { const i = process.argv.indexOf(`--${n}`); return i >= 0 ? process.argv[i + 1]! : d; };
const KILLS = Number(arg("kills", "100"));
const SEED = Number(arg("seed", "20261130"));
const OUT = path.resolve(process.cwd(), arg("out", path.join(ROOT, "docs", "evidence", "crash-proof.md")));
const WORK = fs.mkdtempSync(path.join(arg("dir", os.tmpdir()), "crash-proof-"));

// ---- small utilities -------------------------------------------------------------------------------------------

function rng(seed: number) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(SEED);
const between = (lo: number, hi: number) => Math.floor(lo + rand() * (hi - lo + 1));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const sha = (s: string) => createHash("sha256").update(s).digest("hex");
const log = (s: string) => console.log(`[${new Date().toISOString().slice(11, 19)}] ${s}`);

function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const p = (s.address() as net.AddressInfo).port;
      s.close(() => resolve(p));
    });
    s.on("error", reject);
  });
}

// ---- inputs: real files ------------------------------------------------------------------------------------------

const readLines = (f: string) => fs.readFileSync(f, "utf8").split("\n").filter((l) => l.trim());
const attackFiles = fs.readdirSync(path.join(CORPUS, "attacks")).filter((f) => f.endsWith(".jsonl")).sort();
const benign = readLines(path.join(CORPUS, "benign.train.jsonl"));
let benignAt = 0;
const nextBenign = (n: number) => { const out: string[] = []; for (let i = 0; i < n; i++) out.push(benign[(benignAt++) % benign.length]!); return out; };
/** What an input line is stored as, for the content comparison: the fields the service keeps verbatim. */
const contentKey = (line: string) => { const e = JSON.parse(line) as Record<string, unknown>; return sha(JSON.stringify([e.UtcTime, e.Computer, e.Image, e.CommandLine])); };

interface Batch { key: string; lines: string[]; kind: string; acked: boolean; ids: string[]; responseIds: string[] }
const batches: Batch[] = [];
let batchNo = 0;
function makeBatch(kind: string, lines: string[]): Batch {
  const b: Batch = { key: `crash-${SEED}-${++batchNo}`, lines, kind, acked: false, ids: [], responseIds: [] };
  batches.push(b);
  return b;
}

// ---- the server process ------------------------------------------------------------------------------------------

const dbPath = path.join(WORK, "state", "mithridate.db");
const keyDir = path.join(WORK, "keys");
const signingKeyFile = path.join(keyDir, "signing.key");
fs.mkdirSync(path.dirname(dbPath), { recursive: true, mode: 0o700 });
createSigningSeed(signingKeyFile);
const tokens: Record<string, string> = {};
{
  const db = openDb(dbPath);
  tokens.sensor = createKey(db, "sensor", "crash-sensor").token;
  tokens.analyst = createKey(db, "analyst", "crash-analyst@example.org", { person: "crash-analyst" }).token;
  db.close();
}
const PORT = await freePort();
const BASE = `http://127.0.0.1:${PORT}`;
let child: ChildProcess | null = null;
let boots = 0;
const serverLog = fs.openSync(path.join(WORK, "server.log"), "a");

function env(): NodeJS.ProcessEnv {
  return {
    ...process.env, NODE_ENV: "test", MITHRIDATE_HOST: "127.0.0.1", MITHRIDATE_PORT: String(PORT), MITHRIDATE_DB: dbPath, MITHRIDATE_SIGNING_KEY_FILE: signingKeyFile,
    MITHRIDATE_LOG_LEVEL: "warn", MITHRIDATE_RATE_LIMIT: "0", MITHRIDATE_PUBLIC_RATE_LIMIT: "0", MITHRIDATE_EVENTS_PER_MINUTE: "0", MITHRIDATE_BYTES_PER_MINUTE: "0",
    MITHRIDATE_ANALYSIS_MS_PER_MINUTE: "0", MITHRIDATE_MAX_INFLIGHT_PER_KEY: "0", MITHRIDATE_MAX_PENDING_EVENTS_PER_KEY: "0",
    MITHRIDATE_SHADOW_MIN_EVENTS: "0", MITHRIDATE_SHADOW_MAX_HITS: "1000000", MITHRIDATE_CANARY_DWELL_S: "0", MITHRIDATE_CANARY_PERCENT: "10",
    MITHRIDATE_RETENTION_DAYS: "0", MITHRIDATE_REQUIRE_SIGNING_KEY: "1", MITHRIDATE_CHECKPOINT_EVERY: "50", MITHRIDATE_LEDGER_VERIFY_S: "0",
  };
}

async function boot(): Promise<void> {
  child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "src/main.ts", "serve"], { cwd: SERVER, env: env(), stdio: ["ignore", serverLog, serverLog] });
  boots++;
  const t0 = Date.now();
  for (;;) {
    if (child.exitCode !== null) throw new Error(`The server exited at boot (code ${child.exitCode}). See ${path.join(WORK, "server.log")}.`);
    try {
      const r = await fetch(`${BASE}/readyz`, { signal: AbortSignal.timeout(1500) });
      if (r.status === 200) return;
    } catch { /* not listening yet */ }
    if (Date.now() - t0 > 120_000) throw new Error("The server was not ready within 120 s.");
    await sleep(150);
  }
}

async function kill(): Promise<void> {
  const c = child!;
  child = null;
  if (c.exitCode === null) {
    const done = new Promise<void>((r) => c.once("exit", () => r()));
    c.kill("SIGKILL");
    await done;
  }
}

interface Reply { status: number; json: Record<string, any> | null }
async function call(method: string, url: string, who: "sensor" | "analyst", body?: string | object, headers: Record<string, string> = {}, timeoutMs = 60_000): Promise<Reply> {
  const isNd = typeof body === "string";
  const r = await fetch(BASE + url, {
    method, signal: AbortSignal.timeout(timeoutMs),
    headers: { authorization: `Bearer ${tokens[who]}`, ...(body !== undefined ? { "content-type": isNd ? "application/x-ndjson" : "application/json" } : {}), ...headers },
    ...(body !== undefined ? { body: isNd ? body : JSON.stringify(body) } : {}),
  });
  let json: Record<string, any> | null = null;
  try { json = (await r.json()) as Record<string, any>; } catch { /* no body */ }
  return { status: r.status, json };
}

/** Sends a batch and records the acknowledgement. Throws when the connection fails (the server was killed). */
async function sendBatch(b: Batch): Promise<boolean> {
  const r = await call("POST", "/v1/events", "sensor", b.lines.join("\n"), { "idempotency-key": b.key });
  if (r.status === 202 && r.json) {
    b.acked = true;
    b.ids = (r.json.events as { id: string }[]).map((e) => e.id);
    b.responseIds = (r.json.response_ids as string[]) ?? [];
    return true;
  }
  if (r.status === 429 || r.status === 503) { await sleep(1000); return false; }
  throw new Error(`Unexpected ingest answer ${r.status}: ${JSON.stringify(r.json).slice(0, 300)}`);
}
async function settleBatches(): Promise<number> {
  let n = 0;
  for (const b of batches) {
    for (let tries = 0; !b.acked && tries < 20; tries++) { if (await sendBatch(b)) n++; }
    if (!b.acked) throw new Error(`Batch ${b.key} was not acknowledged after 20 tries.`);
  }
  return n;
}

async function idle(timeoutMs = 240_000): Promise<void> {
  const t0 = Date.now();
  for (;;) {
    const d = peek();
    const open = (d.prepare("SELECT COUNT(*) c FROM responses WHERE status IN ('queued','running')").get() as { c: number }).c
      + (d.prepare("SELECT COUNT(*) c FROM retrohunts WHERE status IN ('queued','running')").get() as { c: number }).c
      + (d.prepare("SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred'").get() as { c: number }).c;
    d.close();
    if (open === 0) return;
    if (Date.now() - t0 > timeoutMs) throw new Error(`The service did not drain in ${timeoutMs / 1000} s (${open} items open).`);
    await sleep(300);
  }
}

/** Read-only look at the database file (the server may be dead or alive). */
function peek(): DatabaseSync {
  const d = new DatabaseSync(dbPath);
  d.exec("PRAGMA busy_timeout = 5000; PRAGMA query_only = 1;");
  return d;
}

// ---- invariants ----------------------------------------------------------------------------------------------------

interface Check { name: string; ok: boolean; detail: string }
const violations: string[] = [];
const all = <T>(d: DatabaseSync, sql: string, ...a: (string | number)[]) => d.prepare(sql).all(...a) as unknown as T[];
const one = <T>(d: DatabaseSync, sql: string, ...a: (string | number)[]) => d.prepare(sql).get(...a) as unknown as T;

function checkDb(final: boolean, label: string): Check[] {
  const d = peek();
  const out: Check[] = [];
  const add = (name: string, ok: boolean, detail: string) => { out.push({ name, ok, detail }); if (!ok) violations.push(`${label}: ${name}: ${detail}`); };
  try {
    // events: every acknowledged id is stored, none twice
    const stored = new Set(all<{ id: string }>(d, "SELECT id FROM events").map((r) => r.id));
    const ackedIds = batches.filter((b) => b.acked).flatMap((b) => b.ids);
    const lost = ackedIds.filter((id) => !stored.has(id));
    add("no acknowledged event lost", lost.length === 0, `${ackedIds.length} acknowledged, ${lost.length} missing`);
    const dupIds = one<{ c: number }>(d, "SELECT COUNT(*) c FROM (SELECT id FROM events GROUP BY id HAVING COUNT(*) > 1)").c;
    add("no event stored twice", dupIds === 0, `${dupIds} ids stored more than once`);
    const ackedBatches = batches.filter((b) => b.acked);
    const dupKeys = one<{ c: number }>(d, "SELECT COUNT(*) c FROM (SELECT idem_key FROM idempotency GROUP BY idem_key HAVING COUNT(*) > 1)").c;
    add("one answer per Idempotency-Key", dupKeys === 0, `${dupKeys} keys with two stored answers`);
    if (final) {
      const expected = batches.reduce((n, b) => n + b.lines.length, 0);
      const total = one<{ c: number }>(d, "SELECT COUNT(*) c FROM events").c;
      add("stored events equal the input", total === expected && batches.every((b) => b.acked), `${total} stored, ${expected} sent in ${batches.length} batches, ${ackedBatches.length} acknowledged`);
      const want = batches.flatMap((b) => b.lines.map(contentKey)).sort();
      const have = all<{ json: string }>(d, "SELECT json FROM events").map((r) => { const e = JSON.parse(r.json) as Record<string, unknown>; return sha(JSON.stringify([e.UtcTime, e.Computer, e.Image, e.CommandLine])); }).sort();
      add("stored content equals the input content", want.length === have.length && want.every((x, i) => x === have[i]), `${have.length} stored events compared with ${want.length} input events by content hash`);
    }
    // rules and responses
    const dupRules = one<{ c: number }>(d, "SELECT COUNT(*) c FROM (SELECT yaml_sha256 FROM rules GROUP BY yaml_sha256 HAVING COUNT(*) > 1)").c;
    add("no duplicate rules", dupRules === 0, `${dupRules} rule texts stored twice; ${one<{ c: number }>(d, "SELECT COUNT(*) c FROM rules").c} rules`);
    const ledger = all<{ seq: number; json: string }>(d, "SELECT seq, json FROM ledger ORDER BY seq").map((r) => ({ seq: r.seq, e: JSON.parse(r.json) as { kind: string; data: Record<string, any> } }));
    const count = new Map<string, number>();
    const bump = (k: string) => count.set(k, (count.get(k) ?? 0) + 1);
    for (const { e } of ledger) {
      if (e.kind === "rule.created" || e.kind === "response.complete" || e.kind === "response.failed" || e.kind === "response.open") bump(`${e.kind}|${e.data.target}`);
      if (e.kind === "retrohunt.complete") bump(`retrohunt|${e.data.retrohunt_id}`);
    }
    const dupLedger = [...count.entries()].filter(([, n]) => n > 1);
    add("no duplicate ledger entries", dupLedger.length === 0, `${ledger.length} entries; ${dupLedger.length} (kind, target) pairs written twice${dupLedger.length ? ": " + dupLedger.slice(0, 3).map(([k]) => k).join(", ") : ""}`);
    const rulesNoCreated = all<{ id: string }>(d, "SELECT id FROM rules").filter((r) => !count.has(`rule.created|${r.id}`));
    add("every rule has exactly one rule.created entry", rulesNoCreated.length === 0, `${rulesNoCreated.length} rules without one`);
    // The service re-queues events its first response left uncovered exactly once (security pass 3, P3-6), so an
    // incident may legitimately have two responses; a third, or two responses with one id, is a duplicate made by a crash.
    const dupResponses = one<{ c: number }>(d, "SELECT COUNT(*) c FROM (SELECT event_ids FROM responses WHERE kind <> 'reported' GROUP BY event_ids, kind HAVING COUNT(*) > 2)").c;
    add("no duplicate responses for one incident (response.open written once per response too)", dupResponses === 0, `${dupResponses} incidents with more than the one by-design re-queue; ${one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses").c} responses`);
    // promotion atomicity: ring, history and ledger agree
    const bad: string[] = [];
    for (const r of all<{ id: string; ring: string; retired: number }>(d, "SELECT id, ring, retired FROM rules")) {
      const promotes = ledger.filter((x) => x.e.kind === "rule.promote" && x.e.data.target === r.id);
      const histPromotes = one<{ c: number }>(d, "SELECT COUNT(*) c FROM ring_history WHERE rule_id=? AND action='promote'", r.id).c;
      const rollbacks = one<{ c: number }>(d, "SELECT COUNT(*) c FROM ring_history WHERE rule_id=? AND action IN ('rollback','retire')", r.id).c;
      const ledRollbacks = ledger.filter((x) => (x.e.kind === "rule.rollback" || x.e.kind === "rule.retire") && x.e.data.target === r.id).length;
      const rank = { shadow: 0, canary: 1, enforce: 2 }[r.ring] ?? 0;
      if (promotes.length !== histPromotes) bad.push(`${r.id}: ${promotes.length} promote ledger entries vs ${histPromotes} history rows`);
      if (rollbacks !== ledRollbacks) bad.push(`${r.id}: ${ledRollbacks} rollback ledger entries vs ${rollbacks} history rows`);
      if (!r.retired && promotes.length - ledRollbacks !== rank) bad.push(`${r.id}: ring ${r.ring} but ${promotes.length} promotions and ${ledRollbacks} rollbacks`);
    }
    add("promotion is atomic: ring, history and ledger agree", bad.length === 0, bad.length ? bad.slice(0, 3).join("; ") : `${one<{ c: number }>(d, "SELECT COUNT(*) c FROM rules WHERE ring<>'shadow'").c} rules beyond shadow, all consistent`);
    // retrohunt: one ledger entry per completed job, none for others
    const done = all<{ id: number; ledger_seq: number | null }>(d, "SELECT id, ledger_seq FROM retrohunts WHERE status='complete'");
    const miss = done.filter((j) => !count.has(`retrohunt|${j.id}`));
    add("every completed retrohunt has its ledger entry", miss.length === 0, `${done.length} completed jobs, ${miss.length} without a ledger entry`);
    if (final) {
      const open = one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses WHERE status IN ('queued','running')").c;
      const failed = all<{ id: string; error: string }>(d, "SELECT id, error FROM responses WHERE status='failed'");
      const total = one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses").c;
      add("every queued response completed", open === 0 && failed.length === 0, `${total} responses: ${open} still open, ${failed.length} failed${failed.length ? " (" + failed.slice(0, 2).map((f) => (f.error ?? "").slice(0, 80)).join("; ") + ")" : ""}`);
      const rhOpen = one<{ c: number }>(d, "SELECT COUNT(*) c FROM retrohunts WHERE status IN ('queued','running','failed')").c;
      const noHunt = all<{ id: string }>(d, "SELECT r.id FROM rules r WHERE NOT EXISTS (SELECT 1 FROM retrohunts h WHERE h.rule_id=r.id AND h.status='complete')");
      add("every rule has a completed retrohunt, none open or failed", rhOpen === 0 && noHunt.length === 0, `${done.length} jobs complete, ${rhOpen} open or failed, ${noHunt.length} rules without a completed one`);
      const deferred = one<{ c: number }>(d, "SELECT COUNT(*) c FROM events WHERE disposition='novel_deferred'").c;
      add("no event left deferred", deferred === 0, `${deferred} deferred`);
    }
  } finally {
    d.close();
  }
  return out;
}

async function checkApi(label: string): Promise<Check[]> {
  const out: Check[] = [];
  const v = await call("GET", "/v1/ledger/verify", "analyst");
  const ok = v.status === 200 && v.json?.ok === true && v.json?.entries === v.json?.signed;
  out.push({ name: "ledger chain verifies, every entry signed", ok, detail: `${v.json?.entries} entries, ${v.json?.signed} signed${ok ? "" : `: ${JSON.stringify(v.json).slice(0, 200)}`}` });
  const rz = await fetch(`${BASE}/readyz`);
  out.push({ name: "signed ledger head accepted at boot (service ready)", ok: rz.status === 200, detail: `readyz ${rz.status}` });
  for (const c of out) if (!c.ok) violations.push(`${label}: ${c.name}: ${c.detail}`);
  return out;
}

// ---- the kills ------------------------------------------------------------------------------------------------------

type Category = "ingest" | "response" | "promotion" | "retrohunt" | "ledger";
const CATEGORIES: Category[] = ["ingest", "response", "promotion", "retrohunt", "ledger"];
interface Tally { kills: number; inflight: number; note: string[] }
const fresh = (): Tally => ({ kills: 0, inflight: 0, note: [] });
const tally: Record<Category, Tally> = { ingest: fresh(), response: fresh(), promotion: fresh(), retrohunt: fresh(), ledger: fresh() };
let restartsMs: number[] = [];
let killsDone = 0;
let attackNext = 0;

function rules(): { id: string; ring: string }[] {
  const d = peek();
  try { return all<{ id: string; ring: string }>(d, "SELECT id, ring FROM rules WHERE retired=0 ORDER BY id"); } finally { d.close(); }
}
const pick = <T>(xs: T[]): T => xs[Math.floor(rand() * xs.length)]!;

async function killAndRestart(cat: Category): Promise<void> {
  await kill();
  // what the kill found in flight, read from the dead server's database before recovery runs
  const d = peek();
  const rs = one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses WHERE status='running'").c;
  const rh = one<{ c: number }>(d, "SELECT COUNT(*) c FROM retrohunts WHERE status='running'").c;
  const unacked = batches.filter((b) => !b.acked).length;
  d.close();
  const flight = cat === "response" ? rs > 0 : cat === "retrohunt" ? rh > 0 : cat === "ingest" || cat === "ledger" ? unacked > 0 : false;
  tally[cat].kills++;
  if (flight) tally[cat].inflight++;
  killsDone++;
  const t0 = Date.now();
  await boot();
  restartsMs.push(Date.now() - t0);
  const settled = await settleBatches();
  const checks = [...checkDb(false, `kill ${killsDone} (${cat})`), ...(await checkApi(`kill ${killsDone} (${cat})`))];
  log(`kill ${killsDone}/${KILLS} ${cat.padEnd(9)} in-flight:${flight ? "yes" : "no "} (responses running ${rs}, retrohunts running ${rh}, unacked batches ${unacked}) restart ${Date.now() - t0} ms, resent ${settled}, ${checks.every((c) => c.ok) ? "invariants hold" : "VIOLATION"}`);
}

async function roundIngest(): Promise<void> {
  const b = makeBatch("benign", nextBenign(between(20, 120)));
  const p = sendBatch(b).catch(() => false);
  await sleep(between(3, 160));
  await killAndRestart("ingest");
  void p;
}

async function roundResponse(): Promise<void> {
  await idle(); // a response is interrupted at most once or twice, never to the service's give-up limit
  // A fresh attack file while there are any; afterwards an analyst reports stored attack events (a new response each time).
  let started = false;
  while (attackNext < attackFiles.length && !started) {
    const f = attackFiles[attackNext++]!;
    const b = makeBatch(`attack:${f}`, readLines(path.join(CORPUS, "attacks", f)).slice(0, 25));
    if (!(await sendBatch(b))) continue;
    started = b.responseIds.length > 0;
  }
  if (!started) {
    const src = batches.filter((b) => b.kind.startsWith("attack:") && b.acked);
    const ids = pick(src).ids.slice(0, 5);
    const r = await call("POST", "/v1/responses", "analyst", { event_ids: ids, reason: "Crash proof: analyst reports stored attack events." });
    if (r.status !== 202) throw new Error(`report answered ${r.status}: ${JSON.stringify(r.json).slice(0, 200)}`);
  }
  // wait until a response is actually running (up to 3 s), then kill after a random extra delay
  const t0 = Date.now();
  for (;;) {
    const d = peek();
    const running = one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses WHERE status='running'").c;
    d.close();
    if (running > 0 || Date.now() - t0 > 3000) break;
    await sleep(40);
  }
  await sleep(between(0, 1800));
  await killAndRestart("response");
}

async function roundPromotion(): Promise<void> {
  let rs = rules();
  let target = rs.find((r) => r.ring === "shadow");
  if (!target) {
    const c = rs.find((r) => r.ring === "canary");
    if (c) {
      const rb = await call("POST", `/v1/rules/${c.id}/rollback`, "analyst", { reason: "Crash proof: back to shadow for another promotion." });
      if (rb.status === 200) target = { id: c.id, ring: "shadow" };
    }
  }
  if (!target) { tally.promotion.note.push("no rule to promote"); return roundLedger(); }
  const p = call("POST", `/v1/rules/${target.id}/promote`, "analyst", { reason: "Crash proof promotion." }).catch(() => null);
  await sleep(between(0, 300));
  const before = rules().find((r) => r.id === target!.id)?.ring;
  await killAndRestart("promotion");
  const after = rules().find((r) => r.id === target!.id)?.ring;
  if (before === "shadow" && after === "canary") tally.promotion.inflight++;
  void p;
}

async function roundRetrohunt(): Promise<void> {
  const rs = rules();
  if (rs.length === 0) { tally.retrohunt.note.push("no rule yet"); return roundIngest(); }
  // up to 4 rules at once, so a job is more likely to be running when the kill lands
  const ps = [...rs].sort(() => rand() - 0.5).slice(0, 4).map((t) => call("POST", `/v1/rules/${t.id}/retrohunt`, "analyst", {}).catch(() => null));
  const p = Promise.allSettled(ps);
  await sleep(between(0, 90));
  await killAndRestart("retrohunt");
  void p;
}

async function roundLedger(): Promise<void> {
  const burst: Promise<boolean>[] = [];
  for (let i = 0; i < 8; i++) {
    const b = makeBatch("burst", nextBenign(between(1, 3)));
    burst.push(sendBatch(b).catch(() => false));
  }
  await sleep(between(8, 160));
  await killAndRestart("ledger");
  await Promise.allSettled(burst);
}

// ---- main -------------------------------------------------------------------------------------------------------------

const started = Date.now();
log(`work dir ${WORK}; port ${PORT}; seed ${SEED}; ${KILLS} kills; ${attackFiles.length} attack files, ${benign.length} benign events available`);
await boot();
// warm-up, no kills: a baseline of benign history and the first attack responses, so every kill lands on live state
{
  for (let i = 0; i < 5; i++) {
    const b0 = makeBatch("benign", nextBenign(300));
    while (!(await sendBatch(b0)));
  }
  // attack files until the gate has released at least 3 rules to shadow (most attack responses end in reject or known)
  while (attackNext < attackFiles.length && rules().length < 3) {
    const f = attackFiles[attackNext++]!;
    const b = makeBatch(`attack:${f}`, readLines(path.join(CORPUS, "attacks", f)).slice(0, 25));
    while (!(await sendBatch(b)));
    await idle();
  }
  await idle();
  const n = rules().length;
  log(`warm-up done: ${batches.reduce((a, b) => a + b.lines.length, 0)} events stored, ${n} rules`);
}
const order: Category[] = [];
while (order.length < KILLS) {
  const round = [...CATEGORIES];
  for (let i = round.length - 1; i > 0; i--) { const j = Math.floor(rand() * (i + 1)); [round[i], round[j]] = [round[j]!, round[i]!]; }
  order.push(...round);
}
order.length = KILLS;
let sinceDrain = 0;
for (const cat of order) {
  if (++sinceDrain >= 4) { await idle(); sinceDrain = 0; }
  switch (cat) {
    case "ingest": await roundIngest(); break;
    case "response": await roundResponse(); sinceDrain = 0; break;
    case "promotion": await roundPromotion(); break;
    case "retrohunt": await roundRetrohunt(); break;
    case "ledger": await roundLedger(); break;
  }
}
// the final proof: drain everything the kills left queued, then check all invariants once more
await settleBatches();
await idle();
const finalDb = checkDb(true, "final");
const finalApi = await checkApi("final");
const finalChecks = [...finalDb, ...finalApi];
const stats = (() => {
  const d = peek();
  try {
    return {
      events: one<{ c: number }>(d, "SELECT COUNT(*) c FROM events").c, responses: one<{ c: number }>(d, "SELECT COUNT(*) c FROM responses").c,
      byStatus: Object.fromEntries(all<{ status: string; c: number }>(d, "SELECT status, COUNT(*) c FROM responses GROUP BY status").map((r) => [r.status, r.c])),
      rules: one<{ c: number }>(d, "SELECT COUNT(*) c FROM rules").c, ringed: all<{ ring: string; c: number }>(d, "SELECT ring, COUNT(*) c FROM rules GROUP BY ring"),
      retrohunts: one<{ c: number }>(d, "SELECT COUNT(*) c FROM retrohunts WHERE status='complete'").c, ledger: one<{ c: number }>(d, "SELECT COUNT(*) c FROM ledger").c,
      interrupted: one<{ c: number }>(d, "SELECT COALESCE(SUM(interruptions),0) c FROM responses").c, maxInterrupt: one<{ c: number }>(d, "SELECT COALESCE(MAX(interruptions),0) c FROM responses").c,
      requeued: one<{ c: number }>(d, "SELECT COUNT(*) c FROM ledger WHERE json LIKE '%\"kind\":\"response.requeued\"%'").c,
      idem: one<{ c: number }>(d, "SELECT COUNT(*) c FROM idempotency").c,
    };
  } finally { d.close(); }
})();
await kill();

// ---- the summary --------------------------------------------------------------------------------------------------------

const ok = violations.length === 0 && finalChecks.every((c) => c.ok);
const med = (xs: number[]) => [...xs].sort((a, b) => a - b)[Math.floor(xs.length / 2)] ?? 0;
const md: string[] = [];
md.push(`# Crash proof: ${KILLS} SIGKILLs of the real server\n`);
md.push(`**Result: ${ok ? "PASS" : "FAIL"}.** ${killsDone} kills, ${boots} boots, ${violations.length} violations.\n`);
md.push(`Run ${new Date(started).toISOString()}, ${Math.round((Date.now() - started) / 1000)} s, seed ${SEED}, ${os.platform()} ${os.arch()}, Node ${process.version}. Command: \`npm run crash-proof -- --kills ${KILLS} --seed ${SEED}\` in \`server/\`.\n`);
md.push(`What ran: the real server process (\`src/main.ts serve\`, real engine, real baseline from \`data/corpus\`, the real 1,193-rule SigmaHQ ruleset, real signing key and keys created for the run), on one SQLite file. Input: real files from \`data/corpus\` only: ${attackFiles.length} attack files (first 25 events each) and the benign training file, ${batches.reduce((a, b) => a + b.lines.length, 0)} events in ${batches.length} batches, each sent with an Idempotency-Key and sent again after a kill until acknowledged. After every kill the server restarted on the same database and the invariants below were checked before any further work; the last restart drained every queue.\n`);
md.push(`## Kills\n`);
md.push(`| Kill point | Kills | Found work in flight | How the kill was aimed |`);
md.push(`|---|---|---|---|`);
const aim: Record<Category, string> = {
  ingest: "request sent, killed 3 to 160 ms later (in-flight = a batch was still unacknowledged)",
  response: "after an attack batch or an analyst report, once a response was running, plus 0 to 1,800 ms (in-flight = a response was `running` in the database)",
  promotion: "promote sent, killed 0 to 300 ms later (in-flight = the promotion committed before the kill, the answer lost)",
  retrohunt: "retrohunt requested, killed 0 to 90 ms later (in-flight = a retrohunt job was `running` in the database)",
  ledger: "8 concurrent small ingests (each appends a ledger entry in its own transaction), killed 8 to 160 ms later (in-flight = a batch unacknowledged)",
};
for (const c of CATEGORIES) md.push(`| ${c} | ${tally[c].kills} | ${tally[c].inflight} | ${aim[c]}${tally[c].note.length ? "; " + [...new Set(tally[c].note)].join(", ") : ""} |`);
md.push(`\nA kill that found nothing in flight still tested restart recovery and every invariant; the in-flight column says how many also interrupted live work. Restart to ready: median ${med(restartsMs)} ms, max ${Math.max(0, ...restartsMs)} ms.\n`);
md.push(`## Final proof (after the last kill, queues drained)\n`);
md.push(`| Invariant | Result | Detail |`);
md.push(`|---|---|---|`);
for (const c of finalChecks) md.push(`| ${c.name} | ${c.ok ? "holds" : "**VIOLATED**"} | ${c.detail} |`);
md.push(`\n## State at the end\n`);
md.push(`- Events stored: ${stats.events}. Idempotency records: ${stats.idem}.`);
md.push(`- Responses: ${stats.responses} (${Object.entries(stats.byStatus).map(([k, v]) => `${v} ${k}`).join(", ")}). Interrupted by a kill and run again: ${stats.requeued} requeue entries in the ledger, ${stats.interrupted} interruptions in total, at most ${stats.maxInterrupt} for one response (the service gives up at 10).`);
md.push(`- Rules: ${stats.rules} (${stats.ringed.map((r) => `${r.c} ${r.ring}`).join(", ")}). Completed retrohunts: ${stats.retrohunts}. Ledger entries: ${stats.ledger}.`);
md.push(`\n## Checked after every one of the ${killsDone} restarts\n`);
md.push(`No acknowledged event lost; no event stored twice; one answer per Idempotency-Key; no duplicate rules; no duplicate ledger entries; every rule has one \`rule.created\`; no duplicate responses for one incident; ring, history and ledger agree for every rule (promotion atomic); every completed retrohunt has its ledger entry; \`GET /v1/ledger/verify\` ok with every entry signed; the signed head accepted (service ready).\n`);
if (violations.length) {
  md.push(`## Violations\n`);
  for (const v of violations.slice(0, 50)) md.push(`- ${v}`);
  md.push("");
}
md.push(`## Limits\n`);
md.push(`- SIGKILL stops the process; it does not lose data the operating system already has. A power cut or a disk that lies about fsync is not simulated. The database runs in WAL mode with \`synchronous=NORMAL\`, so an operating-system crash could lose the last few committed transactions (never corrupt the file); the SIGKILLs here cannot show that.`);
md.push(`- Promotion kills are counted in flight only when the promotion committed before the kill with its answer lost; that window is narrow, and a run may show 0. The atomicity checks still run after every kill.`);
md.push(`- Kill points are random within the windows above, not exhaustive; "in flight" counts say how many kills actually caught live work.`);
md.push(`- Event ids are assigned by the server, so exactly-once ingest across a lost answer depends on the sender's Idempotency-Key; a sender that retries without one stores the batch twice (documented in the OpenAPI).`);
md.push(`- Webhook delivery was not configured in this run; its outbox is durable but not part of these invariants.`);
fs.mkdirSync(path.dirname(OUT), { recursive: true });
fs.writeFileSync(OUT, md.join("\n") + "\n");
console.log(md.join("\n"));
console.log(`\nWrote ${OUT}. Server log: ${path.join(WORK, "server.log")}`);
if (ok) fs.rmSync(WORK, { recursive: true, force: true });
process.exit(ok ? 0 : 1);
