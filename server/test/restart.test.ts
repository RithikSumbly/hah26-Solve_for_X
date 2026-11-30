/**
 * H5: the response queue lives in SQLite. This test runs the real server process (node src/main.ts,
 * Node's own type stripping, the FIXTURE engine), kills it with SIGKILL while a response is running and
 * while novel events wait deferred, starts it again on the same database, and checks that every piece
 * of work finishes and the interrupted stream ends.
 */
import { spawn, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { createKey } from "../src/auth.ts";
import { openDb } from "../src/db.ts";
import { FIXTURE_ENGINE, KNOWN_RULE_YAML, nd } from "./helpers.ts";

const SERVER = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const children: ChildProcess[] = [];
afterAll(() => {
  for (const c of children) if (c.exitCode === null) c.kill("SIGKILL");
});

function start(env: Record<string, string>): Promise<{ child: ChildProcess; base: string }> {
  const child = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "src/main.ts", "serve"], {
    cwd: SERVER, env: { ...process.env, ...env, NODE_ENV: "test" }, stdio: ["ignore", "pipe", "pipe"],
  });
  children.push(child);
  return new Promise((resolve, reject) => {
    let out = "";
    const timer = setTimeout(() => reject(new Error(`server did not start: ${out.slice(-2000)}`)), 30_000);
    const onData = (b: Buffer) => {
      out += b.toString();
      const m = /Server listening at (http:\/\/127\.0\.0\.1:\d+)/.exec(out);
      if (m) {
        clearTimeout(timer);
        resolve({ child, base: m[1]! });
      }
    };
    child.stdout!.on("data", onData);
    child.stderr!.on("data", onData);
    child.on("exit", (code) => reject(new Error(`server exited ${code}: ${out.slice(-2000)}`)));
  });
}

async function until<T>(f: () => Promise<T | undefined>, ms: number, what: string): Promise<T> {
  const end = Date.now() + ms;
  for (;;) {
    const v = await f();
    if (v !== undefined) return v;
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

describe("H5: durable queue across a crash", () => {
  it("SIGKILL mid-response and with deferred events: on restart everything finishes and the stream ends", async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mth-restart-"));
    const corpus = path.join(dir, "corpus");
    const rules = path.join(dir, "rules");
    fs.mkdirSync(corpus);
    fs.mkdirSync(rules);
    const benign = { id: "fixture-benign-1", UtcTime: "2026-01-01 00:00:00", Image: "C:\\Windows\\notepad.exe", CommandLine: "notepad.exe a.txt", _source: "fixture", _label: "benign" };
    fs.writeFileSync(path.join(corpus, "benign.train.jsonl"), JSON.stringify(benign) + "\n");
    fs.writeFileSync(path.join(corpus, "benign.holdout.jsonl"), JSON.stringify({ ...benign, id: "fixture-benign-2" }) + "\n");
    fs.writeFileSync(path.join(rules, "known.yml"), KNOWN_RULE_YAML);
    const dbFile = path.join(dir, "m.db");
    const db = openDb(dbFile);
    const sensor = createKey(db, "sensor", "restart-sensor").token;
    const viewer = createKey(db, "viewer", "restart-viewer").token;
    db.close();
    const env = {
      MITHRIDATE_DB: dbFile, MITHRIDATE_SIGNING_KEY_FILE: path.join(dir, "signing.key"), MITHRIDATE_CORPUS_DIR: corpus, MITHRIDATE_RULES_DIR: rules,
      MITHRIDATE_ENGINE_ENTRY: FIXTURE_ENGINE, MITHRIDATE_PORT: "0", MITHRIDATE_HOST: "127.0.0.1", MITHRIDATE_MAX_INCIDENT_EVENTS: "1",
      MITHRIDATE_ANALYSIS_WORKERS: "1", MITHRIDATE_ANALYSIS_SPARE: "0", MITHRIDATE_LOG_LEVEL: "info",
    };
    const H = (k: string) => ({ authorization: `Bearer ${k}` });

    const first = await start({ ...env, FIXTURE_RESPOND_DELAY_MS: "3000" });
    const ev = (s: string) => ({ UtcTime: "2026-11-29 20:00:00", Image: "C:\\x\\a.exe", CommandLine: `a.exe FIXTURE_NOVEL FIXTURE_SLOW_RESPOND ${s}`, Computer: "fixture-host" });
    const ing = await fetch(`${first.base}/v1/events`, { method: "POST", headers: { ...H(sensor), "content-type": "application/x-ndjson" }, body: nd(ev("r1"), ev("r2"), ev("r3")) });
    expect(ing.status).toBe(202);
    const body = (await ing.json()) as { response_id: string; dispositions: Record<string, number> };
    expect(body.dispositions).toEqual({ novel: 1, novel_deferred: 2 });
    const rid = body.response_id;
    await until(async () => {
      const r = (await (await fetch(`${first.base}/v1/responses/${rid}`, { headers: H(viewer) })).json()) as { status: string };
      return r.status === "running" ? true : undefined;
    }, 10_000, "the response to run");
    first.child.kill("SIGKILL");
    await new Promise((r) => first.child.once("exit", r));

    const second = await start({ ...env, FIXTURE_RESPOND_DELAY_MS: "20" });
    const stream = fetch(`${second.base}/v1/responses/${rid}/stream`, { headers: H(viewer), signal: AbortSignal.timeout(30_000) }).then((r) => r.text());
    const done = await until(async () => {
      const r = (await (await fetch(`${second.base}/v1/responses/${rid}`, { headers: H(viewer) })).json()) as { status: string; verdict: string; attempts: number };
      return r.status === "complete" || r.status === "failed" ? r : undefined;
    }, 30_000, "the interrupted response to finish");
    // Security pass 3, P3-13: an attempt cut short by a restart is given back.
    expect(done).toMatchObject({ status: "complete", verdict: "shadow", attempts: 1 });
    const text = await stream;
    expect(text).toContain("Interrupted by a restart. Queued again.");
    expect(text.trimEnd().endsWith("event: end\ndata: {}")).toBe(true);
    await until(async () => {
      const list = (await (await fetch(`${second.base}/v1/events?limit=10`, { headers: H(viewer) })).json()) as { events: { disposition: string; response_id: string | null }[] };
      return list.events.every((e) => e.disposition !== "novel_deferred" && e.response_id) ? true : undefined;
    }, 30_000, "the deferred events to get responses");
    const statuses = await until(async () => {
      const list = (await (await fetch(`${second.base}/v1/responses`, { headers: H(viewer) })).json()) as { responses: { status: string }[] };
      return list.responses.every((r) => r.status === "complete") ? list.responses.map((r) => r.status) : undefined;
    }, 30_000, "every response to complete");
    expect(statuses).toHaveLength(3);
    second.child.kill("SIGTERM");
    await new Promise((r) => second.child.once("exit", r));
    const after = openDb(dbFile);
    const kinds = (after.prepare("SELECT json FROM ledger ORDER BY seq").all() as { json: string }[]).map((r) => (JSON.parse(r.json) as { kind: string }).kind);
    expect(kinds).toContain("response.requeued");
    after.close();
  }, 90_000);
});
