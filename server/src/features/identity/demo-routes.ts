/**
 * Replay an attack, for the demo only. Replaces the console's old loopback proxy. The route exists only when demo mode is on
 * (loopback bind, not production) and the demo gave the service a sensor key file; it ledgers every replay. The recording goes
 * through the real sensor CLI, as the first attack of the demo did, with the sensor's own key read from a 0600 file on this
 * machine (the key never reaches the browser). What no rule caught, and the innate layer scored as normal, is then handed in
 * under the caller's own authority (the caller must be an analyst), through the same path as POST /v1/responses.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { ServiceError } from "../runtime.ts";
import { arr, bool, nstr, num, obj, str, strs } from "./schemas.ts";
import type { Identity } from "./state.ts";

interface Attack { id: string; file: string; technique: string; events: number; sigmahq: { tested: number; caught: number }; ours: { tested: number; caught: number }; originals: number }
const attackShape = obj({ id: str, file: str, technique: str, events: num, originals: num, sigmahq: obj({ tested: num, caught: num }), ours: obj({ tested: num, caught: num }) });

/** Recordings that engine/out/bench.json shows SigmaHQ mostly missing on fresh variants: verdict shadow, 16 events or fewer, recall under 0.5. */
function curatedAttacks(root: string, corpus: string): Attack[] {
  try {
    const bench = JSON.parse(fs.readFileSync(path.join(root, "engine", "out", "bench.json"), "utf8")) as { rows: any[] };
    return bench.rows
      .filter((r) => r.verdict === "shadow" && r.events <= 16 && r.file !== "T1197__bitsadmin.jsonl" && (r.sigmahqAny?.recall ?? 1) < 0.5)
      .filter((r) => fs.existsSync(path.join(corpus, "attacks", r.file)))
      .sort((a, b) => a.events - b.events)
      .slice(0, 5)
      .map((r) => ({ id: String(r.file).replace(/\.jsonl$/, ""), file: r.file, technique: r.technique, events: r.events, originals: r.sigmahqOriginals?.any ?? 0,
        sigmahq: { tested: r.sigmahqAny.tested, caught: r.sigmahqAny.caught }, ours: { tested: r.ours.tested, caught: r.ours.caught } }));
  } catch { return []; }
}

export function demoRoutes(I: Identity): void {
  const { ctx } = I;
  const keyFile = ctx.cfg.demoSensorKeyFile;
  const corpus = ctx.coreConfig.corpusDir;
  const root = path.resolve(corpus, "..", "..");
  const server = path.resolve(root, "server");
  const enabled = I.demoOn && !!keyFile && fs.existsSync(keyFile);
  const attacks = enabled ? curatedAttacks(root, corpus) : [];
  const api = `http://127.0.0.1:${ctx.coreConfig.port}`;
  let busy = false;

  const sensor = (file: string) => new Promise<{ code: number | null; out: string }>((resolve) => {
    const p = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "bin/mithridate-sensor.mjs", "replay", "--file", file, "--to", api, "--rate", "4", "--key-file", keyFile!], { cwd: server, stdio: ["ignore", "pipe", "pipe"] });
    let out = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d));
    const kill = setTimeout(() => p.kill("SIGTERM"), 90_000);
    p.on("exit", (code) => { clearTimeout(kill); resolve({ code, out }); });
  });

  ctx.route({
    method: "GET", url: "/v1/demo/replay", role: "viewer",
    schema: { summary: "The attack recordings the demo can replay (viewer); empty unless demo mode is on", response: { 200: obj({ enabled: bool, attacks: arr(attackShape) }) } },
    handler: () => ({ enabled, attacks }),
  });

  ctx.route({
    method: "POST", url: "/v1/demo/replay", role: "analyst",
    schema: {
      summary: "Replay a recording through the real sensor, then hand in what no rule caught (analyst; demo mode only)",
      description: "Answers 404 unless the service was started in demo mode with a sensor key file. Takes only an id from the list, runs one replay at a time, and appends a ledger entry. The hand-in is made as the caller.",
      body: obj({ id: { type: "string", maxLength: 80 } }),
      response: { 200: obj({ ok: bool, attack: attackShape, started: str, message: nstr, dispositions: { anyOf: [{ type: "null" }, { type: "object", additionalProperties: { type: "integer" } }] }, opened: strs, handed_in: { anyOf: [{ type: "null" }, obj({ response_id: str, events: num })] }, refused: nstr }) },
    },
    async handler(req) {
      if (!enabled) throw new ServiceError(404, "not_found", "Not found. Replays exist only in demo mode.");
      const p = ctx.principal(req);
      const a = attacks.find((x) => x.id === (req.body as { id: string }).id);
      if (!a) throw new ServiceError(400, "rejected", "Rejected. Not on the replay list.");
      if (busy) throw new ServiceError(409, "conflict", "A replay is already running. Wait for it to finish.", 5);
      busy = true;
      const started = new Date().toISOString();
      const fail = (message: string) => {
        ctx.store.tx(() => { ctx.record(p, "identity.demo_replay", a.id, { events: a.events, ok: false }); });
        return { ok: false, attack: a, started, message, dispositions: null, opened: [] as string[], handed_in: null, refused: null };
      };
      try {
        const before = Number((ctx.db.prepare("SELECT COALESCE(MAX(seq),0) AS m FROM events").get() as { m: number }).m);
        const run = await sensor(path.join(corpus, "attacks", a.file));
        const done = run.out.split("\n").reverse().find((l) => l.trim().startsWith("Done. Dispositions: ")) ?? "";
        const m = done.trim().match(/^Done\. Dispositions: (\{.*?\})\. Responses opened: (.*)\.$/);
        if (run.code !== 0 || !m) return fail("The sensor did not finish the replay. Nothing was handed in.");
        const dispositions = JSON.parse(m[1]!) as Record<string, number>;
        const opened = m[2] === "none" ? [] : m[2]!.split(", ").filter(Boolean);
        const missed = (ctx.db.prepare("SELECT id FROM events WHERE seq>? AND disposition='self' AND response_id IS NULL ORDER BY seq LIMIT 25").all(before) as { id: string }[]).map((r) => r.id);
        let handedIn: { response_id: string; events: number } | null = null;
        let refused: string | null = null;
        if (missed.length) {
          try {
            const r = await ctx.facade.openResponse(missed, p, `Analyst report: ${a.technique} events from a replayed recording (${a.file}) that no rule caught.`, req.id);
            handedIn = { response_id: String((r as { response_id?: unknown }).response_id ?? ""), events: missed.length };
          } catch (e) { refused = e instanceof ServiceError ? e.message : "The service did not accept the hand-in."; }
        }
        ctx.store.tx(() => { ctx.record(p, "identity.demo_replay", a.id, { events: a.events, handed_in: handedIn?.events ?? 0, response_id: handedIn?.response_id ?? null }); });
        return { ok: true, attack: a, started, message: null, dispositions, opened, handed_in: handedIn, refused };
      } catch {
        return fail("The service did not answer. Nothing was handed in.");
      } finally { busy = false; }
    },
  });
}
