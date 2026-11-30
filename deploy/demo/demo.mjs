#!/usr/bin/env node
// One-command Mithridate demo: the real service on loopback with scratch keys under a temp dir, the operator console served
// by the service itself on the same origin (http://localhost:<port>, so passkeys and cookies work), four seeded people, and a
// real attack replayed through the real sensor path. No key reaches the browser and no console/.env.local is written: people
// act through sessions. Machines (the sensors and this script) keep keys, in 0600 files under the temp dir, never printed.
//
// Two ways to be a person:
//   default      Demo mode: people are SWITCHED, not signed in (banner on every page). Reliable on one laptop. The service still
//                enforces the two-person rule and a step-up before every approval. Off everywhere else.
//   --passkeys   Real sign-in: the script prints one invite link per person; each registers a passkey on localhost.
//
//   node deploy/demo/demo.mjs [--passkeys] [--attack <file>] [--benign <n>] [--no-console] [--no-replay] [--no-replay-control] [--dev] [--keep]
//                             [--no-witness] [--witness-port <n>]
//                             [--host <address>] [--origin <url>] [--sandbox [--reset-hours <n>] [--started-at <epoch ms>]] [--prebuilt-console]
//
// --sandbox is for deploy/space (the public sandbox on a Hugging Face Space): it sets MITHRIDATE_SANDBOX=1 and MITHRIDATE_TRUST_PROXY=1, runs
// with NODE_ENV=production on --host (the service itself still refuses demo mode off loopback or in production unless MITHRIDATE_SANDBOX
// is set), and takes the public address people open from --origin (the relying-party origin and id). Without --sandbox the service is on
// loopback in development as ever, and --host/--origin are refused. --prebuilt-console skips the console build when console/dist exists.
//
// The transparency log has a witness, and the witness is NOT part of the service: it is started here as its own process
// (`cli.ts witness serve`) with its own key directory under the scratch directory, which the service never opens. The service
// reaches it over http on loopback and pins its verifier key (a public value). --no-witness starts none (the console then says
// "no witness: truncation is not detected"). --witness-port picks the port (default: one the operating system chooses).
//
// Stop with Ctrl-C: every process this script started is stopped and the temp dir is removed (unless --keep).
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CANARY_HOSTS as SHIFT_CANARY_HOSTS, SITES, runShift } from "./shift.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..", "..");
const server = path.join(root, "server");
const consoleDir = path.join(root, "console");
const args = process.argv.slice(2);
const opt = (n, d) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : d; };
const has = (n) => args.includes(`--${n}`);

const SANDBOX = has("sandbox");
const HOST = opt("host", "127.0.0.1");
if (!SANDBOX && (has("host") || has("origin"))) { process.stderr.write("--host and --origin are for --sandbox only. The demo listens on loopback.\n"); process.exit(2); }
if (SANDBOX && has("passkeys")) { process.stderr.write("--sandbox runs demo mode (people are switched). It cannot be combined with --passkeys.\n"); process.exit(2); }
const PORT = Number(opt("port", "8931"));
const CONSOLE_PORT = Number(opt("console-port", "5231"));
const attack = path.resolve(root, opt("attack", "data/corpus/attacks/T1197__bitsadmin.jsonl"));
const benignN = Number(opt("benign", "400"));
const say = (s) => process.stdout.write(`  ${s}\n`);

// Scratch directories left by an earlier run that ended without cleaning up: remove them when the run that
// owns them is gone. Directories without an owner marker are left alone.
for (const d of fs.readdirSync(os.tmpdir())) {
  if (!d.startsWith("mithridate-demo-")) continue;
  const dir = path.join(os.tmpdir(), d);
  try {
    const owner = Number(fs.readFileSync(path.join(dir, ".owner-pid"), "utf8"));
    if (!Number.isInteger(owner) || owner <= 0) continue;
    try { process.kill(owner, 0); continue; } catch {} // its run is still alive
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mithridate-demo-"));
fs.chmodSync(tmp, 0o700);
fs.writeFileSync(path.join(tmp, ".owner-pid"), String(process.pid), { mode: 0o600 });
const passkeys = has("passkeys");
// Intel import: the demo trusts the engine's lab public key (engine/keys/public.json, a public key and nothing secret), so a
// CISA-bred rule from engine/out/intel can be imported into shadow. The core verifies the certificate with its own key ring, so
// the key goes to the core's trusted-keys file (in the scratch directory) as well as to the feature's list.
let engineKey = null;
try {
  const k = JSON.parse(fs.readFileSync(path.join(root, "engine", "keys", "public.json"), "utf8")).publicKey;
  if (/^[0-9a-f]{64}$/i.test(k)) engineKey = k.toLowerCase();
} catch {}
const trustedFile = path.join(tmp, "trusted-keys.json");
if (engineKey) fs.writeFileSync(trustedFile, JSON.stringify([{ publicKey: engineKey, purpose: "certificate" }]), { mode: 0o600 });
const PEOPLE = "viewer@soc.example:viewer,alice@soc.example:analyst,bob@soc.example:approver,carol@soc.example:approver,dana@soc.example:admin";
const ticketFile = path.join(tmp, "invites.tsv");
const origin = opt("origin", `http://localhost:${PORT}`).replace(/\/+$/, "");
const rpId = new URL(origin).hostname;
// --sandbox runs the "mid-shift" scenario (deploy/demo/shift.mjs): a fictional organisation's hosts and several collectors. --shift asks for it
// without --sandbox; --classic keeps the single-attack walkthrough in the sandbox.
const SHIFT = (SANDBOX || has("shift")) && !has("classic");
const CANARY_HOST = SHIFT ? SHIFT_CANARY_HOSTS.join(",") : "win-dc-877";
const env = {
  ...process.env,
  NODE_ENV: SANDBOX ? "production" : "development",
  MITHRIDATE_HOST: HOST,
  MITHRIDATE_PORT: String(PORT),
  MITHRIDATE_DB: path.join(tmp, "mithridate.db"),
  MITHRIDATE_SIGNING_KEY_FILE: path.join(tmp, "signing.key"),
  MITHRIDATE_LEDGER_HEAD_FILE: path.join(tmp, "ledger-head.json"),
  // Walkthrough overrides (documented in deploy/demo/README.md): no shadow-evidence gate, no canary dwell,
  // the incident's host in the canary group, and no canary exposure gate (MITHRIDATE_CANARY_MIN_EVENTS=0,
  // which also skips the sensor-count and silence checks) because the walkthrough promotes within seconds of
  // entering canary. MITHRIDATE_CANARY_MIN_SENSORS stays at its default (2): the demo registers two sensors.
  // Approver keys are created after `keys init-signing`, so they are sealed (round 6, F3).
  MITHRIDATE_SHADOW_MIN_EVENTS: "0",
  MITHRIDATE_CANARY_MIN_EVENTS: "0",
  MITHRIDATE_CANARY_DWELL_S: "0",
  MITHRIDATE_CANARY_HOSTS: CANARY_HOST,
  MITHRIDATE_LOG_LEVEL: "warn",
  // The mid-shift scenario activates a correlation rule that was in shadow for seconds (a deployment keeps the hour).
  ...(SHIFT ? { MITHRIDATE_F_CORRELATION_MIN_SHADOW_SECONDS: "0" } : {}),
  ...(engineKey ? { MITHRIDATE_TRUSTED_KEYS_FILE: trustedFile, MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS: engineKey } : {}),
  // Identity: the relying party is localhost (WebAuthn rejects an IP address) and the console is served by the service.
  MITHRIDATE_RP_ID: rpId,
  MITHRIDATE_RP_ORIGIN: origin,
  ...(has("no-console") || has("dev") ? {} : { MITHRIDATE_CONSOLE_DIR: path.join(consoleDir, "dist") }),
  ...(has("dev") ? { MITHRIDATE_F_IDENTITY_EXTRA_ORIGINS: `http://localhost:${CONSOLE_PORT}` } : {}),
  ...(passkeys
    ? { MITHRIDATE_F_IDENTITY_BOOTSTRAP: PEOPLE, MITHRIDATE_F_IDENTITY_BOOTSTRAP_TICKET_FILE: ticketFile }
    : { MITHRIDATE_F_IDENTITY_DEMO: "1", MITHRIDATE_F_IDENTITY_DEMO_PEOPLE: PEOPLE }),
  ...(has("no-replay-control") || passkeys ? {} : { MITHRIDATE_F_IDENTITY_DEMO_SENSOR_KEY_FILE: path.join(tmp, "sensor.key") }),
};
if (SANDBOX) {
  // The public sandbox: behind the platform's TLS proxy (one hop), no outbound network, tight limits (server/src/config.ts SANDBOX_LIMITS).
  Object.assign(env, {
    MITHRIDATE_SANDBOX: "1", MITHRIDATE_TRUST_PROXY: "1", MITHRIDATE_ALLOW_PLAINTEXT: "1",
    MITHRIDATE_SANDBOX_RESET_HOURS: String(Number(opt("reset-hours", "2"))), MITHRIDATE_SANDBOX_STARTED_AT: String(Number(opt("started-at", String(Date.now())))),
  });
  delete env.MITHRIDATE_WEBHOOK_URL; delete env.MITHRIDATE_WEBHOOK_SECRET;
}
delete env.MITHRIDATE_KEY;
const NODE = [process.execPath, "--disable-warning=ExperimentalWarning"];
const procs = [];
const LOG_ORIGIN = "mithridate.local/log/v1";
let stopping = false;

// Removes this run's keys: the scratch directory (unless --keep). Nothing is written outside it.
// Synchronous and idempotent, so it can run from the exit hook on every path that reaches JavaScript.
let cleaned = false;
function cleanup() {
  if (cleaned) return;
  cleaned = true;
  if (!has("keep")) { try { fs.rmSync(tmp, { recursive: true, force: true }); } catch {} }
}

function stop(code = 0) {
  if (stopping) return;
  stopping = true;
  for (const p of procs) { try { p.kill("SIGTERM"); } catch {} }
  setTimeout(() => {
    for (const p of procs) { try { p.kill("SIGKILL"); } catch {} }
    cleanup();
    process.exit(code);
  }, 1200);
}
process.on("SIGINT", () => { say("Stopping."); stop(0); });
process.on("SIGTERM", () => stop(0));
process.on("SIGHUP", () => stop(0));
process.on("exit", cleanup);
// While stopping, the replay loop's requests fail against the stopped service: those errors are expected and
// must not end the process before cleanup. Any other error stops the demo the same clean way.
process.on("unhandledRejection", (e) => { if (!stopping) { say(`Stopped on an error: ${e?.message ?? e}`); stop(1); } });
process.on("uncaughtException", (e) => { if (!stopping) { say(`Stopped on an error: ${e?.message ?? e}`); stop(1); } });

function cli(...a) {
  return execFileSync(NODE[0], [...NODE.slice(1), "src/main.ts", ...a], { cwd: server, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}
/** Creates a key and returns its token without printing it. `keys create` prints the token on its last line. */
function key(role, label, hosts) {
  const out = cli("keys", "create", "--role", role, "--label", label, ...(hosts ? ["--hosts", hosts] : [])).trim().split("\n");
  const token = out[out.length - 1].trim();
  if (!/^\S{20,200}$/.test(token)) throw new Error(`keys create for ${role} did not return a token.`);
  return token;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(url, ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    try { const r = await fetch(url); if (r.ok) return true; } catch {}
    await sleep(300);
  }
  return false;
}

say(`Scratch directory ${tmp} (mode 0700).`);
cli("keys", "init-signing");
say("Signing key created under the scratch directory. Not printed.");
const siteKeys = SHIFT ? Object.fromEntries(SITES.map((s, i) => [s.label, i < 2 ? null : key("sensor", s.label)])) : {};
const keys = {
  // Canary evidence counts only sensors registered for the canary hosts, so both forwarders are registered for the canary group's host.
  sensor: key("sensor", "demo-sensor", CANARY_HOST),
  sensor2: key("sensor", "demo-sensor-branch", CANARY_HOST),
  // Machines, not people: this script reads and hands in the incident with its own keys. Nobody approves with a key.
  viewer: key("viewer", "demo-script-reader"),
  analyst: key("analyst", "demo-script@soc.example"),
};
const sensorKeyFile = path.join(tmp, "sensor.key");
fs.writeFileSync(sensorKeyFile, keys.sensor + "\n", { mode: 0o600 });
// The witness: its own directory, its own key, its own process. Only its public verifier key and its address reach the service.
const tlogCli = (...a) => execFileSync(NODE[0], [...NODE.slice(1), "src/features/transparency/cli.ts", ...a], { cwd: server, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
if (!has("no-witness")) {
  const keyDir = path.join(tmp, "transparency");
  const witnessDir = path.join(tmp, "witness");
  fs.mkdirSync(witnessDir, { mode: 0o700 });
  const logVkey = JSON.parse(tlogCli("info", "--create", "--key-dir", keyDir, "--origin", LOG_ORIGIN)).log_vkey;
  const witnessVkey = /Verifier key: (\S+)/.exec(tlogCli("witness", "init", "--dir", witnessDir, "--name", "mithridate.demo/witness-1"))?.[1];
  if (!logVkey || !witnessVkey) throw new Error("The witness could not be set up.");
  tlogCli("witness", "add-log", "--dir", witnessDir, "--origin", LOG_ORIGIN, "--vkey", logVkey);
  const w = spawn(NODE[0], [...NODE.slice(1), "src/features/transparency/cli.ts", "witness", "serve", "--dir", witnessDir, "--host", "127.0.0.1", "--port", String(Number(opt("witness-port", "0")))], { cwd: server, env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" }, stdio: ["ignore", "pipe", "pipe"] });
  procs.push(w);
  const wLog = fs.createWriteStream(path.join(tmp, "witness.log"));
  w.stderr.pipe(wLog);
  const witnessUrl = await new Promise((resolve, reject) => {
    let buf = "";
    w.stdout.on("data", (d) => { buf += d; wLog.write(d); const m = /listening on (http:\/\/\S+:\d+)\./.exec(buf); if (m) resolve(m[1]); });
    w.on("exit", (c) => reject(new Error(`The witness stopped (exit ${c}). Log: ${path.join(tmp, "witness.log")}`)));
    setTimeout(() => reject(new Error("The witness did not start in 15 s.")), 15_000);
  });
  w.on("exit", (c) => { if (!stopping) { say(`The witness stopped (exit ${c}).`); stop(1); } });
  Object.assign(env, { MITHRIDATE_F_TRANSPARENCY_KEY_DIR: keyDir, MITHRIDATE_F_TRANSPARENCY_ORIGIN: LOG_ORIGIN, MITHRIDATE_F_TRANSPARENCY_WITNESS_URL: witnessUrl, MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY: witnessVkey });
  say(`Witness running as its own process on ${witnessUrl} (key directory ${witnessDir}, never opened by the service).`);
}
// A second forwarder: shadow evidence leaves out the seed incident's sensor keys and hosts.
const sensor2KeyFile = path.join(tmp, "sensor-branch.key");
fs.writeFileSync(sensor2KeyFile, keys.sensor2 + "\n", { mode: 0o600 });
say("Keys: two sensors (0600 files in the scratch directory) and two script keys held in memory, not printed. People have no keys: they use sessions.");

if (!has("no-console") && !has("dev") && !(has("prebuilt-console") && fs.existsSync(path.join(consoleDir, "dist", "index.html")))) {
  // The service serves the built console, so it is built first.
  const vite = path.join(consoleDir, "node_modules", ".bin", "vite");
  if (!fs.existsSync(vite)) { say("Console dependencies missing: run `npm ci` in console/ first."); stop(1); }
  execFileSync(vite, ["build", "--logLevel", "warn"], { cwd: consoleDir, stdio: ["ignore", "ignore", "inherit"] });
}
// The Mock EDR: a local stand-in for an EDR product, its own process on a free port. The service is told its address so the
// demo playbook can contain a host. It protects nothing and keeps its state in memory only.
{
  const m = spawn(NODE[0], [path.join(server, "tools", "mock-edr", "mock-edr.mjs"), "--port", "0"], { cwd: server, env: { PATH: process.env.PATH ?? "", HOME: process.env.HOME ?? "" }, stdio: ["ignore", "pipe", "pipe"] });
  procs.push(m);
  const mUrl = await new Promise((resolve, reject) => {
    let buf = "";
    m.stdout.on("data", (d) => { buf += d; const x = /listening (http:\/\/127\.0\.0\.1:\d+)/.exec(buf); if (x) resolve(x[1]); });
    m.on("exit", (c) => reject(new Error(`The Mock EDR stopped (exit ${c}).`)));
    setTimeout(() => reject(new Error("The Mock EDR did not start in 15 s.")), 15_000);
  });
  m.on("exit", (c) => { if (!stopping) { say(`The Mock EDR stopped (exit ${c}).`); stop(1); } });
  env.MITHRIDATE_F_PLAYBOOKS_EDR_URL = mUrl;
  say(`A Mock EDR is running on ${mUrl}. It protects nothing: it only records the isolate and release calls the playbook makes.`);
}
const srv = spawn(NODE[0], [...NODE.slice(1), "src/main.ts", "serve"], { cwd: server, env, stdio: ["ignore", "pipe", "pipe"] });
procs.push(srv);
const srvLog = fs.createWriteStream(path.join(tmp, "server.log"));
srv.stdout.pipe(srvLog); srv.stderr.pipe(srvLog);
// Exit 75 is the sandbox asking for its reset early (its database is full): a planned stop, so the launcher starts a fresh one at once.
srv.on("exit", (c) => { if (!stopping) { if (c === 75) { say("The sandbox database is full. Stopping so the launcher can start a fresh one."); stop(0); } else { say(`The service stopped (exit ${c}). Log: ${path.join(tmp, "server.log")}`); stop(1); } } });
if (!(await waitFor(`http://127.0.0.1:${PORT}/readyz`, 60_000))) { say("The service did not become ready in 60 s."); stop(1); }
say(SANDBOX ? `Service ready on ${HOST}:${PORT} (public sandbox; address ${origin}).` : `Service ready on 127.0.0.1:${PORT} (loopback only).`);
// Demo data from the features (the Mock EDR playbook): run once the features have loaded, so their tables exist.
{
  const end = Date.now() + 30_000;
  let ready = false;
  while (Date.now() < end && !ready) {
    try {
      const st = await (await fetch(`http://127.0.0.1:${PORT}/v1/status`, { headers: { authorization: `Bearer ${keys.viewer}` } })).json();
      ready = (st.features ?? []).some((f) => f.name === "playbooks" && f.state === "active");
    } catch {}
    if (!ready) await sleep(300);
  }
  if (ready) { try { cli("seed"); } catch (e) { say(`Demo data was not added: ${String(e.message ?? e).split("\n")[0]}`); } } else say("The playbooks feature did not become active, so its demo playbook was not added.");
}
if (!has("no-console") && !has("dev")) say(SANDBOX ? `Console at ${origin}/` : `Open the console at ${origin}/  (use localhost, not 127.0.0.1: passkeys need a name).`);
if (passkeys) {
  try {
    for (const line of fs.readFileSync(ticketFile, "utf8").split("\n").filter(Boolean)) { const [who, t] = line.split("\t"); say(`Invite for ${who}: ${origin}/#/invite?ticket=${t}`); }
  } catch { say("No invites to print (the people already exist)."); }
} else say("Demo mode: people are switched, not signed in. Run with --passkeys for real sign-in.");

if (!has("no-console")) {
  const vite = path.join(consoleDir, "node_modules", ".bin", "vite");
  if (has("dev")) {
    // The dev server forwards /v1 to the service as a plain proxy (no key, no person); open it at localhost, not 127.0.0.1.
    if (!fs.existsSync(vite)) { say("Console dependencies missing: run `npm ci` in console/ first."); stop(1); }
    const c = spawn(vite, ["--host", "127.0.0.1", "--port", String(CONSOLE_PORT), "--strictPort"], { cwd: consoleDir, env: { ...process.env, MITHRIDATE_CONSOLE_API: `http://127.0.0.1:${PORT}` }, stdio: ["ignore", "pipe", "pipe"] });
    procs.push(c);
    const cLog = fs.createWriteStream(path.join(tmp, "console.log"));
    c.stdout.pipe(cLog); c.stderr.pipe(cLog);
    c.on("exit", (code) => { if (!stopping) { say(`The console dev server stopped (exit ${code}).`); stop(1); } });
    if (!(await waitFor(`http://127.0.0.1:${CONSOLE_PORT}/`, 30_000))) { say("The console did not start in 30 s."); stop(1); }
    say(`Console (dev) on http://localhost:${CONSOLE_PORT}/`);
  }
}

function replay(file, rate, keyFile = sensorKeyFile) {
  return new Promise((resolve) => {
    const p = spawn(NODE[0], [...NODE.slice(1), "bin/mithridate-sensor.mjs", "replay", "--file", file, "--to", `http://127.0.0.1:${PORT}`, "--rate", String(rate), "--key-file", keyFile], {
      cwd: server, env, stdio: ["ignore", "pipe", "pipe"],
    });
    procs.push(p);
    let out = "";
    p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d));
    p.on("exit", (code) => resolve({ code, out: out.trim() }));
  });
}

if (!has("no-replay") && SHIFT) {
  const keyFiles = { "demo-sensor": sensorKeyFile, "demo-sensor-branch": sensor2KeyFile };
  for (const [label, k] of Object.entries(siteKeys)) {
    if (!k) continue;
    keyFiles[label] = path.join(tmp, `${label}.key`);
    fs.writeFileSync(keyFiles[label], k + "\n", { mode: 0o600 });
  }
  const viewer = async (u) => (await fetch(`http://127.0.0.1:${PORT}${u}`, { headers: { authorization: `Bearer ${keys.viewer}` } })).json();
  await runShift({ say, root, tmp, port: PORT, origin, replay, keyFiles, viewer, stopping: () => stopping, benignN: Number(opt("benign", "500")), shadowN: Number(opt("shadow", "700")) });
} else if (!has("no-replay")) {
  const wait = Number(opt("delay", has("no-console") ? "0" : "6"));
  if (wait) { say(`Replay starts in ${wait} s. Open the console now.`); await sleep(wait * 1000); }
  // Normal activity first, through the same sensor path: a slice of the held-out benign corpus.
  const benignFile = path.join(tmp, "benign.slice.jsonl");
  const lines = fs.readFileSync(path.join(root, "data", "corpus", "benign.train.jsonl"), "utf8").split("\n").filter(Boolean).slice(0, benignN);
  fs.writeFileSync(benignFile, lines.join("\n") + "\n");
  say(`Replaying ${lines.length} benign events (data/corpus/benign.train.jsonl, the organisation's normal activity) through the sensor.`);
  const b = await replay(benignFile, 200);
  say(b.out.split("\n").slice(-1)[0] ?? "");
  say(`Replaying the attack ${path.relative(root, attack)} through the sensor.`);
  const a = await replay(attack, 5);
  for (const l of a.out.split("\n").slice(-1)) say(l);
  // Events the existing rules miss but the innate layer scores as normal stay as data. The analyst hands them in.
  const n = fs.readFileSync(attack, "utf8").split("\n").filter(Boolean).length;
  const H = (k) => ({ authorization: `Bearer ${k}`, "content-type": "application/json" });
  const evs = (await (await fetch(`http://127.0.0.1:${PORT}/v1/events?limit=${n}`, { headers: H(keys.viewer) })).json()).events;
  const missed = evs.filter((e) => e.disposition === "self" && !e.response_id).map((e) => e.id);
  if (missed.length) {
    const wait2 = Number(opt("report-delay", has("no-console") ? "0" : "4"));
    if (wait2) await sleep(wait2 * 1000);
    const r = await fetch(`http://127.0.0.1:${PORT}/v1/responses`, { method: "POST", headers: H(keys.analyst), body: JSON.stringify({ event_ids: missed.slice(0, 25), reason: "Analyst report: BITS jobs on the domain controller that no rule caught." }) });
    const j = await r.json();
    say(r.ok ? `${new Date().toISOString()} alice@soc.example handed in ${missed.length} missed events as an incident: ${j.response_id}.` : `The incident report was refused: ${j.error?.message}`);
    // Shadow evidence: once the response finishes, more of the organisation's normal activity flows past the
    // new shadow rules through the same sensor path, so the rules have something to be measured on.
    if (r.ok && !has("no-shadow-traffic")) {
      const end = Date.now() + 300_000;
      let st = "queued";
      while (Date.now() < end && st !== "complete" && st !== "failed" && !stopping) {
        await sleep(1500);
        st = (await (await fetch(`http://127.0.0.1:${PORT}/v1/responses/${j.response_id}`, { headers: H(keys.viewer) })).json()).status;
      }
      const shadowFile = path.join(tmp, "benign.shadow.jsonl");
      const more = fs.readFileSync(path.join(root, "data", "corpus", "benign.train.jsonl"), "utf8").split("\n").filter(Boolean).slice(benignN, benignN + Number(opt("shadow", "600")));
      fs.writeFileSync(shadowFile, more.join("\n") + "\n");
      say(`Response ${st}. Replaying ${more.length} more benign events past the shadow rules.`);
      const s2 = await replay(shadowFile, 150, sensor2KeyFile);
      say(s2.out.split("\n").slice(-1)[0] ?? "");
      say(`${new Date().toISOString()} Shadow traffic done.`);
    }
  }
}
say("Running. Ctrl-C stops the service and the console and removes the scratch directory.");
if (has("exit-after-replay")) stop(0);
