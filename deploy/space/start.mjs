#!/usr/bin/env node
// The public sandbox launcher: what the Hugging Face Space runs (CMD in deploy/space/Dockerfile).
//
// It runs the demo (deploy/demo/demo.mjs --sandbox) as a child process: the real service bound to 0.0.0.0, a witness and a
// Mock EDR on loopback, four demo people, and the recorded attack replayed so the console has data. Every N hours it stops
// the child (SIGINT to its own child, by process id), waits for a clean stop (the child removes its scratch directory and its
// throwaway keys), and starts it again with fresh data. Nothing survives a reset.
//
//   node deploy/space/start.mjs [--port <n>]
//
// Environment (all optional):
//   SPACE_HOST                       set by Hugging Face to the Space's host name; the public origin is https://<SPACE_HOST>.
//                                    Without it the origin is http://localhost:<port>.
//   MITHRIDATE_PUBLIC_ORIGIN         the https origin people open when it is not the Space's own address: the console served by
//                                    Vercel, which forwards /v1 here. It becomes the relying-party origin and id; the Space's own
//                                    address stays an accepted origin.
//   MITHRIDATE_SANDBOX_RESET_HOURS   hours between resets, default 2 (shown in the banner).
//   MITHRIDATE_SPACE_PORT            port to listen on, default 7860 (the Space's app_port). --port wins.
//   MITHRIDATE_SPACE_CYCLE_SECONDS   TEST ONLY: reset after this many seconds instead of the hours above. The banner still
//                                    shows the hours, so its reset time is wrong while this is set.
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, "..", "..");
const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
const log = (s) => process.stdout.write(`${new Date().toISOString()} [space] ${s}\n`);
const die = (s) => { process.stderr.write(`${s}\n`); process.exit(2); };

const PORT = Number(opt("port") ?? process.env.MITHRIDATE_SPACE_PORT ?? "7860");
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) die("The port must be a number from 1 to 65535.");
const HOURS = Number(process.env.MITHRIDATE_SANDBOX_RESET_HOURS ?? "2");
if (!Number.isInteger(HOURS) || HOURS < 1 || HOURS > 168) die("MITHRIDATE_SANDBOX_RESET_HOURS must be a whole number of hours from 1 to 168.");
const testSeconds = process.env.MITHRIDATE_SPACE_CYCLE_SECONDS === undefined ? null : Number(process.env.MITHRIDATE_SPACE_CYCLE_SECONDS);
if (testSeconds !== null && (!Number.isFinite(testSeconds) || testSeconds < 30)) die("MITHRIDATE_SPACE_CYCLE_SECONDS must be at least 30.");
const CYCLE_MS = testSeconds !== null ? testSeconds * 1000 : HOURS * 3_600_000;
const HOST_RE = /^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i;
const spaceHost = (process.env.SPACE_HOST ?? "").trim();
if (spaceHost && !HOST_RE.test(spaceHost)) die("SPACE_HOST is not a host name.");
const SPACE_ORIGIN = spaceHost ? `https://${spaceHost}` : `http://localhost:${PORT}`;
const publicOrigin = (process.env.MITHRIDATE_PUBLIC_ORIGIN ?? "").trim().replace(/\/+$/, "");
if (publicOrigin && !/^https:\/\/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i.test(publicOrigin)) die("MITHRIDATE_PUBLIC_ORIGIN must be https://<host name>, with no path or port.");
const ORIGIN = publicOrigin || SPACE_ORIGIN;

// The child gets a small environment: the Space's secrets (if the owner ever adds any) never reach the service or its helpers.
const childEnv = Object.fromEntries(["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TZ"].filter((k) => process.env[k] !== undefined).map((k) => [k, process.env[k]]));
// With a public origin elsewhere, the Space's own address stays accepted for sign-in and CSRF checks.
if (ORIGIN !== SPACE_ORIGIN) childEnv.MITHRIDATE_F_IDENTITY_EXTRA_ORIGINS = SPACE_ORIGIN;

let child = null;
let stopping = false;
let crashes = 0;

function run() {
  const startedAt = Date.now();
  const p = spawn(process.execPath, [
    "--disable-warning=ExperimentalWarning", path.join(root, "deploy", "demo", "demo.mjs"),
    "--sandbox", "--host", "0.0.0.0", "--port", String(PORT), "--origin", ORIGIN,
    "--reset-hours", String(HOURS), "--started-at", String(startedAt),
    "--prebuilt-console", "--delay", "0", "--report-delay", "0",
  ], { cwd: root, env: childEnv, stdio: ["ignore", "inherit", "inherit"] });
  child = p;
  log(`Started the sandbox (pid ${p.pid}) for ${origin()}. Next reset at ${new Date(startedAt + CYCLE_MS).toISOString().slice(11, 16)} UTC.`);
  const exited = new Promise((resolve) => p.once("exit", (code, signal) => resolve({ code, signal })));
  const timer = setTimeout(() => { log("Reset: stopping the sandbox."); void stopChild(p, exited); }, CYCLE_MS);
  exited.then(({ code, signal }) => {
    clearTimeout(timer);
    child = null;
    if (stopping) return;
    // A planned reset stops the child with SIGINT and it exits 0; any other exit is a crash and gets a back-off.
    // An exit 0 before the time is the sandbox resetting itself early because its database filled up.
    const planned = code === 0 || Date.now() - startedAt >= CYCLE_MS - 1000;
    crashes = planned ? 0 : crashes + 1;
    const wait = planned ? 1000 : Math.min(60_000, 5000 * 2 ** (crashes - 1));
    log(`The sandbox stopped (${signal ?? `exit ${code}`}). Starting a fresh one in ${Math.round(wait / 1000)} s.`);
    setTimeout(() => { if (!stopping) run(); }, wait);
  });
}
const origin = () => ORIGIN;

/** SIGINT to the child by pid, then wait for a clean stop; SIGTERM after 30 s, SIGKILL after 40 s. */
async function stopChild(p, exited) {
  try { process.kill(p.pid, "SIGINT"); } catch { return; }
  const t1 = setTimeout(() => { log("The sandbox did not stop in 30 s. Sending SIGTERM."); try { process.kill(p.pid, "SIGTERM"); } catch {} }, 30_000);
  const t2 = setTimeout(() => { log("Sending SIGKILL."); try { process.kill(p.pid, "SIGKILL"); } catch {} }, 40_000);
  await exited;
  clearTimeout(t1); clearTimeout(t2);
}

async function shutdown() {
  if (stopping) return;
  stopping = true;
  log("Stopping.");
  const p = child;
  if (p) await stopChild(p, new Promise((r) => (p.exitCode !== null || p.signalCode !== null ? r() : p.once("exit", r))));
  process.exit(0);
}
process.on("SIGINT", () => void shutdown());
process.on("SIGTERM", () => void shutdown());

log(`Public sandbox on 0.0.0.0:${PORT}, address ${ORIGIN}, reset every ${testSeconds !== null ? `${testSeconds} s (test override)` : `${HOURS} hours`}.`);
run();
