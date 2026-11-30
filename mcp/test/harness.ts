// Test harness: the real Mithridate service on a random loopback port with a temp database and keys made
// with `keys create`, the way deploy/demo/demo.mjs does it. Keys go to 0600 files, never to argv or logs.
import { spawn, execFileSync, type ChildProcess } from "node:child_process";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
export const ROOT = path.resolve(here, "..", "..");
const SERVER = path.join(ROOT, "server");
const NODE = [process.execPath, "--disable-warning=ExperimentalWarning"];

export interface Stack {
  url: string;
  dir: string;
  keyFiles: Record<"analyst" | "approver" | "viewer" | "sensor" | "admin", string>;
  stop(): Promise<void>;
}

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

// Last-resort cleanup for exits that skip the test hooks (a crash, a signal): kill the service, remove the keys.
const live = new Set<{ proc: () => ChildProcess | undefined; dir: string }>();
process.once("exit", () => {
  for (const l of live) {
    try { l.proc()?.kill("SIGKILL"); } catch { /* gone */ }
    try { fs.rmSync(l.dir, { recursive: true, force: true }); } catch { /* gone */ }
  }
});

export async function startStack(): Promise<Stack> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "mithridate-mcp-test-"));
  fs.chmodSync(dir, 0o700);
  let proc: ChildProcess | undefined;
  const entry = { proc: () => proc, dir };
  live.add(entry);
  const stop = async () => {
    live.delete(entry);
    if (proc && proc.exitCode === null) {
      const done = new Promise<void>((r) => proc!.once("exit", () => r()));
      proc.kill("SIGTERM");
      setTimeout(() => { try { proc!.kill("SIGKILL"); } catch { /* gone */ } }, 3000).unref();
      await done;
    }
    fs.rmSync(dir, { recursive: true, force: true });
  };
  try {
    const port = await freePort();
    const env = {
      ...process.env,
      NODE_ENV: "development",
      MITHRIDATE_HOST: "127.0.0.1",
      MITHRIDATE_PORT: String(port),
      MITHRIDATE_DB: path.join(dir, "mithridate.db"),
      MITHRIDATE_SIGNING_KEY_FILE: path.join(dir, "signing.key"),
      MITHRIDATE_LEDGER_HEAD_FILE: path.join(dir, "ledger-head.json"),
      MITHRIDATE_SHADOW_MIN_EVENTS: "0",
      MITHRIDATE_CANARY_DWELL_S: "0",
      MITHRIDATE_CANARY_HOSTS: "win-dc-877",
      MITHRIDATE_LOG_LEVEL: "warn",
    } as NodeJS.ProcessEnv;
    delete env.MITHRIDATE_KEY;
    const cli = (...a: string[]) => execFileSync(NODE[0]!, [...NODE.slice(1), "src/main.ts", ...a], { cwd: SERVER, env, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    cli("keys", "init-signing");
    const keyFiles = {} as Stack["keyFiles"];
    for (const [role, label] of [["analyst", "alice@soc.test"], ["approver", "bob@soc.test"], ["viewer", "viewer@soc.test"], ["sensor", "test-sensor"], ["admin", "root@soc.test"]] as const) {
      const out = cli("keys", "create", "--role", role, "--label", label).trim().split("\n");
      const token = out[out.length - 1]!.trim();
      if (!/^\S{20,200}$/.test(token)) throw new Error(`keys create for ${role} gave no token`);
      const f = path.join(dir, `${role}.key`);
      fs.writeFileSync(f, token + "\n", { mode: 0o600 });
      keyFiles[role] = f;
    }
    proc = spawn(NODE[0]!, [...NODE.slice(1), "src/main.ts", "serve"], { cwd: SERVER, env, stdio: ["ignore", "pipe", "pipe"] });
    const log: string[] = [];
    proc.stdout!.on("data", (d) => log.push(String(d)));
    proc.stderr!.on("data", (d) => log.push(String(d)));
    const url = `http://127.0.0.1:${port}`;
    const end = Date.now() + 90_000;
    for (;;) {
      if (proc.exitCode !== null) throw new Error(`service exited early: ${log.join("").slice(-800)}`);
      try { const r = await fetch(`${url}/readyz`); if (r.ok) break; } catch { /* not up yet */ }
      if (Date.now() > end) throw new Error(`service not ready in 90 s: ${log.join("").slice(-800)}`);
      await new Promise((r) => setTimeout(r, 300));
    }
    return { url, dir, keyFiles, stop };
  } catch (e) {
    await stop();
    throw e;
  }
}
