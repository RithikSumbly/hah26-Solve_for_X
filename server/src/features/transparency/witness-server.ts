/**
 * The operator-run witness, as its own process: a key file and a state file in a directory of its own, and the cosign rule from the
 * transparency package (it cosigns only a checkpoint that extends the last one it cosigned). This module runs only under
 * `cli.ts witness serve` (and `witness init`, `add-log`, `state`), never inside the service: the service imports `witness-store.ts`
 * (the HTTP client) and nothing from here, so it never opens the witness key or rewrites the witness state (security pass 7, F3).
 * Persisted state is the whole defence: it is written after every cosign, atomically.
 */
import fs from "node:fs";
import path from "node:path";
import http from "node:http";
import { Witness, WitnessError, type WitnessState } from "mithridate-transparency";
import { loadKeyFile } from "./keys.ts";
import type { CosignInput, Cosigner } from "./witness-store.ts";

export interface WitnessConfigFile { name: string; logs: { origin: string; vkey: string }[] }

const files = (dir: string) => ({ key: path.join(dir, "witness.key"), conf: path.join(dir, "witness.json"), state: path.join(dir, "witness-state.json") });

/** Creates `witness.key` (0600) and `witness.json` in `dir`. Never overwrites a key. Returns the public verifier key only. */
export function initWitness(dir: string, name: string): { vkey: string; created: boolean } {
  const f = files(dir);
  const k = loadKeyFile(f.key, true);
  if (!fs.existsSync(f.conf)) fs.writeFileSync(f.conf, JSON.stringify({ name, logs: [] } satisfies WitnessConfigFile, null, 2) + "\n", { mode: 0o600 });
  const w = new Witness({ name: readConf(dir).name, secretKey: k.secretKey, logs: [] });
  return { vkey: w.vkey, created: k.created };
}

/** Tells the witness which log to serve: its origin and the log's verifier key, learned out of band. */
export function addLog(dir: string, origin: string, vkey: string): void {
  const f = files(dir);
  const c = readConf(dir);
  const others = c.logs.filter((l) => l.origin !== origin);
  fs.writeFileSync(f.conf, JSON.stringify({ ...c, logs: [...others, { origin, vkey }] }, null, 2) + "\n", { mode: 0o600 });
}

function readConf(dir: string): WitnessConfigFile {
  const f = files(dir).conf;
  if (!fs.existsSync(f)) throw new Error(`No witness in ${dir}. Run \`witness init --dir ${dir}\` first.`);
  return JSON.parse(fs.readFileSync(f, "utf8")) as WitnessConfigFile;
}

function readState(file: string): WitnessState {
  if (!fs.existsSync(file)) return {};
  return JSON.parse(fs.readFileSync(file, "utf8")) as WitnessState;
}

function writeState(file: string, s: WitnessState): void {
  const tmp = `${file}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(s, null, 2) + "\n", { mode: 0o600 });
  fs.renameSync(tmp, file);
}

/** A witness backed by its directory. Each call re-reads the state file, so two handles on one directory cannot disagree. */
export class FileWitness implements Cosigner {
  readonly dir: string;
  constructor(dir: string) { this.dir = dir; }

  private load(): Witness {
    const f = files(this.dir);
    const c = readConf(this.dir);
    return new Witness({ name: c.name, secretKey: loadKeyFile(f.key, false).secretKey, logs: c.logs, state: readState(f.state) });
  }

  get vkey(): string { return this.load().vkey; }
  latestSize(origin: string): number { return this.load().latestSize(origin); }

  async cosign(req: CosignInput): Promise<{ note: string }> {
    const w = this.load();
    const out = w.cosign(req);
    writeState(files(this.dir).state, w.state());
    return { note: out.note };
  }
}

/** `cli.ts witness serve`: POST /cosign {checkpoint, oldSize, proof}; GET /state. Binds the address it is given (127.0.0.1 by default). */
export function serveWitness(dir: string, host: string, port: number): http.Server {
  const w = new FileWitness(dir);
  const send = (res: http.ServerResponse, code: number, body: unknown) => { res.statusCode = code; res.setHeader("content-type", "application/json"); res.end(JSON.stringify(body)); };
  const server = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/state") {
      const st = readState(files(dir).state);
      return send(res, 200, { name: readConf(dir).name, vkey: w.vkey, state: st });
    }
    if (req.method !== "POST" || req.url !== "/cosign") return send(res, 404, { kind: "not-found", message: "POST /cosign or GET /state." });
    const parts: Buffer[] = [];
    let n = 0;
    req.on("data", (c: Buffer) => { n += c.length; if (n > 1_000_000) req.destroy(); else parts.push(c); });
    req.on("end", () => {
      let body: CosignInput;
      try { body = JSON.parse(Buffer.concat(parts).toString("utf8")) as CosignInput; } catch { return send(res, 400, { kind: "bad-request", message: "Body is not JSON." }); }
      if (typeof body?.checkpoint !== "string" || !Number.isInteger(body.oldSize) || !Array.isArray(body.proof)) return send(res, 400, { kind: "bad-request", message: "Need checkpoint, oldSize and proof." });
      w.cosign(body).then((o) => send(res, 200, o)).catch((e: unknown) => {
        if (e instanceof WitnessError) return send(res, 409, { kind: e.kind, message: e.message, latest_size: e.latestSize ?? null });
        send(res, 500, { kind: "error", message: "The witness could not cosign." });
      });
    });
  });
  server.listen(port, host);
  return server;
}

