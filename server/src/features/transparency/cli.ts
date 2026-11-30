/**
 * Operator commands for the transparency log. Run from server/:
 *   node --disable-warning=ExperimentalWarning src/features/transparency/cli.ts <command>
 *
 *   info [--key-dir DIR] [--origin O] [--create]  the log's verifier key and the attestation public key (public values only);
 *                                                --create makes the service's two key files first, when none exist
 *   witness init --dir DIR [--name NAME]         creates the witness key (mode 0600) in DIR and prints its verifier key
 *   witness add-log --dir DIR --origin O --vkey K   tells the witness which log it serves (the log's verifier key, from `info`)
 *   witness serve --dir DIR [--host H] [--port P]   runs the witness as its own process (POST /cosign, GET /state)
 *   witness state --dir DIR                      the last checkpoint the witness cosigned, per log
 * Secrets are never printed. The witness runs as its own process with its own key directory, which the service never opens: the
 * service talks to it only over HTTP (MITHRIDATE_F_TRANSPARENCY_WITNESS_URL) and pins its verifier key (_WITNESS_KEY).
 */
import fs from "node:fs";
import path from "node:path";
import { TransparencyLog } from "mithridate-transparency";
import { addLog, initWitness, serveWitness } from "./witness-server.ts";
import { loadKeyFile } from "./keys.ts";

const args = process.argv.slice(2);
const opt = (n: string): string | undefined => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
const need = (n: string): string => { const v = opt(n); if (!v) { console.error(`Missing --${n}.`); process.exit(2); } return v; };

const [cmd, sub] = args;
try {
  if (cmd === "info") {
    const dir = opt("key-dir") ?? path.join(process.env.MITHRIDATE_SIGNING_KEY_FILE ? path.dirname(process.env.MITHRIDATE_SIGNING_KEY_FILE) : path.resolve("var"), "transparency");
    const origin = opt("origin") ?? process.env.MITHRIDATE_F_TRANSPARENCY_ORIGIN ?? "mithridate.local/log/v1";
    const create = args.includes("--create");
    const log = new TransparencyLog({ origin, secretKey: loadKeyFile(path.join(dir, "log.key"), create).secretKey });
    const att = new TransparencyLog({ origin: "x", secretKey: loadKeyFile(path.join(dir, "attestation.key"), create).secretKey });
    console.log(JSON.stringify({ origin, log_vkey: log.vkey, attestation_public_key: Buffer.from(att.publicKey).toString("hex") }, null, 2));
  } else if (cmd === "witness" && sub === "init") {
    const dir = need("dir");
    const r = initWitness(dir, opt("name") ?? "mithridate.local/witness-1");
    console.log(`${r.created ? "Created" : "Found"} the witness key in ${dir} (mode 0600). Verifier key: ${r.vkey}\nThe secret was not printed. Pin the verifier key in the service (MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY) and in every verifier.`);
  } else if (cmd === "witness" && sub === "add-log") {
    addLog(need("dir"), need("origin"), need("vkey"));
    console.log("The witness will serve that log.");
  } else if (cmd === "witness" && sub === "serve") {
    const dir = need("dir");
    const host = opt("host") ?? "127.0.0.1";
    const port = Number(opt("port") ?? 8902);
    const s = serveWitness(dir, host, port);
    s.on("listening", () => console.log(`Witness listening on http://${host}:${(s.address() as { port: number }).port}. State in ${dir}/witness-state.json.`));
  } else if (cmd === "witness" && sub === "state") {
    const f = path.join(need("dir"), "witness-state.json");
    console.log(fs.existsSync(f) ? fs.readFileSync(f, "utf8") : "{}");
  } else {
    console.error("Usage: cli.ts info | witness init|add-log|serve|state (see the header of this file).");
    process.exit(2);
  }
} catch (e) {
  console.error((e as Error).message);
  process.exit(1);
}
