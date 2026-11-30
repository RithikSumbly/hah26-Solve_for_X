/**
 * mithridate-sensor: replays RECORDED telemetry (a JSONL file) to a Mithridate API at a fixed rate.
 * It is a replay tool, not a live sensor. The banner says so, and so does the User-Agent.
 * The key never travels on the command line (where `ps` and shell history would show it) and never
 * over clear text to another host.
 */
import fs from "node:fs";
import { pathToFileURL } from "node:url";

export interface ReplayOptions {
  file: string; to: string; key: string; rate: number; maxBatchBytes?: number;
  fetchImpl?: typeof fetch; log?: (s: string) => void; maxRetries?: number;
}
export interface ReplaySummary { sent: number; requests: number; responses: string[]; dispositions: Record<string, number> }

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);

/** Clear text is allowed only to this machine. Anything else must be https. */
export function checkTarget(to: string): URL {
  let u: URL;
  try {
    u = new URL(to);
  } catch {
    throw new Error(`Not sent. ${to} is not a URL.`);
  }
  if (u.protocol === "https:") return u;
  if (u.protocol === "http:" && (LOOPBACK.has(u.hostname) || /^127\./.test(u.hostname))) return u;
  throw new Error(`Not sent. ${u.protocol}//${u.host} is not loopback, and the key would cross the network in clear text. Use https.`);
}

export async function replay(o: ReplayOptions): Promise<ReplaySummary> {
  const log = o.log ?? ((s: string) => console.log(s));
  const f = o.fetchImpl ?? fetch;
  const base = checkTarget(o.to);
  const maxBytes = o.maxBatchBytes ?? 800_000;
  const maxRetries = o.maxRetries ?? 8;
  const lines = fs.readFileSync(o.file, "utf8").split("\n").filter((l) => l.trim() !== "");
  if (lines.length === 0) throw new Error("The file has no events.");
  if (!(o.rate > 0)) throw new Error("--rate must be above 0.");
  log(`Replay of recorded telemetry: ${lines.length} events from ${o.file} to ${base.origin} at ${o.rate} events/s. Not a live sensor.`);
  const sum: ReplaySummary = { sent: 0, requests: 0, responses: [], dispositions: {} };
  let i = 0;
  while (i < lines.length) {
    const batch: string[] = [];
    let bytes = 0;
    while (i < lines.length && batch.length < Math.max(1, Math.floor(o.rate)) && bytes + lines[i]!.length < maxBytes) {
      bytes += lines[i]!.length + 1;
      batch.push(lines[i++]!);
    }
    if (batch.length === 0) throw new Error(`Event on line ${i + 1} is larger than the batch limit.`);
    for (let attempt = 0; ; attempt++) {
      const res = await f(new URL("/v1/events", base), {
        method: "POST",
        redirect: "manual",
        headers: { authorization: `Bearer ${o.key}`, "content-type": "application/x-ndjson", "user-agent": "mithridate-sensor-replay/0.2" },
        body: batch.join("\n"),
      });
      if ((res.status === 429 || res.status === 503) && attempt < maxRetries) {
        const wait = Math.min(60, Math.max(1, Number(res.headers.get("retry-after") ?? "1") || 1));
        log(`Server answered ${res.status}. Waiting ${wait} s as asked.`);
        await res.arrayBuffer().catch(() => undefined);
        await new Promise((r) => setTimeout(r, wait * 1000));
        continue;
      }
      const body = (await res.json().catch(() => ({}))) as { response_id?: string | null; known_response_id?: string | null; dispositions?: Record<string, number>; error?: { message?: string } };
      if (!res.ok) throw new Error(`API said ${res.status}: ${body.error?.message ?? "no message"}`);
      sum.requests++;
      sum.sent += batch.length;
      if (body.response_id) sum.responses.push(body.response_id);
      if (body.known_response_id) sum.responses.push(body.known_response_id);
      for (const [k, v] of Object.entries(body.dispositions ?? {})) sum.dispositions[k] = (sum.dispositions[k] ?? 0) + v;
      break;
    }
    log(`Sent ${sum.sent}/${lines.length}.`);
    if (i < lines.length) await new Promise((r) => setTimeout(r, (batch.length / o.rate) * 1000));
  }
  log(`Done. Dispositions: ${JSON.stringify(sum.dispositions)}. Responses opened: ${sum.responses.join(", ") || "none"}.`);
  return sum;
}

function parseArgs(argv: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) out[a.slice(2)] = argv[++i] ?? "";
  }
  return out;
}

/** The key comes from MITHRIDATE_KEY or a file only the operator can read. */
export function readKey(a: Record<string, string>, env: NodeJS.ProcessEnv = process.env): string {
  if (a.key !== undefined) throw new Error("Not sent. Keys on the command line show in `ps` and shell history. Put it in MITHRIDATE_KEY or pass --key-file <path>.");
  if (a["key-file"]) {
    const st = fs.statSync(a["key-file"]);
    if (process.platform !== "win32" && (st.mode & 0o077) !== 0) throw new Error(`Not sent. ${a["key-file"]} is readable by other users. chmod 600 it first.`);
    return fs.readFileSync(a["key-file"], "utf8").trim();
  }
  return env.MITHRIDATE_KEY?.trim() ?? "";
}

export function main(argv: string[]): void {
  const [sub, ...rest] = argv;
  const a = parseArgs(rest);
  let key = "";
  try {
    key = readKey(a);
  } catch (err) {
    console.error((err as Error).message);
    process.exit(2);
  }
  if (sub !== "replay" || !a.file || !a.to || !key) {
    console.error("Usage: MITHRIDATE_KEY=<sensor key> mithridate-sensor replay --file <jsonl> --to <url> [--rate <events/s>]\n       or --key-file <path> instead of MITHRIDATE_KEY. Use the sensor key, not an analyst key.");
    process.exit(2);
  }
  replay({ file: a.file, to: a.to, key, rate: Number(a.rate ?? "50") }).catch((e: Error) => {
    console.error(e.message);
    process.exit(1);
  });
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) main(process.argv.slice(2));
