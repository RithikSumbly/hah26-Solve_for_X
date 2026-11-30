// Configuration: where the service is, and the key file. A key never comes from argv or an environment value.
import fs from "node:fs";

export interface Config { url: string; keyFile: string }

const LOOPBACK = new Set(["127.0.0.1", "localhost", "[::1]"]);

/** Plain http only to a loopback host; https anywhere else. No credentials, query or path in the URL. */
export function parseServiceUrl(raw: string | undefined): string {
  const text = (raw ?? "http://127.0.0.1:8797").trim();
  let u: URL;
  try { u = new URL(text); } catch { throw new Error("MITHRIDATE_URL is not a URL."); }
  if (u.username || u.password) throw new Error("MITHRIDATE_URL must not carry credentials.");
  if (u.search || u.hash || (u.pathname !== "/" && u.pathname !== "")) throw new Error("MITHRIDATE_URL must be an origin only (scheme, host, port).");
  if (u.protocol === "http:") {
    if (!LOOPBACK.has(u.hostname)) throw new Error("MITHRIDATE_URL: plain http is allowed only to a loopback host (127.0.0.1, localhost, [::1]). Use https for any other host.");
  } else if (u.protocol !== "https:") {
    throw new Error("MITHRIDATE_URL must be http (loopback only) or https.");
  }
  return u.origin;
}

const TOKEN = /^mth_[0-9a-f]{10}_[A-Za-z0-9_-]{20,64}$/;

/** Reads the key from a regular file that only its owner can read. The key is never returned in an error. */
export function readKeyFile(file: string | undefined): string {
  if (!file) throw new Error("MITHRIDATE_MCP_KEY_FILE is not set. Point it at a file (mode 0600) that holds an analyst key.");
  let fd: number;
  try { fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW); } catch { throw new Error("MITHRIDATE_MCP_KEY_FILE cannot be opened (it must exist and must not be a symbolic link)."); }
  try {
    const st = fs.fstatSync(fd);
    if (!st.isFile()) throw new Error("MITHRIDATE_MCP_KEY_FILE is not a regular file.");
    if ((st.mode & 0o077) !== 0) throw new Error(`MITHRIDATE_MCP_KEY_FILE has mode ${(st.mode & 0o777).toString(8)}; it must be 0600 (no access for group or others). Run: chmod 600 <file>`);
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) throw new Error("MITHRIDATE_MCP_KEY_FILE is not owned by the user running this server.");
    if (st.size > 512) throw new Error("MITHRIDATE_MCP_KEY_FILE is too large to hold one key.");
    const token = fs.readFileSync(fd, "utf8").trim();
    if (!TOKEN.test(token)) throw new Error("MITHRIDATE_MCP_KEY_FILE does not hold a Mithridate key (expected one token, mth_...).");
    return token;
  } finally {
    fs.closeSync(fd);
  }
}

/** Refuses key material in the environment or on the command line, before anything is read. */
export function loadConfig(env: NodeJS.ProcessEnv, argv: string[]): Config {
  if (argv.length > 0) throw new Error("This server takes no arguments. A key must never be on the command line: put it in the file named by MITHRIDATE_MCP_KEY_FILE.");
  for (const name of ["MITHRIDATE_MCP_KEY", "MITHRIDATE_KEY", "MITHRIDATE_API_KEY"]) {
    if (env[name]) throw new Error(`${name} is set. A key is never accepted as an environment value: put it in the file named by MITHRIDATE_MCP_KEY_FILE.`);
  }
  const url = parseServiceUrl(env.MITHRIDATE_URL);
  const keyFile = env.MITHRIDATE_MCP_KEY_FILE;
  readKeyFile(keyFile); // validate now so a bad file stops startup; the key is read again by the client
  return { url, keyFile: keyFile! };
}
