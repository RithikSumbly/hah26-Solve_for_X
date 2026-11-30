#!/usr/bin/env node
// Builds the Vercel deployment of the public sandbox's web front: plain static files from one commit of this repository.
//
//   /          the operator console (console/dist), with the public sandbox notice at the top of each page
//   /story/    the story site (site/dist)
//   /v1/*      forwarded by Vercel to the sandbox service on the Hugging Face Space, with the shared edge secret added
//              (Vercel environment variable MITHRIDATE_EDGE_SECRET; the Space holds the same value as a secret)
//
// The browser talks to one origin, so the session cookie, the CSRF check and passkeys work as they do on the service itself.
// The pages carry the same security headers the service sends with its own copy of the console.
//
//   node deploy/vercel/build.mjs [--commit <sha>] [--api https://<space host>] [--out <dir>] [--reset-hours <n>]
//   vercel deploy --prod --cwd <out>
//
// The commit is checked out in a temporary worktree and built from its lockfiles; nothing from the working tree is used.
// <out> (default ../mithridate-vercel.nosync) keeps its .vercel link between runs; everything else in it is rewritten.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(here, "..", "..");
const args = process.argv.slice(2);
const opt = (n) => { const i = args.indexOf(`--${n}`); return i >= 0 ? args[i + 1] : undefined; };
const stop = (s) => { process.stderr.write(`${s}\n`); process.exit(2); };
const run = (cmd, argv, cwd, env = process.env) => execFileSync(cmd, argv, { cwd, env, stdio: ["ignore", "pipe", "pipe"], encoding: "utf8", maxBuffer: 64 << 20 });

const API = (opt("api") ?? "https://celestiallord-mithridate.hf.space").replace(/\/+$/, "");
if (!/^https:\/\/[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$/i.test(API)) stop("--api must be https://<host name> with no path.");
const HOURS = Number(opt("reset-hours") ?? "2");
if (!Number.isInteger(HOURS) || HOURS < 1 || HOURS > 168) stop("--reset-hours must be a whole number from 1 to 168.");
const OUT = path.resolve(opt("out") ?? path.join(ROOT, "..", "mithridate-vercel.nosync"));
if (OUT === ROOT || OUT.startsWith(ROOT + path.sep)) stop("--out must be outside the repository.");
const commit = run("git", ["rev-parse", "--verify", `${opt("commit") ?? "HEAD"}^{commit}`], ROOT).trim();

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "mithridate-vercel-"));
const SRC = path.join(tmp, "src");
const t0 = Date.now();
try {
  run("git", ["worktree", "add", "--detach", "-q", SRC, commit], ROOT);
  const env = { ...process.env, npm_config_fund: "false", npm_config_audit: "false", npm_config_update_notifier: "false" };
  const npm = (sub, ...a) => {
    const t = Date.now();
    try { run("npm", a, path.join(SRC, sub), env); } catch (e) { stop(`npm ${a.join(" ")} failed in ${sub}:\n${String(e.stdout ?? "").split("\n").slice(-25).join("\n")}\n${String(e.stderr ?? "").split("\n").slice(-25).join("\n")}`); }
    process.stdout.write(`  npm ${a.join(" ")} in ${sub}: ${((Date.now() - t) / 1000).toFixed(1)}s\n`);
  };
  // The same steps the Space runs: the console imports the transparency verifier from source; the story site bundles the engine.
  npm("transparency", "ci", "--omit=dev", "--ignore-scripts");
  npm("console", "ci", "--ignore-scripts");
  npm("console", "run", "build");
  npm("engine", "ci", "--ignore-scripts");
  npm("site", "ci", "--ignore-scripts");
  npm("site", "run", "build");

  // The console's own headers and notice, from the service's code at this commit, so both copies match.
  const cs = await import(pathToFileURL(path.join(SRC, "server", "src", "console-static.ts")).href);
  if (typeof cs.CONSOLE_CSP !== "string" || typeof cs.DOCS_CSP !== "string" || typeof cs.bannerHtml !== "function") stop("server/src/console-static.ts no longer exports CONSOLE_CSP, DOCS_CSP and bannerHtml.");
  const every = HOURS === 1 ? "every hour" : `every ${HOURS} hours`;
  const notice = cs.bannerHtml(`Public sandbox: try anything as any of the demo people. It starts fresh ${every}. Please use made-up data.`);

  const pub = path.join(OUT, "public");
  fs.mkdirSync(OUT, { recursive: true });
  for (const name of fs.readdirSync(OUT)) if (name !== ".vercel") fs.rmSync(path.join(OUT, name), { recursive: true, force: true });
  fs.cpSync(path.join(SRC, "console", "dist"), pub, { recursive: true });
  if (fs.existsSync(path.join(pub, "story"))) stop("console/dist has a story folder; it would collide with the story site.");
  fs.cpSync(path.join(SRC, "site", "dist"), path.join(pub, "story"), { recursive: true });
  for (const page of ["index.html", "docs.html"]) {
    const f = path.join(pub, page);
    if (!fs.existsSync(f)) stop(`console/dist has no ${page}.`);
    const html = fs.readFileSync(f, "utf8");
    if (!/<body[^>]*>/i.test(html)) stop(`console/dist/${page} has no <body> tag.`);
    fs.writeFileSync(f, html.replace(/<body[^>]*>/i, (m) => m + notice));
  }

  const IMMUTABLE = "public, max-age=31536000, immutable";
  // As the service sends them with the console (server/src/console-static.ts plus its global headers).
  const CONSOLE = {
    "Content-Security-Policy": cs.CONSOLE_CSP, "Cross-Origin-Opener-Policy": "same-origin", "Cross-Origin-Resource-Policy": "same-origin",
    "X-Frame-Options": "DENY", "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "public, max-age=3600",
  };
  // As the Space serves the story site (deploy/zerogpu/app.py) and as site/vercel.json had them.
  const STORY = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "X-Frame-Options": "DENY", "Cache-Control": "public, max-age=3600" };
  const config = {
    $schema: "https://openapi.vercel.sh/vercel.json",
    framework: null,
    outputDirectory: "public",
    routes: [
      // The API: Vercel forwards it to the service and sets the shared secret (a client-sent value is replaced).
      { src: "^/v1/(.*)$", dest: `${API}/v1/$1`,
        transforms: [{ type: "request.headers", op: "set", target: { key: "x-mithridate-edge" }, args: "$MITHRIDATE_EDGE_SECRET", env: ["MITHRIDATE_EDGE_SECRET"] }] },
      { src: "^/story$", status: 308, headers: { Location: "/story/" } },
      { src: "^/story/(.*)$", headers: STORY, continue: true },
      { src: "^/story/(?:index\\.html)?$", headers: { "Cache-Control": "no-cache" }, continue: true },
      { src: "^/story/assets/(.*)$", headers: { "Cache-Control": IMMUTABLE }, continue: true },
      { src: "^/(?!story/|story$|v1/)(.*)$", headers: CONSOLE, continue: true },
      { src: "^/docs\\.html$", headers: { "Content-Security-Policy": cs.DOCS_CSP }, continue: true },
      { src: "^/(?:index\\.html|docs\\.html)?$", headers: { "Cache-Control": "no-cache" }, continue: true },
      { src: "^/assets/(.*)$", headers: { "Cache-Control": IMMUTABLE }, continue: true },
      { handle: "filesystem" },
    ],
  };
  fs.writeFileSync(path.join(OUT, "vercel.json"), JSON.stringify(config, null, 2) + "\n");
  const count = (d) => fs.readdirSync(d, { withFileTypes: true }).reduce((n, e) => n + (e.isDirectory() ? count(path.join(d, e.name)) : 1), 0);
  process.stdout.write(`Vercel bundle: ${OUT}\n  commit ${commit}, ${count(pub)} files, API forwarded to ${API}, built in ${((Date.now() - t0) / 1000).toFixed(0)}s\n  deploy: vercel deploy --prod --cwd ${JSON.stringify(OUT)}\n`);
} finally {
  try { run("git", ["worktree", "remove", "--force", SRC], ROOT); } catch { /* removed below */ }
  fs.rmSync(tmp, { recursive: true, force: true });
  try { run("git", ["worktree", "prune"], ROOT); } catch { /* nothing to prune */ }
}
