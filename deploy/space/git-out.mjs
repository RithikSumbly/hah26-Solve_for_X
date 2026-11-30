// Shared by build-space.mjs and build-site.mjs: writes files to a fresh directory and makes one local commit. No remote, no push.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const GIT_ENV = Object.fromEntries(Object.entries(process.env).filter(([k]) => !k.startsWith("GIT_")));

/** files: { "README.md": text, ... }. Replaces `out` only when it is empty or carries `marker` in its .git. Returns { head, files }. */
export function writeRepo({ out, root, marker, message, files, fail }) {
  if (out === root || root.startsWith(out + path.sep) || out.startsWith(root + path.sep)) fail("--out must be outside the project directory.");
  let ident = {};
  const git = (args, cwd) => {
    const r = spawnSync("git", args, { cwd, env: { ...GIT_ENV, ...ident }, encoding: "utf8" });
    return { ok: r.status === 0, out: (r.stdout ?? "").trim(), err: (r.stderr ?? "").trim() };
  };
  const name = git(["config", "user.name"], root).out;
  const email = git(["config", "user.email"], root).out;
  if (!name || !email) fail("git user.name and user.email are not set; the commit uses the local git identity.");
  ident = { GIT_AUTHOR_NAME: name, GIT_AUTHOR_EMAIL: email, GIT_COMMITTER_NAME: name, GIT_COMMITTER_EMAIL: email };
  if (fs.existsSync(out)) {
    if (fs.readdirSync(out).length && !fs.existsSync(path.join(out, ".git", marker))) fail(`${out} exists and is not a directory this script made. Remove it or choose another --out.`);
    fs.rmSync(out, { recursive: true, force: true });
  }
  fs.mkdirSync(out, { recursive: true });
  for (const [f, text] of Object.entries(files)) fs.writeFileSync(path.join(out, f), text);
  const hooks = fs.mkdtempSync(path.join(os.tmpdir(), "space-nohooks-"));
  const cfg = ["-c", `core.hooksPath=${hooks}`, "-c", "commit.gpgsign=false", "-c", "core.autocrlf=false", "-c", "core.safecrlf=false"];
  let r = git(["init", "-q", "--template=", "-b", "main", "."], out);
  if (!r.ok) fail(`git init failed: ${r.err}`);
  fs.writeFileSync(path.join(out, ".git", marker), JSON.stringify({ builtAt: new Date().toISOString() }) + "\n");
  r = git([...cfg, "add", "-A", "-f"], out);
  if (r.ok) r = git([...cfg, "commit", "-q", "--no-verify", "-m", message], out);
  fs.rmSync(hooks, { recursive: true, force: true });
  if (!r.ok) fail(`git failed: ${r.err}`);
  if (git(["rev-list", "--all", "--count"], out).out !== "1") fail("the repository does not have exactly one commit.");
  if (git(["remote"], out).out) fail("the repository has a remote; it must have none.");
  const tracked = git(["ls-files"], out).out.split("\n").sort();
  const want = Object.keys(files).sort();
  if (JSON.stringify(tracked) !== JSON.stringify(want)) fail(`the repository holds ${tracked.join(", ")}, expected ${want.join(", ")}.`);
  return { head: git(["rev-parse", "HEAD"], out).out, files: tracked };
}
