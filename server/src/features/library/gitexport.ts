/**
 * Detections as code: the library written into a local Git repository the operator names, one commit per export. Git runs as a
 * binary with an array of arguments (never a shell string), with the user's and the system's git configuration switched off, no
 * hooks, no network and no prompt. It refuses this project's own repository, a directory that is not itself a repository root,
 * and a repository holding changes outside the files the library manages.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { JobError, runJob } from "./run.ts";

export class GitRefusal extends Error {
  readonly status: number;
  readonly code: string;
  constructor(status: number, code: string, message: string) { super(message); this.status = status; this.code = code; }
}

export const MANAGED = ["rules", "certificates", "ads"] as const;
export const MANAGED_FILES = ["INDEX.json", "pack.json"] as const;
const sha256 = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");
export const repoHash = (realDir: string) => sha256(realDir);

const SAFE_ENV = { GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null", GIT_TERMINAL_PROMPT: "0", GIT_OPTIONAL_LOCKS: "0", LC_ALL: "C" };

export async function git(dir: string, args: string[], timeoutMs = 30_000): Promise<{ stdout: string; stderr: string; code: number }> {
  try {
    // The lane is keyed by the export directory, which belongs to one tenant, so one tenant's exports never queue behind another's.
    return await runJob("git", ["-C", dir, "-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false", "-c", "core.fsmonitor=false", ...args], { cwd: dir, timeoutMs, env: SAFE_ENV, tenant: `dir:${repoHash(dir)}` });
  } catch (e) {
    if (e instanceof JobError) throw new GitRefusal(503, "git_unavailable", `Not exported. ${e.message}. An operator checks that git is installed on the service host.`);
    throw e;
  }
}

const within = (parent: string, child: string) => { const r = path.relative(parent, child); return r === "" || (!r.startsWith("..") && !path.isAbsolute(r)); };

export interface Repo { dir: string; branch: string }

/** Validates the repository the operator named and returns its real path and current branch. */
export async function openRepo(named: string, o: { projectRoot: string; allowedRoots: string[]; branch?: string | undefined }): Promise<Repo> {
  if (!path.isAbsolute(named)) throw new GitRefusal(400, "rejected", "Rejected. repo_dir must be an absolute path to a Git repository.");
  let dir: string;
  try { dir = fs.realpathSync(named); if (!fs.statSync(dir).isDirectory()) throw new Error("not a directory"); } catch { throw new GitRefusal(404, "not_found", "Not exported. That directory does not exist. Create the repository with git init first; the service does not."); }
  let project: string;
  try { project = fs.realpathSync(o.projectRoot); } catch { project = o.projectRoot; }
  if (within(project, dir) || within(dir, project)) throw new GitRefusal(403, "own_repository", "Refused. That directory is, or contains, this project's own repository. The library exports only into a separate repository.");
  if (o.allowedRoots.length && !o.allowedRoots.some((r) => { try { return within(fs.realpathSync(r), dir); } catch { return false; } })) throw new GitRefusal(403, "outside_allowed_roots", "Refused. That directory is outside the repository roots an admin allowed (MITHRIDATE_F_LIBRARY_GIT_ROOTS).");
  const top = await git(dir, ["rev-parse", "--show-toplevel"]);
  if (top.code !== 0) throw new GitRefusal(400, "not_a_repository", "Not exported. That directory is not a Git repository. Run git init there first; the service does not.");
  const topReal = fs.realpathSync(top.stdout.trim());
  if (topReal !== dir) throw new GitRefusal(400, "not_repository_root", `Not exported. That directory is inside a repository whose root is another directory. Name the repository root.`);
  if (within(project, topReal) || within(topReal, project)) throw new GitRefusal(403, "own_repository", "Refused. That repository is, or contains, this project's own repository.");
  const cur = await git(dir, ["symbolic-ref", "--short", "-q", "HEAD"]);
  const current = cur.code === 0 ? cur.stdout.trim() : "";
  const want = o.branch;
  if (want !== undefined) {
    if (!/^[A-Za-z0-9][A-Za-z0-9._\/-]{0,99}$/.test(want) || want.includes("..") || want.endsWith("/") || want.endsWith(".lock")) throw new GitRefusal(400, "rejected", "Rejected. The branch name is not a plain Git branch name.");
    if (want !== current) {
      const exists = (await git(dir, ["rev-parse", "--verify", "-q", `refs/heads/${want}`])).code === 0;
      const sw = await git(dir, exists ? ["switch", want] : ["switch", "-c", want]);
      if (sw.code !== 0) throw new GitRefusal(409, "branch_failed", `Not exported. git could not switch to ${want}: ${sw.stderr.trim().split("\n").pop()?.slice(0, 160) ?? ""}.`);
    }
    return { dir, branch: want };
  }
  return { dir, branch: current || "(detached)" };
}

export interface ExportFile { path: string; content: string }

/** Writes the managed files, replacing what the library wrote before, commits them, and returns the commit. */
export async function commitExport(repo: Repo, files: ExportFile[], message: string, author: { name: string; email: string }): Promise<{ commit: string | null; head: string | null; unchanged: boolean; files: { path: string; sha256: string }[] }> {
  const { dir } = repo;
  const staged = await git(dir, ["diff", "--cached", "--name-only"]);
  if (staged.stdout.trim()) throw new GitRefusal(409, "dirty_index", "Not exported. The repository has staged changes. Commit or unstage them first.");
  const managed = (p: string) => (MANAGED as readonly string[]).includes(p.split("/")[0]!) || (MANAGED_FILES as readonly string[]).includes(p);
  const st = await git(dir, ["status", "--porcelain=v1", "-z", "--untracked-files=all"]);
  const stray = st.stdout.split("\0").filter(Boolean).map((e) => e.slice(3)).filter((p) => !managed(p));
  if (stray.length) throw new GitRefusal(409, "dirty_worktree", `Not exported. The repository has changes outside the library's files (${stray.slice(0, 3).join(", ")}${stray.length > 3 ? ", ..." : ""}). Commit or stash them first.`);
  for (const d of MANAGED) fs.rmSync(path.join(dir, d), { recursive: true, force: true });
  for (const f of MANAGED_FILES) fs.rmSync(path.join(dir, f), { force: true });
  for (const f of files) {
    if (!managed(f.path) || f.path.includes("..") || path.isAbsolute(f.path)) throw new Error(`refusing to write ${f.path}`);
    const full = path.join(dir, f.path);
    fs.mkdirSync(path.dirname(full), { recursive: true });
    fs.writeFileSync(full, f.content);
  }
  const add = await git(dir, ["add", "-A", "--", "."]);
  if (add.code !== 0) throw new GitRefusal(502, "git_failed", `Not exported. git add failed: ${add.stderr.trim().split("\n").pop()?.slice(0, 160) ?? ""}.`);
  const head = async () => { const h = await git(dir, ["rev-parse", "-q", "--verify", "HEAD"]); return h.code === 0 ? h.stdout.trim() : null; };
  const list = files.map((f) => ({ path: f.path, sha256: sha256(f.content) }));
  const pending = await git(dir, ["diff", "--cached", "--name-only"]);
  if (!pending.stdout.trim()) return { commit: null, head: await head(), unchanged: true, files: list };
  const c = await git(dir, ["-c", `user.name=${author.name}`, "-c", `user.email=${author.email}`, "commit", "-q", "-m", message], 60_000);
  if (c.code !== 0) throw new GitRefusal(502, "git_failed", `Not exported. git commit failed: ${(c.stderr || c.stdout).trim().split("\n").pop()?.slice(0, 160) ?? ""}.`);
  const sha = await head();
  return { commit: sha, head: sha, unchanged: false, files: list };
}

export async function recentCommits(dir: string, n = 10): Promise<string[]> {
  const r = await git(dir, ["log", `-n${n}`, "--format=%H"]);
  return r.code === 0 ? r.stdout.split("\n").filter(Boolean) : [];
}
