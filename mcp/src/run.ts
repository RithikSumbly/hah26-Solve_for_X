// Child processes: arguments are always an array (never a shell string), every run has a timeout, and the
// environment is reduced to what the child needs. Nothing a child prints goes to our stdout.
import { execFile } from "node:child_process";

export interface RunResult { code: number | null; stdout: string; stderr: string; timedOut: boolean; spawnError: string | null }

export function run(cmd: string, args: string[], opts: { cwd: string; timeoutMs: number; maxBytes?: number }): Promise<RunResult> {
  const env: NodeJS.ProcessEnv = {};
  for (const k of ["PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "UV_CACHE_DIR", "UV_PYTHON", "UV_OFFLINE"]) if (process.env[k] !== undefined) env[k] = process.env[k];
  return new Promise((resolve) => {
    execFile(cmd, args, { cwd: opts.cwd, env, timeout: opts.timeoutMs, killSignal: "SIGKILL", maxBuffer: opts.maxBytes ?? 8 * 1024 * 1024, encoding: "utf8", shell: false, windowsHide: true }, (err, stdout, stderr) => {
      if (!err) return resolve({ code: 0, stdout, stderr, timedOut: false, spawnError: null });
      const e = err as NodeJS.ErrnoException & { killed?: boolean; code?: number | string; signal?: string };
      const timedOut = e.killed === true && e.signal === "SIGKILL";
      const spawnError = typeof e.code === "string" ? e.code : null;
      resolve({ code: typeof e.code === "number" ? e.code : null, stdout: stdout ?? "", stderr: stderr ?? "", timedOut, spawnError });
    });
  });
}

export const NODE_ARGS = ["--disable-warning=ExperimentalWarning"];
