// Node-only file helpers for the CLI. Nothing outside src/cli/ may import node: modules.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { ProcEvent } from "../types.ts";

export const ENGINE_DIR = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");
export const ROOT_DIR = resolve(ENGINE_DIR, "..");
export const DATA_DIR = join(ROOT_DIR, "data");

export function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

export function readJsonl(path: string): ProcEvent[] {
  const text = readFileSync(path, "utf8");
  const out: ProcEvent[] = [];
  let lineNo = 0;
  for (const line of text.split("\n")) {
    lineNo++;
    if (line.trim() === "") continue;
    try {
      out.push(JSON.parse(line) as ProcEvent);
    } catch (e) {
      throw new Error(`${path}:${lineNo}: invalid JSON (${(e as Error).message})`);
    }
  }
  return out;
}

export function listFiles(path: string, ext: string): string[] {
  const st = statSync(path);
  if (st.isFile()) return [path];
  const out: string[] = [];
  const walk = (d: string) => {
    for (const name of readdirSync(d).sort()) {
      const p = join(d, name);
      const s = statSync(p);
      if (s.isDirectory()) walk(p);
      else if (name.endsWith(ext)) out.push(p);
    }
  };
  walk(path);
  return out;
}

export function readRuleFiles(path: string): { path: string; text: string }[] {
  const files = [...listFiles(path, ".yml"), ...listFiles(path, ".yaml").filter((f) => !f.endsWith(".yml"))];
  const base = statSync(path).isDirectory() ? path : dirname(path);
  return files.map((f) => ({ path: relative(base, f), text: readFileSync(f, "utf8") }));
}

export function parseArgs(argv: string[]): { _: string[]; flags: Record<string, string | true> } {
  const _: string[] = [];
  const flags: Record<string, string | true> = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        flags[key] = next;
        i++;
      } else flags[key] = true;
    } else _.push(a);
  }
  return { _, flags };
}

export function flagStr(flags: Record<string, string | true>, key: string, def?: string): string | undefined {
  const v = flags[key];
  if (v === undefined) return def;
  if (v === true) throw new Error(`--${key} needs a value`);
  return v;
}

export function fileExists(p: string): boolean {
  return existsSync(p);
}
