// The list of "known Windows executables" a report line may start with. Built from the Image
// basenames of real events (the benign and attack corpus) and from the Image values SigmaHQ
// rules look for. Pure functions: the CLI reads the files.
import { parse as parseYaml } from "yaml";

export function baseName(path: string): string {
  const s = path.replace(/^["']|["']$/g, "");
  const i = Math.max(s.lastIndexOf("\\"), s.lastIndexOf("/"));
  return (i >= 0 ? s.slice(i + 1) : s).toLowerCase();
}

const EXE_RX = /^[a-z0-9_.+\- ]+\.(exe|com|scr|cpl)$/;

export function exeFromImages(images: Iterable<string>, into: Set<string> = new Set()): Set<string> {
  for (const im of images) {
    const b = baseName(im);
    if (EXE_RX.test(b) && !b.includes(" ")) into.add(b);
  }
  return into;
}

function walk(node: unknown, key: string | null, out: string[]): void {
  if (Array.isArray(node)) {
    for (const x of node) walk(x, key, out);
  } else if (node && typeof node === "object") {
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, k, out);
  } else if (typeof node === "string" && key !== null && /^Image(\||$)/.test(key)) {
    out.push(node);
  }
}

/** Image values (endswith, equals, contains) from Sigma rule texts; rules that fail to parse as YAML are skipped. */
export function exeFromSigma(ruleTexts: Iterable<string>, into: Set<string> = new Set()): Set<string> {
  for (const text of ruleTexts) {
    let doc: unknown;
    try {
      doc = parseYaml(text);
    } catch {
      continue;
    }
    const det = (doc as { detection?: unknown } | null)?.detection;
    if (!det) continue;
    const vals: string[] = [];
    walk(det, null, vals);
    exeFromImages(vals, into);
  }
  return into;
}

/** First token of a command line (quoted or not), as the executable basename with .exe added when it has no extension. */
export function commandExe(command: string): string {
  const t = command.trimStart();
  let tok: string;
  if (t.startsWith('"')) {
    const end = t.indexOf('"', 1);
    tok = end > 0 ? t.slice(1, end) : t.slice(1).split(/\s/)[0]!;
  } else tok = t.split(/\s/)[0]!;
  const b = baseName(tok);
  return /\.[a-z]{3}$/.test(b) ? b : b + ".exe";
}
