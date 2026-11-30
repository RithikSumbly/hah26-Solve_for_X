// Injection findings: the engine's own scanner (engine/src/inject.ts, scanInjection) run on text we hold, and a
// mapper for the findings the service already stored with its events. Finding excerpts are attacker text.
import path from "node:path";
import { pathToFileURL } from "node:url";
import { FINDINGS_MAX, Trunc, arr, obj, str } from "./util.ts";

export interface Finding {
  event_id: string | null;
  field: string | null;
  pattern: string | null;
  kind: string | null;
  description: string | null;
  untrusted: { excerpt: string };
}

type Scanner = (e: Record<string, unknown>) => unknown[];
const cache = new Map<string, Promise<Scanner | null>>();

function loadScanner(engineDir: string): Promise<Scanner | null> {
  let p = cache.get(engineDir);
  if (!p) {
    p = import(pathToFileURL(path.join(engineDir, "src", "inject.ts")).href).then(
      (m: { scanInjection?: Scanner }) => (typeof m.scanInjection === "function" ? m.scanInjection : null),
      () => null,
    );
    cache.set(engineDir, p);
  }
  return p;
}

export function mapFindings(raw: unknown[], t: Trunc, where: string, eventId?: string): Finding[] {
  return t.list(`${where} injection findings`, raw, FINDINGS_MAX).map((f) => {
    const o = obj(f);
    return {
      event_id: str(o.eventId) ?? eventId ?? null,
      field: str(o.field) === null ? null : t.str(`${where}.field`, o.field, 80),
      pattern: str(o.pattern) === null ? null : t.str(`${where}.pattern`, o.pattern, 120),
      kind: str(o.kind) === null ? null : t.str(`${where}.kind`, o.kind, 60),
      description: str(o.description) === null ? null : t.str(`${where}.description`, o.description, 300),
      untrusted: { excerpt: t.str(`${where}.excerpt`, o.excerpt, 300) },
    };
  });
}

/** Scans free text (a report, a rule's YAML) as the CommandLine of a pseudo event, the way the service does. */
export async function scanText(engineDir: string, text: string, label: string, t: Trunc): Promise<{ findings: Finding[]; scanner: "engine" | "unavailable" }> {
  const scan = await loadScanner(engineDir);
  if (!scan) return { findings: [], scanner: "unavailable" };
  try {
    const raw = scan({ id: label, UtcTime: "", Image: "", CommandLine: text.slice(0, 200_000), _source: "mcp-text", _label: "unknown" });
    return { findings: mapFindings(arr(raw), t, label, label), scanner: "engine" };
  } catch {
    return { findings: [], scanner: "unavailable" };
  }
}
