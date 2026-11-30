// A per-event view with a lazily filled lowercase cache, so a ruleset of thousands of rules
// lowercases each field of an event at most once.
//
// Field-length cap. Rules evaluate at most MAX_FIELD_CHARS UTF-16 code units of any field: 32,768,
// one more than the longest command line Windows accepts (32,767), so no real Sysmon event is ever
// cut. A longer field cannot come from CreateProcess; it is crafted or corrupted. It is evaluated on
// its first MAX_FIELD_CHARS units and the cut is recorded (truncatedFields here, and an "oversize"
// finding from scanInjection), so it is reported as a finding, never a silent miss.
import type { ProcEvent } from "../types.ts";
import { PROC_FIELDS } from "../types.ts";

/** Longest field text any rule evaluates (UTF-16 code units). */
export const MAX_FIELD_CHARS = 32768;

/** s cut to MAX_FIELD_CHARS units, never splitting a surrogate pair. */
export function capField(s: string): string {
  if (s.length <= MAX_FIELD_CHARS) return s;
  let end = MAX_FIELD_CHARS;
  const c = s.charCodeAt(end - 1);
  if (c >= 0xd800 && c <= 0xdbff) end--;
  return s.slice(0, end);
}

export class EventView {
  readonly event: ProcEvent;
  private readonly lc: Record<string, string | null> = Object.create(null);
  private readonly sc: Record<string, string | null> = Object.create(null);
  private readonly cut = new Set<string>();

  constructor(event: ProcEvent) {
    this.event = event;
  }

  raw(field: string): unknown {
    return (this.event as unknown as Record<string, unknown>)[field];
  }

  /** String form of a field (at most MAX_FIELD_CHARS units), or null when the field is absent or null. */
  str(field: string): string | null {
    const cached = this.sc[field];
    if (cached !== undefined) return cached;
    const x = (this.event as unknown as Record<string, unknown>)[field];
    let s: string | null = null;
    if (x !== undefined && x !== null) {
      const full = typeof x === "string" ? x : String(x);
      s = capField(full);
      if (s.length < full.length) this.cut.add(field);
    }
    this.sc[field] = s;
    return s;
  }

  lower(field: string): string | null {
    const c = this.lc[field];
    if (c !== undefined) return c;
    const s = this.str(field);
    const l = s === null ? null : s.toLowerCase();
    this.lc[field] = l;
    return l;
  }

  /** Fields read so far whose text was longer than MAX_FIELD_CHARS and was evaluated on its prefix. */
  truncatedFields(): string[] {
    return [...this.cut];
  }
}

const CANON = new Map<string, string>(PROC_FIELDS.map((f) => [f.toLowerCase(), f]));

/** Map a Sigma field name to the event schema's spelling (case-insensitive, as SQL backends are). */
export function resolveField(name: string): { field: string; known: boolean } {
  const c = CANON.get(name.toLowerCase());
  return c ? { field: c, known: true } : { field: name, known: false };
}
