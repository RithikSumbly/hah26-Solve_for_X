import { createHash } from "node:crypto";
import type { ProcEvent } from "./engine-adapter.ts";

export class IngestError extends Error {
  readonly line: number;
  constructor(line: number, message: string) {
    super(message);
    this.line = line;
  }
}

const STRING_FIELDS = [
  "UtcTime", "Computer", "ProcessGuid", "Image", "OriginalFileName", "Product", "Company", "Description", "FileVersion",
  "CommandLine", "CurrentDirectory", "User", "IntegrityLevel", "Hashes", "LogonId", "ParentProcessGuid", "ParentImage",
  "ParentCommandLine", "ParentUser",
] as const;
const NUM_FIELDS = ["ProcessId", "ParentProcessId"] as const;

export interface Limits { maxFieldChars: number }

/** A finding the service itself records about an event (as opposed to the engine's injection scan). */
export interface ServiceFinding { kind: "ingest" | "analysis"; pattern: string; field?: string; detail: string; [k: string]: unknown }

export function isRecord(v: unknown): v is Record<string, unknown> {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

/** Pulls a Sysmon EID 1 field bag out of either the normalised schema or a Winlogbeat document. */
function fieldBag(raw: Record<string, unknown>, line: number): Record<string, unknown> {
  const winlog = raw.winlog;
  if (!isRecord(winlog)) return raw; // normalised CONTRACT schema
  const eid = String(winlog.event_id ?? (isRecord(raw.event) ? raw.event.code : "") ?? "");
  if (eid !== "1") throw new IngestError(line, `Rejected. Only Sysmon event ID 1 is read, got ${eid.slice(0, 16) || "none"}.`);
  const data = isRecord(winlog.event_data) ? { ...winlog.event_data } : {};
  const proc = isRecord(raw.process) ? raw.process : {};
  const parent = isRecord(proc.parent) ? proc.parent : {};
  data.UtcTime ??= raw["@timestamp"];
  data.Computer ??= winlog.computer_name ?? (isRecord(raw.host) ? raw.host.name : undefined);
  data.Image ??= proc.executable;
  data.CommandLine ??= proc.command_line;
  data.ParentImage ??= parent.executable;
  data.ParentCommandLine ??= parent.command_line;
  data.ProcessId ??= proc.pid;
  data.ParentProcessId ??= parent.pid;
  return data;
}

export interface Normalized { event: ProcEvent; findings: ServiceFinding[] }

/**
 * Validates and normalises one untrusted record. Labels and ids supplied by the sender are discarded:
 * the server decides _source, _label and id. CommandLine is kept exactly as sent, with two recorded
 * exceptions that never reject the batch (a rejected batch would drop the other events with it):
 *   - a field longer than the cap is cut to the cap, and the cut is a finding (Windows cannot produce
 *     a command line over 32,767 characters, so a longer one was forged);
 *   - broken UTF-16 (a lone surrogate) is replaced with U+FFFD, and the repair is a finding, so stored
 *     text, hashes and signatures all cover the same characters.
 */
export function normalizeEvent(raw: unknown, line: number, lim: Limits, source: string, ordinal: number): Normalized {
  if (!isRecord(raw)) throw new IngestError(line, "Rejected. Each event must be a JSON object.");
  const bag = fieldBag(raw, line);
  const out: Record<string, unknown> = {};
  const findings: ServiceFinding[] = [];
  for (const f of STRING_FIELDS) {
    let v = bag[f];
    if (v === undefined || v === null) continue;
    if (typeof v !== "string") throw new IngestError(line, `Rejected. ${f} must be a string.`);
    if (!v.isWellFormed()) {
      v = v.toWellFormed();
      findings.push({ kind: "ingest", pattern: "ill-formed-unicode", field: f, detail: `Repaired. ${f} held broken UTF-16; lone surrogates were replaced with U+FFFD.` });
    }
    const s = v as string;
    if (s.length > lim.maxFieldChars) {
      findings.push({
        kind: "ingest", pattern: "field-truncated", field: f, original_length: s.length, kept: lim.maxFieldChars,
        original_sha256: createHash("sha256").update(s).digest("hex"),
        detail: `Truncated. ${f} was ${s.length} characters; the first ${lim.maxFieldChars} were kept. Windows does not produce a value this long.`,
      });
      out[f] = s.slice(0, lim.maxFieldChars);
    } else {
      out[f] = s;
    }
  }
  for (const f of NUM_FIELDS) {
    const v = bag[f];
    if (v === undefined || v === null || v === "") continue;
    const n = typeof v === "string" && /^\d{1,10}$/.test(v) ? Number(v) : v;
    if (typeof n !== "number" || !Number.isInteger(n) || n < 0) throw new IngestError(line, `Rejected. ${f} must be a non-negative integer.`);
    out[f] = n;
  }
  for (const f of ["Image", "CommandLine", "UtcTime"] as const) {
    if (typeof out[f] !== "string" || out[f] === "") throw new IngestError(line, `Rejected. ${f} is missing.`);
  }
  const id = createHash("sha256").update(`${source}:${ordinal}`).digest("hex").slice(0, 16);
  return { event: { ...(out as object), id, _source: source, _label: "unknown" } as ProcEvent, findings };
}

/** Splits a request body into raw records. JSON array, single object, or JSON lines. */
export function parseBody(body: unknown, maxEvents: number): unknown[] {
  let records: unknown[];
  if (typeof body === "string") {
    const text = body.trim();
    if (text.startsWith("[")) {
      records = parseJson(text, 1);
      if (!Array.isArray(records)) throw new IngestError(1, "Rejected. Not valid JSON.");
    } else {
      records = [];
      const lines = text.split("\n");
      for (let i = 0; i < lines.length; i++) {
        const l = lines[i]!.trim();
        if (l === "") continue;
        if (records.length >= maxEvents) throw new IngestError(i + 1, `Too many events. Limit is ${maxEvents} per request.`);
        records.push(parseJson(l, i + 1));
      }
    }
  } else if (Array.isArray(body)) {
    records = body;
  } else {
    records = [body];
  }
  if (records.length === 0) throw new IngestError(0, "Rejected. No events in the body.");
  if (records.length > maxEvents) throw new IngestError(0, `Too many events. Limit is ${maxEvents} per request.`);
  return records;
}

function parseJson(text: string, line: number): never[] | any {
  try {
    return JSON.parse(text);
  } catch {
    throw new IngestError(line, "Rejected. Not valid JSON.");
  }
}

/**
 * Behaviour signature used to avoid opening a second response for the same command. Encoded as a JSON
 * array, so no choice of Image and CommandLine can collide with another pair.
 */
export function behaviourSignature(e: Pick<ProcEvent, "Image" | "CommandLine">): string {
  return createHash("sha256").update(JSON.stringify([e.Image.toLowerCase(), e.CommandLine])).digest("hex").slice(0, 32);
}
