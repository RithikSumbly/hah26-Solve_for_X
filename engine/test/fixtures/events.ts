// Test fixtures only. Every event here is hand-written for unit tests, is labelled as a
// fixture in _source, and is never used outside the test suite.
import type { ProcEvent } from "../../src/types.ts";

let n = 0;
export function fx(partial: Partial<ProcEvent> & { CommandLine: string }, label: ProcEvent["_label"] = "benign"): ProcEvent {
  n++;
  return {
    id: partial.id ?? `fixture-${String(n).padStart(4, "0")}`,
    UtcTime: "2026-01-01 00:00:00.000",
    Image: "C:\\Windows\\System32\\cmd.exe",
    _source: "fixture",
    _label: label,
    ...partial,
  };
}

export function rule(detection: string, extra = ""): string {
  return `title: fixture rule
id: 00000000-0000-4000-8000-000000000001
logsource:
  category: process_creation
  product: windows
${extra}detection:
${detection}
`;
}
