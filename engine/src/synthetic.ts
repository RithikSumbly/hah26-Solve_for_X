// Synthetic events (simulated from a threat-intelligence report) must never be benign evidence or
// enter a number measured on real data. These checks are shared by createContext, the holdout guard
// and the intel pipeline.
import type { ProcEvent } from "./types.ts";

/** True for an event simulated from a report. Clearing _synthetic is not enough: the source prefix and _tdo give it away. */
export function isSyntheticEvent(e: ProcEvent): boolean {
  return e._synthetic === true || e._tdo !== undefined || e._source.startsWith("synthetic:");
}

/** Throws when a synthetic event is in a set that real-data numbers are measured on. */
export function assertNoSynthetic(events: readonly ProcEvent[], where: string): void {
  const bad = events.find(isSyntheticEvent);
  if (bad) throw new Error(`${where}: event ${bad.id} is synthetic (simulated from a report); synthetic events never enter a benign set or a measurement on real data`);
}
