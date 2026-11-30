// Hash-chained, append-only ledger. Each entry's hash covers its sequence number, time, kind,
// data and the previous entry's hash, so any edit, deletion or reordering breaks the chain.
import type { LedgerEntry } from "../types.ts";
import { canonicalJson, sha256Hex } from "../util/hash.ts";

export const GENESIS = "0".repeat(64);

function entryHash(e: Omit<LedgerEntry, "hash">): string {
  return sha256Hex(canonicalJson({ seq: e.seq, time: e.time, kind: e.kind, data: e.data, prevHash: e.prevHash }));
}

/** CONTRACT section 4: appendLedger. Appends to `log` and returns the new entry. */
export function appendLedger(log: LedgerEntry[], entry: { kind: string; data: unknown; time?: string }): LedgerEntry {
  const prev = log[log.length - 1];
  const base = {
    seq: prev ? prev.seq + 1 : 0,
    time: entry.time ?? new Date().toISOString(),
    kind: entry.kind,
    data: entry.data,
    prevHash: prev ? prev.hash : GENESIS,
  };
  const e: LedgerEntry = { ...base, hash: entryHash(base) };
  log.push(e);
  return e;
}

export interface LedgerCheck {
  ok: boolean;
  /** Index of the first bad entry, or -1. */
  firstBad: number;
  reason: string;
}

export function verifyLedgerDetailed(log: readonly LedgerEntry[]): LedgerCheck {
  let prevHash = GENESIS;
  for (let i = 0; i < log.length; i++) {
    const e = log[i]!;
    if (e.seq !== i) return { ok: false, firstBad: i, reason: `entry ${i} has sequence number ${e.seq}` };
    if (e.prevHash !== prevHash) return { ok: false, firstBad: i, reason: `entry ${i} does not link to the previous entry` };
    let h: string;
    try {
      h = entryHash(e);
    } catch (err) {
      return { ok: false, firstBad: i, reason: `entry ${i} cannot be hashed: ${(err as Error).message}` };
    }
    if (h !== e.hash) return { ok: false, firstBad: i, reason: `entry ${i} was changed after it was written` };
    prevHash = e.hash;
  }
  return { ok: true, firstBad: -1, reason: `${log.length} entries, chain intact` };
}

/** CONTRACT section 4: verifyLedger. */
export function verifyLedger(log: readonly LedgerEntry[]): boolean {
  return verifyLedgerDetailed(log).ok;
}
