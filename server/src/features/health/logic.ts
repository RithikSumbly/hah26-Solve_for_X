/** Pure parts of the health feature: numbers and state rules. No database, no clock of its own. */

export interface Thresholds {
  silent_after_s: number;
  lag_p95_s: number;
  reject_pct: number;
  rule_errors: number;
  rule_error_window_s: number;
  gap_min_events: number;
  canary_silent_s: number;
  failed_intervals: number;
}

export const THRESHOLD_LIMITS: Record<keyof Thresholds, { min: number; max: number; unit: string; says: string }> = {
  silent_after_s: { min: 30, max: 604_800, unit: "s", says: "A sensor with no event for this long (or ten times its usual gap, whichever is longer) is silent." },
  lag_p95_s: { min: 1, max: 604_800, unit: "s", says: "A sensor whose 95th percentile ingest lag is above this is degraded." },
  reject_pct: { min: 1, max: 100, unit: "%", says: "A sensor whose rejected share of the last 24 h is above this is degraded." },
  rule_errors: { min: 1, max: 100_000, unit: "errors", says: "A rule with this many evaluation errors or timeouts inside the window is erroring." },
  rule_error_window_s: { min: 60, max: 604_800, unit: "s", says: "The window the error count is taken over." },
  gap_min_events: { min: 1, max: 100_000_000, unit: "events", says: "A rule that was not evaluated over at least this many arriving events has an evaluation gap." },
  canary_silent_s: { min: 30, max: 604_800, unit: "s", says: "A canary rule's sensor with no heartbeat for this long counts as silent for the canary." },
  failed_intervals: { min: 1, max: 100, unit: "intervals", says: "A sensor whose requests were only rejected for this many job intervals in a row has failed." },
};

export function defaultThresholds(canarySilentS: number): Thresholds {
  return { silent_after_s: 600, lag_p95_s: 300, reject_pct: 5, rule_errors: 3, rule_error_window_s: 3600, gap_min_events: 1, canary_silent_s: canarySilentS, failed_intervals: 3 };
}

export function median(xs: number[]): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  const m = s.length >> 1;
  return s.length % 2 ? s[m]! : (s[m - 1]! + s[m]!) / 2;
}

/** Nearest rank. */
export function percentile(xs: number[], p: number): number | null {
  if (!xs.length) return null;
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.max(0, Math.ceil((p / 100) * s.length) - 1))]!;
}

/** The sensor's `UtcTime` ("2026-01-01 00:00:00.000", UTC) as epoch milliseconds, or null. */
export function utcMs(u: unknown): number | null {
  if (typeof u !== "string") return null;
  const t = Date.parse(/[zZ]$|[+-]\d\d:?\d\d$/.test(u) ? u : `${u.trim().replace(" ", "T")}Z`);
  return Number.isFinite(t) ? t : null;
}

/** Seconds between distinct receive times, newest first input. Events of one request share a time and are one arrival. */
export function arrivalGaps(receivedAtDesc: string[]): number[] {
  const times: number[] = [];
  for (const r of receivedAtDesc) {
    const t = Date.parse(r);
    if (Number.isFinite(t) && times[times.length - 1] !== t) times.push(t);
  }
  const out: number[] = [];
  for (let i = 0; i + 1 < times.length; i++) out.push((times[i]! - times[i + 1]!) / 1000);
  return out;
}

export type SensorState = "healthy" | "degraded" | "silent" | "failed" | "new";

export interface SensorFacts {
  nowMs: number;
  createdMs: number;
  lastSeenMs: number | null;
  medianGapS: number | null;
  lagP95S: number | null;
  rejectPct: number | null;
  failedStreak: number;
}

/** The stated rule. A sensor is late (degraded) after three times its usual gap, but never earlier than 60 s. */
export function sensorState(f: SensorFacts, t: Thresholds): { state: SensorState; reason: string | null } {
  if (f.failedStreak >= t.failed_intervals) return { state: "failed", reason: `Every request was rejected for ${f.failedStreak} intervals in a row and none was accepted.` };
  if (f.lastSeenMs === null) {
    return (f.nowMs - f.createdMs) / 1000 > t.silent_after_s
      ? { state: "silent", reason: `No event since the key was created (${Math.round((f.nowMs - f.createdMs) / 1000)} s ago).` }
      : { state: "new", reason: "No event yet." };
  }
  const idle = (f.nowMs - f.lastSeenMs) / 1000;
  const silentAfter = Math.max(t.silent_after_s, f.medianGapS === null ? 0 : 10 * f.medianGapS);
  if (idle > silentAfter) return { state: "silent", reason: `No event for ${Math.round(idle)} s (silent after ${Math.round(silentAfter)} s).` };
  const why: string[] = [];
  if (f.lagP95S !== null && f.lagP95S > t.lag_p95_s) why.push(`ingest lag p95 ${Math.round(f.lagP95S)} s is above ${t.lag_p95_s} s`);
  if (f.rejectPct !== null && f.rejectPct > t.reject_pct) why.push(`${f.rejectPct.toFixed(1)}% of requests in 24 h were rejected (limit ${t.reject_pct}%)`);
  if (f.medianGapS !== null && idle > Math.max(3 * f.medianGapS, 60)) why.push(`no event for ${Math.round(idle)} s, usually every ${Math.round(f.medianGapS)} s`);
  return why.length ? { state: "degraded", reason: why.join("; ") } : { state: "healthy", reason: null };
}

export type RuleState = "healthy" | "degraded" | "failed";

export function ruleState(f: { quarantined: boolean; gapEvents: number; errorsInWindow: number }, t: Thresholds): { state: RuleState; reason: string | null; kind: "rule_quarantined" | "evaluation_gap" | "rule_erroring" | null } {
  if (f.quarantined) return { state: "failed", reason: "Quarantined: the rule's text, certificate and state no longer agree, so it does not run.", kind: "rule_quarantined" };
  if (f.gapEvents >= t.gap_min_events) return { state: "degraded", reason: `${f.gapEvents} event${f.gapEvents === 1 ? "" : "s"} arrived while the rule was not evaluated.`, kind: "evaluation_gap" };
  if (f.errorsInWindow >= t.rule_errors) return { state: "degraded", reason: `${f.errorsInWindow} evaluation errors or timeouts in the last ${Math.round(t.rule_error_window_s / 60)} min (limit ${t.rule_errors}).`, kind: "rule_erroring" };
  return { state: "healthy", reason: null, kind: null };
}
