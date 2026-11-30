// What a holdout result means at a customer's volume.
//
// From k false positives on n unique benign holdout events, the 95% one-sided upper bound on the
// per-event false-positive rate: the rule of three (3/n) when k = 0, the exact Clopper-Pearson
// bound when k > 0 (see util/stats.ts). Multiplied by an events-per-day figure it gives an upper
// bound on false alerts per day. It is an upper bound from lab data, not an estimate: shadow mode
// on the customer's own events tightens it.
import { upperBound95 } from "./util/stats.ts";

export const BASE_RATE_VOLUMES = [10_000, 100_000, 1_000_000] as const;

export interface BaseRateProjection {
  eventsPerDay: number;
  /** Upper bound on false alerts per day at this volume, or null when no bound exists (no holdout events). */
  falseAlertsPerDayUpper: number | null;
}

export interface BaseRate {
  /** Unique benign holdout events the rule was run on. */
  events: number;
  hits: number;
  /** 95% upper bound on the false-positive rate per event; null when events is 0. */
  upper95: number | null;
  upper95Method: "rule-of-three" | "clopper-pearson" | "none";
  projections: BaseRateProjection[];
  basis: string;
}

/** Pure: upper bound on false alerts per day at `eventsPerDay` process-creation events per day. */
export function projectBaseRate(hits: number, events: number, eventsPerDay: number): BaseRateProjection & { upper95: number | null; upper95Method: BaseRate["upper95Method"] } {
  if (!Number.isFinite(eventsPerDay) || eventsPerDay < 0) throw new RangeError(`eventsPerDay must be a finite number >= 0, got ${eventsPerDay}`);
  if (!Number.isInteger(hits) || !Number.isInteger(events) || hits < 0 || events < 0 || hits > events) throw new RangeError(`need integers 0 <= hits <= events, got ${hits} of ${events}`);
  const ub = upperBound95(hits, events);
  return { eventsPerDay, falseAlertsPerDayUpper: ub.bound === null ? null : ub.bound * eventsPerDay, upper95: ub.bound, upper95Method: ub.method };
}

export function baseRateOf(holdout: { hits: number; events: number }): BaseRate {
  const ub = upperBound95(holdout.hits, holdout.events);
  return {
    events: holdout.events,
    hits: holdout.hits,
    upper95: ub.bound,
    upper95Method: ub.method,
    projections: BASE_RATE_VOLUMES.map((v) => ({ eventsPerDay: v, falseAlertsPerDayUpper: ub.bound === null ? null : ub.bound * v })),
    basis: "unique benign holdout events (each distinct event counted once, however often it recurs in real traffic)",
  };
}
