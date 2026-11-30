// How every number on the page is written. Shared by the page (format.ts), the build (scripts/facts.ts)
// and the number check (scripts/check-numbers.ts), so a number is formatted the same way everywhere.
// Plain TypeScript with erasable syntax only: Node runs it directly in the check script.

const nf = new Intl.NumberFormat('en-GB');

/** Whole numbers with thousands separators; "n/a" for anything that is not a finite number. */
export const int = (n: number | null | undefined): string => (n === null || n === undefined || !Number.isFinite(n) ? 'n/a' : nf.format(Math.round(n)));

/**
 * A share as a percentage that never reads as more or less than it is: small values keep two significant
 * digits, values that would round to 100% keep a decimal (645 of 647 is 99.7%, not 100%), and only an exact
 * whole reads 100% or 0%.
 */
export function pct(x: number | null | undefined): string {
  if (x === null || x === undefined || !Number.isFinite(x)) return 'n/a';
  const v = x * 100;
  if (v === 0) return '0%';
  if (v === 100) return '100%';
  if (v >= 99.5) return `${Math.min(99.9, Math.round(v * 10) / 10).toFixed(1)}%`;
  if (v >= 10) return `${v.toFixed(0)}%`;
  if (v >= 1) return `${v.toFixed(1)}%`;
  return `${Number(v.toPrecision(2))}%`;
}

export type NumberFormat = 'int' | 'pct';

export function formatNumber(kind: NumberFormat, n: number): string {
  return kind === 'pct' ? pct(n) : int(n);
}
