// Small exact statistics used by the experiment. No approximations hidden behind names.

/** log of the binomial coefficient, via log-gamma (Lanczos). */
function logGamma(x: number): number {
  const g = 7;
  const c = [
    0.99999999999980993, 676.5203681218851, -1259.1392167224028, 771.32342877765313,
    -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6,
    1.5056327351493116e-7,
  ];
  if (x < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * x)) - logGamma(1 - x);
  x -= 1;
  let a = c[0]!;
  const t = x + g + 0.5;
  for (let i = 1; i < g + 2; i++) a += c[i]! / (x + i);
  return 0.5 * Math.log(2 * Math.PI) + (x + 0.5) * Math.log(t) - t + Math.log(a);
}

function logChoose(n: number, k: number): number {
  return logGamma(n + 1) - logGamma(k + 1) - logGamma(n - k + 1);
}

/** P(X <= k) for X ~ Binomial(n, p). */
export function binomialCdf(k: number, n: number, p: number): number {
  if (p <= 0) return 1;
  if (p >= 1) return k >= n ? 1 : 0;
  let s = 0;
  const lp = Math.log(p);
  const lq = Math.log1p(-p);
  for (let i = 0; i <= k; i++) s += Math.exp(logChoose(n, i) + i * lp + (n - i) * lq);
  return Math.min(1, s);
}

/**
 * One-sided upper confidence bound for a binomial proportion with k events in n trials.
 * k = 0 uses the rule of three (3/n, the usual 95% approximation, as CONTRACT section 5.4 asks);
 * k > 0 uses the exact Clopper-Pearson bound found by bisection on the binomial CDF.
 */
export function upperBound95(k: number, n: number): { bound: number | null; method: "rule-of-three" | "clopper-pearson" | "none" } {
  if (n <= 0) return { bound: null, method: "none" };
  if (k === 0) return { bound: Math.min(1, 3 / n), method: "rule-of-three" };
  if (k >= n) return { bound: 1, method: "clopper-pearson" };
  let lo = k / n;
  let hi = 1;
  for (let i = 0; i < 100; i++) {
    const mid = (lo + hi) / 2;
    if (binomialCdf(k, n, mid) > 0.05) lo = mid;
    else hi = mid;
  }
  return { bound: hi, method: "clopper-pearson" };
}

export function quantile(sorted: readonly number[], q: number): number {
  if (sorted.length === 0) return NaN;
  const pos = (sorted.length - 1) * q;
  const lo = Math.floor(pos);
  const hi = Math.ceil(pos);
  const a = sorted[lo]!;
  const b = sorted[hi]!;
  return a + (b - a) * (pos - lo);
}

export function median(values: readonly number[]): number {
  const s = values.slice().sort((a, b) => a - b);
  return quantile(s, 0.5);
}
