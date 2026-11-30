// One ease-out, one spring, one tempo (BRAND.md §4). Every animated value in the site goes through here.

/** cubic-bezier(0.22, 1, 0.36, 1) evaluated by Newton iteration on x. */
export function easeOut(t: number): number {
  if (t <= 0) return 0;
  if (t >= 1) return 1;
  const x1 = 0.22, y1 = 1, x2 = 0.36, y2 = 1;
  const cx = 3 * x1, bx = 3 * (x2 - x1) - cx, ax = 1 - cx - bx;
  const cy = 3 * y1, by = 3 * (y2 - y1) - cy, ay = 1 - cy - by;
  let u = t;
  for (let i = 0; i < 6; i++) {
    const x = ((ax * u + bx) * u + cx) * u - t;
    const dx = (3 * ax * u + 2 * bx) * u + cx;
    if (Math.abs(x) < 1e-5 || Math.abs(dx) < 1e-6) break;
    u -= x / dx;
  }
  u = Math.min(1, Math.max(0, u));
  return ((ay * u + by) * u + cy) * u;
}

/** Critically-damped-ish spring with the brand constants (stiffness 170, damping 26). */
export class Spring {
  value: number;
  target: number;
  velocity = 0;
  constructor(v = 0, public stiffness = 170, public damping = 26) {
    this.value = v;
    this.target = v;
  }
  step(dt: number): number {
    const h = Math.min(dt, 1 / 30);
    const n = Math.max(1, Math.ceil(h / (1 / 240)));
    const s = h / n;
    for (let i = 0; i < n; i++) {
      const f = -this.stiffness * (this.value - this.target) - this.damping * this.velocity;
      this.velocity += f * s;
      this.value += this.velocity * s;
    }
    return this.value;
  }
  snap(v: number) {
    this.value = this.target = v;
    this.velocity = 0;
  }
  get settled(): boolean {
    return Math.abs(this.value - this.target) < 1e-3 && Math.abs(this.velocity) < 1e-3;
  }
}

/** Exponential damping toward a target, frame-rate independent. */
export function damp(current: number, target: number, lambda: number, dt: number): number {
  return target + (current - target) * Math.exp(-lambda * dt);
}

export const BPM = 90;
export const BEAT_MS = 60000 / BPM; // 667 ms

/** Milliseconds from now until the next beat on the shared grid. */
export function msToNextBeat(now = performance.now(), subdivision = 1): number {
  const grid = BEAT_MS / subdivision;
  const next = Math.ceil(now / grid) * grid;
  const d = next - now;
  return d < 4 ? d + grid : d;
}

/** Runs fn on the next beat, so simultaneous product events land together (visually and in sound). */
export function onBeat(fn: () => void, subdivision = 1): number {
  return window.setTimeout(fn, msToNextBeat(performance.now(), subdivision));
}

export const clamp = (x: number, a = 0, b = 1) => (x < a ? a : x > b ? b : x);
export const mix = (a: number, b: number, t: number) => a + (b - a) * t;
export const smoothstep = (a: number, b: number, x: number) => {
  const t = clamp((x - a) / (b - a));
  return t * t * (3 - 2 * t);
};

export function prefersReducedMotion(): boolean {
  const q = new URLSearchParams(location.search).get('motion');
  if (q === 'reduced') return true;
  if (q === 'full') return false;
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

/** Deterministic hash to [0,1) for per-item jitter that never changes between frames. */
export function hash01(s: string | number): number {
  let h = 2166136261 >>> 0;
  const str = String(s);
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619) >>> 0;
  }
  h ^= h >>> 13;
  h = Math.imul(h, 0x5bd1e995) >>> 0;
  h ^= h >>> 15;
  return (h >>> 0) / 4294967296;
}
