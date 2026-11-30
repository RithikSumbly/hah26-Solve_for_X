// Pure helpers. No Web Audio, no DOM, no side effects: safe to import anywhere.

export const dbToGain = (db: number): number => Math.pow(10, db / 20);
export const mtof = (m: number): number => 440 * Math.pow(2, (m - 69) / 12);
export const clamp = (x: number, a: number, b: number): number => Math.min(b, Math.max(a, x));

export type Rnd = () => number;

export function mulberry32(seed: number): Rnd {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

export const between = (r: Rnd, a: number, b: number): number => a + (b - a) * r();

/** Round robin that never repeats the previous pick and reshuffles each lap. */
export class RoundRobin {
  private order: number[] = [];
  private last = -1;
  constructor(private n: number, private rnd: Rnd) {}
  next(): number {
    if (this.n <= 1) return 0;
    if (this.order.length === 0) {
      const o = Array.from({ length: this.n }, (_, i) => i);
      for (let i = o.length - 1; i > 0; i--) {
        const j = Math.floor(this.rnd() * (i + 1));
        [o[i], o[j]] = [o[j], o[i]];
      }
      if (o[0] === this.last) o.push(o.shift() as number);
      this.order = o;
    }
    this.last = this.order.shift() as number;
    return this.last;
  }
}

/** Never the same kind twice in a row. */
export function pickDifferent<T>(kinds: readonly T[], last: T | undefined, rnd: Rnd): T {
  const pool = kinds.filter((k) => k !== last);
  return pool[Math.floor(rnd() * pool.length)];
}

export class Cooldowns {
  private t = new Map<string, number>();
  ok(key: string, now: number, ms: number): boolean {
    const prev = this.t.get(key);
    if (prev !== undefined && now - prev < ms / 1000) return false;
    this.t.set(key, now);
    return true;
  }
}

export class VoiceLimiter {
  private n = new Map<string, number>();
  take(key: string, max: number): boolean {
    const c = this.n.get(key) ?? 0;
    if (c >= max) return false;
    this.n.set(key, c + 1);
    return true;
  }
  release(key: string): void {
    this.n.set(key, Math.max(0, (this.n.get(key) ?? 1) - 1));
  }
}

/** Next grid time at or after t (grid anchored at origin, step in seconds). */
export function nextGrid(t: number, origin: number, step: number): number {
  const k = Math.ceil((t - origin) / step - 1e-6);
  return origin + Math.max(0, k) * step;
}

/** Soft ceiling: linear to knee, then tanh to ceiling. Max |y| = ceiling. */
export function softCeilingCurve(n: number, ceiling: number, knee: number) {
  const c = new Float32Array(n);
  const room = ceiling - knee;
  for (let i = 0; i < n; i++) {
    const x = (i / (n - 1)) * 2 - 1;
    const a = Math.abs(x);
    const y = a <= knee ? a : knee + room * Math.tanh((a - knee) / room);
    c[i] = Math.sign(x) * y;
  }
  return c;
}

/** Half-sine envelope. Two of these overlapped by 50% sum to constant power. */
export function halfSine(n: number) {
  const c = new Float32Array(n);
  for (let i = 0; i < n; i++) c[i] = Math.sin((Math.PI * i) / (n - 1));
  return c;
}

/** Equal-power crossfade gains at position p in 0..1 (out, in). */
export function equalPower(p: number): [number, number] {
  return [Math.cos((p * Math.PI) / 2), Math.sin((p * Math.PI) / 2)];
}

/** Brown-ish noise for the synthesised fallback bed (smoothed, DC removed). */
export function brownNoise(n: number, rnd: Rnd) {
  const o = new Float32Array(n);
  let y = 0;
  let m = 0;
  for (let i = 0; i < n; i++) {
    y = (y + (rnd() * 2 - 1) * 0.02) / 1.0004;
    o[i] = y;
    m += y;
  }
  m /= n;
  let pk = 1e-9;
  for (let i = 0; i < n; i++) {
    o[i] -= m;
    pk = Math.max(pk, Math.abs(o[i]));
  }
  for (let i = 0; i < n; i++) o[i] /= pk;
  return o;
}
