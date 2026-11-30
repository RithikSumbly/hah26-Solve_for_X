// A small reduced ordered binary decision diagram (ROBDD) package. The product search reads a
// field's condition as a boolean function of its machines' acceptance; as a BDD that function is
// canonical, so a condition that is false whatever the machines say (a value set and its own
// complement, or any other propositional contradiction) is recognised at once, and a product state
// whose settled machines (accepting forever, or never again) already force the function to false is
// pruned exactly.

export const BDD_FALSE = 0;
export const BDD_TRUE = 1;

export class Bdd {
  private readonly v: number[] = [Infinity, Infinity];
  private readonly lo: number[] = [0, 1];
  private readonly hi: number[] = [0, 1];
  private readonly uniq = new Map<string, number>();
  private readonly andMemo = new Map<string, number>();
  private readonly notMemo = new Map<number, number>();

  /** Number of nodes created (both terminals included). */
  get size(): number {
    return this.v.length;
  }

  private mk(x: number, l: number, h: number): number {
    if (l === h) return l;
    const key = `${x},${l},${h}`;
    let n = this.uniq.get(key);
    if (n === undefined) {
      n = this.v.length;
      this.v.push(x);
      this.lo.push(l);
      this.hi.push(h);
      this.uniq.set(key, n);
    }
    return n;
  }

  variable(i: number): number {
    return this.mk(i, BDD_FALSE, BDD_TRUE);
  }

  not(u: number): number {
    if (u === BDD_FALSE) return BDD_TRUE;
    if (u === BDD_TRUE) return BDD_FALSE;
    let r = this.notMemo.get(u);
    if (r === undefined) {
      r = this.mk(this.v[u]!, this.not(this.lo[u]!), this.not(this.hi[u]!));
      this.notMemo.set(u, r);
    }
    return r;
  }

  and(a: number, b: number): number {
    if (a === BDD_FALSE || b === BDD_FALSE) return BDD_FALSE;
    if (a === BDD_TRUE) return b;
    if (b === BDD_TRUE || a === b) return a;
    const key = a < b ? `${a},${b}` : `${b},${a}`;
    let r = this.andMemo.get(key);
    if (r !== undefined) return r;
    const va = this.v[a]!;
    const vb = this.v[b]!;
    const x = Math.min(va, vb);
    const [al, ah] = va === x ? [this.lo[a]!, this.hi[a]!] : [a, a];
    const [bl, bh] = vb === x ? [this.lo[b]!, this.hi[b]!] : [b, b];
    r = this.mk(x, this.and(al, bl), this.and(ah, bh));
    this.andMemo.set(key, r);
    return r;
  }

  or(a: number, b: number): number {
    return this.not(this.and(this.not(a), this.not(b)));
  }

  /**
   * Fix some variables: fixed(i) is 1 (true), 2 (false) or 0 (free). Memoised per call through the
   * caller's map, so a status vector shared by many product states costs one walk.
   */
  restrict(u: number, fixed: readonly number[]): number {
    const memo = new Map<number, number>();
    const go = (n: number): number => {
      if (n <= BDD_TRUE) return n;
      const got = memo.get(n);
      if (got !== undefined) return got;
      const f = fixed[this.v[n]!] ?? 0;
      const r = f === 1 ? go(this.hi[n]!) : f === 2 ? go(this.lo[n]!) : this.mk(this.v[n]!, go(this.lo[n]!), go(this.hi[n]!));
      memo.set(n, r);
      return r;
    };
    return go(u);
  }

  /**
   * The cheapest way to reach true: over every path from u to the true terminal, the sum of
   * costTrue[i] for each variable the path sets true and costFalse[i] for each it sets false
   * (variables a path skips cost nothing). With per-machine distances as costs this guides the
   * product search by the condition's exact boolean structure, not by its syntax.
   */
  cheapestTrue(u: number, costTrue: readonly number[], costFalse: readonly number[]): number {
    const memo = new Map<number, number>();
    const go = (n: number): number => {
      if (n === BDD_TRUE) return 0;
      if (n === BDD_FALSE) return Infinity;
      const got = memo.get(n);
      if (got !== undefined) return got;
      const x = this.v[n]!;
      const r = Math.min(costFalse[x]! + go(this.lo[n]!), costTrue[x]! + go(this.hi[n]!));
      memo.set(n, r);
      return r;
    };
    return go(u);
  }

  /** Value under a full assignment. */
  evaluate(u: number, value: readonly boolean[]): boolean {
    let n = u;
    while (n > BDD_TRUE) n = value[this.v[n]!] ? this.hi[n]! : this.lo[n]!;
    return n === BDD_TRUE;
  }
}
