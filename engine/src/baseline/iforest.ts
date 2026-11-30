// Isolation forest (Liu, Ting and Zhou, 2008), implemented here so it is deterministic given a
// seed and has no dependencies. Trees are stored as flat arrays so a fitted forest serialises
// to JSON for the browser.
import { Rng } from "../util/prng.ts";

export interface Tree {
  /** feature index, or -1 for a leaf */
  f: number[];
  /** split threshold, or leaf size */
  t: number[];
  l: number[];
  r: number[];
}

export interface Forest {
  trees: Tree[];
  psi: number;
  features: number;
}

/** Average path length of an unsuccessful BST search over n points: c(n) in the paper. */
export function cFactor(n: number): number {
  if (n <= 1) return 0;
  if (n === 2) return 1;
  const h = Math.log(n - 1) + 0.5772156649015329;
  return 2 * h - (2 * (n - 1)) / n;
}

export function fitForest(data: readonly number[][], opts: { trees?: number; psi?: number; seed: number | string; label?: string }): Forest {
  const nTrees = opts.trees ?? 100;
  const psi = Math.min(opts.psi ?? 256, data.length);
  const dims = data[0]?.length ?? 0;
  const rng = new Rng(opts.seed, `iforest/${opts.label ?? ""}`);
  const limit = Math.ceil(Math.log2(Math.max(psi, 2)));
  const trees: Tree[] = [];
  const indexes = data.map((_, i) => i);
  for (let k = 0; k < nTrees; k++) {
    const sample = rng.sample(indexes, psi);
    const tree: Tree = { f: [], t: [], l: [], r: [] };
    const build = (rows: number[], depth: number): number => {
      const id = tree.f.length;
      tree.f.push(-1);
      tree.t.push(rows.length);
      tree.l.push(-1);
      tree.r.push(-1);
      if (depth >= limit || rows.length <= 1) return id;
      const usable: number[] = [];
      const mins: number[] = [];
      const maxs: number[] = [];
      for (let d = 0; d < dims; d++) {
        let lo = Infinity;
        let hi = -Infinity;
        for (const r of rows) {
          const v = data[r]![d]!;
          if (v < lo) lo = v;
          if (v > hi) hi = v;
        }
        mins.push(lo);
        maxs.push(hi);
        if (hi > lo) usable.push(d);
      }
      if (usable.length === 0) return id;
      const d = rng.pick(usable);
      const split = rng.range(mins[d]!, maxs[d]!);
      const left: number[] = [];
      const right: number[] = [];
      for (const r of rows) (data[r]![d]! < split ? left : right).push(r);
      tree.f[id] = d;
      tree.t[id] = split;
      tree.l[id] = build(left, depth + 1);
      tree.r[id] = build(right, depth + 1);
      return id;
    };
    build(sample, 0);
    trees.push(tree);
  }
  return { trees, psi, features: dims };
}

export function pathLength(tree: Tree, x: readonly number[]): number {
  let node = 0;
  let depth = 0;
  while (tree.f[node]! >= 0) {
    node = x[tree.f[node]!]! < tree.t[node]! ? tree.l[node]! : tree.r[node]!;
    depth++;
  }
  return depth + cFactor(tree.t[node]!);
}

/** Anomaly score s(x) = 2^(-E[h(x)] / c(psi)); about 0.5 for ordinary points, near 1 for isolated ones. */
export function isolationScore(forest: Forest, x: readonly number[]): number {
  let sum = 0;
  for (const t of forest.trees) sum += pathLength(t, x);
  const mean = sum / forest.trees.length;
  return Math.pow(2, -mean / cFactor(forest.psi));
}
