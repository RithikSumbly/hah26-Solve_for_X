// C2SP tlog-tiles: static, cacheable hash tiles (height 8, so 256 hashes per full tile) and entry
// bundles. Lets a client rebuild a root, and fetch proofs, from plain files with no log API.
import { concat, equalBytes } from "./bytes.ts";
import { hashChildren, emptyRoot, type Hash, type TreeHasher } from "./merkle.ts";

export const TILE_HEIGHT = 8;
export const TILE_WIDTH = 1 << TILE_HEIGHT;

/** Tile index path: 1234067 -> "x001/x234/067" (three-digit groups, all but the last prefixed with x). */
export function indexPath(n: number): string {
  if (!Number.isInteger(n) || n < 0) throw new Error("bad tile index");
  let s = String(n).padStart(3, "0");
  const groups: string[] = [];
  while (s.length > 3) { groups.unshift(s.slice(-3)); s = s.slice(0, -3); }
  groups.unshift(s.padStart(3, "0"));
  return groups.map((g, i) => (i < groups.length - 1 ? "x" + g : g)).join("/");
}

/** "tile/<level>/<index path>" with ".p/<width>" appended for a partial tile (width 1..255). */
export function tilePath(level: number, index: number, width: number = TILE_WIDTH): string {
  if (level < 0 || level > 63 || width < 1 || width > TILE_WIDTH) throw new Error("bad tile coordinates");
  return `tile/${level}/${indexPath(index)}${width < TILE_WIDTH ? `.p/${width}` : ""}`;
}
export function entriesPath(index: number, width: number = TILE_WIDTH): string {
  return `tile/entries/${indexPath(index)}${width < TILE_WIDTH ? `.p/${width}` : ""}`;
}

export interface TileCoord { level: number; index: number; width: number }

/** Every tile (full and the rightmost partial one per level) that exists for a tree of `size` leaves. */
export function tilesForSize(size: number): TileCoord[] {
  const out: TileCoord[] = [];
  for (let level = 0; ; level++) {
    const nodes = Math.floor(size / 2 ** (level * TILE_HEIGHT));
    if (nodes === 0) break;
    const full = Math.floor(nodes / TILE_WIDTH);
    for (let i = 0; i < full; i++) out.push({ level, index: i, width: TILE_WIDTH });
    if (nodes % TILE_WIDTH) out.push({ level, index: full, width: nodes % TILE_WIDTH });
  }
  return out;
}

/** The bytes of one hash tile: `width` consecutive hashes at tree level 8*level, starting at index*256. */
export function hashTile(tree: TreeHasher, level: number, index: number, width: number = TILE_WIDTH): Uint8Array {
  const span = 2 ** (level * TILE_HEIGHT);
  const parts: Uint8Array[] = [];
  for (let i = 0; i < width; i++) {
    const start = (index * TILE_WIDTH + i) * span;
    parts.push(tree.hash(start, start + span));
  }
  return concat(...parts);
}

/** Entry bundle: each entry as a 2-byte big-endian length then the entry bytes. */
export function entryBundle(entries: Uint8Array[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const e of entries) {
    if (e.length > 0xffff) throw new Error("entry too large for a tile entry bundle");
    parts.push(new Uint8Array([e.length >> 8, e.length & 255]), e);
  }
  return concat(...parts);
}
export function parseEntryBundle(b: Uint8Array): Uint8Array[] {
  const out: Uint8Array[] = [];
  let o = 0;
  while (o < b.length) {
    if (o + 2 > b.length) throw new Error("truncated entry bundle");
    const n = (b[o]! << 8) | b[o + 1]!;
    o += 2;
    if (o + n > b.length) throw new Error("truncated entry bundle");
    out.push(b.slice(o, o + n));
    o += n;
  }
  return out;
}

/** Fetches a tile's bytes by coordinates; supplied by the caller (fetch, files, cache). */
export type TileReader = (level: number, index: number, width: number) => Uint8Array;

/**
 * Recompute the root of the tree of `size` leaves from tiles alone, as a client with only static
 * files would. Reads the tiles tilesForSize(size) lists, never anything else.
 */
export function rootFromTiles(size: number, read: TileReader): Hash {
  if (size === 0) return emptyRoot();
  const nodeCount = (level: number) => Math.floor(size / 2 ** level);
  const cache = new Map<string, Hash[]>();
  const tile = (level: number, index: number): Hash[] => {
    const key = `${level}/${index}`;
    let t = cache.get(key);
    if (!t) {
      const have = nodeCount(level * TILE_HEIGHT);
      const width = Math.min(TILE_WIDTH, have - index * TILE_WIDTH);
      const raw = read(level, index, width);
      if (raw.length !== width * 32) throw new Error(`tile ${tilePath(level, index, width)} has the wrong length`);
      t = Array.from({ length: width }, (_, i) => raw.slice(i * 32, i * 32 + 32));
      cache.set(key, t);
    }
    return t;
  };
  // Node (level, i) for any complete subtree inside the tree.
  const node = (level: number, i: number): Hash => {
    const tl = Math.floor(level / TILE_HEIGHT);
    const h = level - tl * TILE_HEIGHT;
    if (h === 0) return tile(tl, Math.floor(i / TILE_WIDTH))[i % TILE_WIDTH]!;
    return hashChildren(node(level - 1, 2 * i), node(level - 1, 2 * i + 1));
  };
  // The tree hash folds the complete subtrees named by the bits of `size`, right to left.
  let acc: Hash | null = null;
  let offset = size;
  for (let level = 0; 2 ** level <= size; level++) {
    if (Math.floor(size / 2 ** level) % 2 === 0) continue;
    // subtree of 2^level leaves ending at `offset`
    offset -= 2 ** level;
    const n = node(level, offset / 2 ** level);
    acc = acc === null ? n : hashChildren(n, acc);
  }
  return acc!;
}

export { equalBytes };
