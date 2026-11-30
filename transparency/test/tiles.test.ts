import { describe, expect, it } from "vitest";
import { utf8ToBytes } from "../src/bytes.ts";
import { entriesPath, entryBundle, indexPath, parseEntryBundle, rootFromTiles, tilePath, tilesForSize, hashTile } from "../src/tiles.ts";
import { treeOf } from "./helpers.ts";

describe("tlog-tiles", () => {
  it("encodes tile index paths per the spec", () => {
    expect(indexPath(0)).toBe("000");
    expect(indexPath(67)).toBe("067");
    expect(indexPath(1234067)).toBe("x001/x234/067");
    expect(tilePath(0, 1)).toBe("tile/0/001");
    expect(tilePath(2, 5, 17)).toBe("tile/2/005.p/17");
    expect(entriesPath(1234, 255)).toBe("tile/entries/x001/234.p/255");
  });
  it("entry bundles round-trip", () => {
    const e = [utf8ToBytes("a"), new Uint8Array(0), utf8ToBytes("hello")];
    expect(parseEntryBundle(entryBundle(e))).toEqual(e);
    expect(() => parseEntryBundle(new Uint8Array([0, 5, 1]))).toThrow();
  });
  it("a client reads only the listed tiles and rebuilds the root, for awkward sizes", () => {
    const t = treeOf(700);
    for (const n of [1, 2, 3, 255, 256, 257, 511, 513, 699, 700]) {
      const listed = new Set(tilesForSize(n).map((x) => tilePath(x.level, x.index, x.width)));
      const root = rootFromTiles(n, (l, i, w) => {
        expect(listed.has(tilePath(l, i, w)), `unlisted tile ${tilePath(l, i, w)}`).toBe(true);
        return hashTile(t, l, i, w);
      });
      expect(root).toEqual(t.root(n));
    }
  });
});
