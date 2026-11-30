// Hooks into the world for the scenes. Every hook is a no-op when there is no world (the 2D edition, a lost
// context), so callers never need to check. Coordinates are css px in the viewport (clientX/clientY space).
//
//   ripple(x, y, strength = 1)
//     A travelling wave through the plasma from (x, y): the crest lenses and catches light, the trough
//     darkens, the cells ride it out and back. It runs at a steady pace to the farthest corner, so it crosses
//     a phone as visibly as a desktop (about 2.4 s at 375x812 from the centre, 3.2 s at 1440x900). strength 1
//     is the bind's wave; 0.3 to 0.5 is a quiet stir. Holds nothing still. Reduced motion: no wave.
//
//   bind(x, y)
//     The one loud moment: the bind's ripple from (x, y) plus the beat of stillness (plasma, cells and every
//     shader's own life hold for 667 ms; only the gold closing and the ripple move). Same as world.bind.
//
//   dissolve(id | YInstance | Cell, opts?) -> boolean
//     A losing candidate dissolves into the plasma: pearl at falling opacity (no red), its matter released
//     as a slow pearl-blush current. Pass the candidate's YInstance itself, or an id registered with
//     track(id, inst), or a cell's event id (that cell erodes and a new one drifts in elsewhere).
//     opts: { ms = 1600, done?: () => void }. Returns false if nothing matched. The world drives the
//     instance's dissolve and alpha until done (it overrides tdissolve easing for that time).
//
//   revive(inst)
//     A dissolved candidate stays invisible (matched by its geometry) until revived.
//
//   track(id, inst) / untrack(id)
//     Register a YInstance under an id (e.g. the engine's candidate id) so dissolve(id) can find it.
//
//   stage(geom, opts?) -> { hero: {x, y, scale, angle}, body: {x, y, r}, bindAt: [x, y] }
//     Placement for the hero antibody and the cyan body so the bind happens at screen centre (or at
//     opts.cx, opts.cy). Feed hero.* to the hero's tx/ty/tscale/angle and body.* to the attack's
//     tx/ty/tr, then call bind(...bindAt). opts.height: the hero's height in css px (default 46% of the
//     viewport height; on phones the smaller of 62% of the width and 34% of the height).
//
// Usage from a scene:  import * as gl from '../gl/hooks';  gl.ripple(x, y, 0.4);  gl.dissolve(c.inst);
//
//   plasmaLift(k = 1)
//     Overall plasma brightness multiplier (1 = the tuned default; A can drop it to ~0.8 under dense copy).

import type { World, Cell } from './world';
import type { YInstance } from './antibody';
import type { YGeometry } from './antibody-geom';

let W: World | null = null;
const tracked = new Map<string, YInstance>();

/** Called by World's constructor. */
export function attachWorld(w: World) { W = w; }
export function world(): World | null { return W; }

export function ripple(x: number, y: number, strength = 1) { W?.rippleAt(x, y, strength); }

export function bind(x: number, y: number) { W?.bind(x, y); }

export function track(id: string, inst: YInstance) { tracked.set(id, inst); }
export function untrack(id: string) { tracked.delete(id); }

/** Bring a dissolved candidate's geometry back (a dissolved one stays gone, whatever alpha the scene sets). */
export function revive(inst: YInstance) { W?.revive(inst); }

export function dissolve(target: string | YInstance | Cell, opts: { ms?: number; done?: () => void } = {}): boolean {
  if (!W) return false;
  let inst: YInstance | undefined;
  let cell: Cell | undefined;
  if (typeof target === 'string') {
    inst = tracked.get(target);
    if (!inst) cell = W.cellById(target);
  } else if ('geom' in target) inst = target;
  else cell = target;
  if (inst) {
    // ys are in css px in the director (the world scales them at draw time)
    W.dissolveThing({ inst }, inst.x, inst.y, opts.ms, opts.done);
    if (typeof target === 'string') untrack(target);
    return true;
  }
  if (cell) { W.dissolveThing({ cell }, cell.x, cell.y, opts.ms, opts.done); return true; }
  return false;
}

export function stage(geom: YGeometry, opts: { cx?: number; cy?: number; height?: number } = {}) {
  const vw = W ? W.cssW : window.innerWidth, vh = W ? W.cssH : window.innerHeight;
  const phone = Math.min(vw, vh) < 560;
  const cx = opts.cx ?? vw / 2, cy = opts.cy ?? vh / 2;
  const height = opts.height ?? (phone ? Math.min(vw * 0.62, vh * 0.34) : vh * 0.46);
  const scale = height / 1.15;
  const angle = 0;
  const [tx, ty] = geom.tipRight;
  // the body sits just beyond the right paratope; the bind point is between them
  const r = phone ? 16 : 22;
  const off: [number, number] = phone ? [12, -10] : [22, -18];
  const bindAt: [number, number] = [cx, cy];
  const tipX = cx - off[0] * 0.5, tipY = cy - off[1] * 0.5;
  const hero = { x: tipX - tx * scale, y: tipY + ty * scale, scale, angle };
  const body = { x: tipX + off[0], y: tipY + off[1], r };
  return { hero, body, bindAt };
}

export function plasmaLift(k = 1) { if (W) W.plasmaLift = Math.max(0.4, Math.min(1.4, k)); }
