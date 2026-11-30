import './styles/base.css';
import { World } from './gl/world';
import type { HeroDir } from './gl/antibody';
import { markSvg } from './gl/antibody-geom';
import { EngineClient } from './engine/client';
import { prefersReducedMotion } from './lib/motion';
import { Director } from './scenes/director';
import { initChrome } from './ui/chrome';
import { Curtain } from './ui/curtain';

const params = new URLSearchParams(location.search);
const dir = (['a', 'b', 'c'].includes(params.get('dir') || '') ? params.get('dir') : 'a') as HeroDir;
const debug = params.has('debug');
const reduced = prefersReducedMotion();
if (reduced) document.documentElement.classList.add('reduced');
// verification only: a hidden browser pane advances CSS transitions only when it paints
if (params.has('still')) document.documentElement.classList.add('still');

// the mark, from the same geometry as the hero
document.getElementById('mark')!.innerHTML = markSvg(64);

const curtain = new Curtain();
const engine = new EngineClient();

let world: World | null = null;
try {
  if (params.has('2d')) throw new Error('2d edition requested'); // check-numbers: allow (the edition's URL flag, console only)
  world = new World(document.getElementById('world') as HTMLCanvasElement, { dir, reduced, debug });
} catch (e) {
  console.warn('[world] falling back to the 2D edition:', (e as Error).message);
  document.documentElement.classList.add('no-gl');
  const fb = document.getElementById('fallback-world')!;
  fb.innerHTML = markSvg(420);
}

const director = new Director(world, engine, { reduced, curtain });
initChrome(world, director);

if (world) {
  world.start();
  requestAnimationFrame(() => document.documentElement.classList.add('gl-ready'));
  if (import.meta.env.DEV && params.get('lab') === 'hero') {
    const w = world;
    void import('./lab').then((m) => m.runLab(w));
  }
}

if (params.has('fps')) {
  const el = document.getElementById('fps')!;
  el.hidden = false;
  setInterval(() => {
    if (world) el.textContent = `${world.fps.toFixed(1)} fps  ${world.qualityLabel}`;
  }, 500);
}

if (debug) {
  (window as unknown as { __mith: unknown }).__mith = { world, engine, director };
}
