// The site's door to the sound engine (site/src/audio/). Guarded: if the module is absent the site still
// works, silently. Muted by default; the visitor turns it on in the world.
//
// The engine quantises every sound to a 90 BPM eighth-note grid on its AudioContext clock. While sound runs,
// visuals ask the engine for its grid phase (msToNextSlot) and land with the sound as heard; while it is
// muted there is nothing to land with, so they keep the same tempo on the page's own clock.

import { BEAT_MS } from './motion';

interface AudioApi {
  init(opts?: { baseUrl?: string; muted?: boolean }): Promise<void>;
  setMuted(m: boolean): void;
  event(name: string, payload?: object): void;
  pointerStir(speed: number): void;
  hoverCell(): void;
  msToNextSlot?(subdiv?: number, leadMs?: number): number | null;
}

const loaders = import.meta.glob<AudioApi>('../audio/index.ts');
const loader = Object.values(loaders)[0] as (() => Promise<AudioApi>) | undefined;

let api: AudioApi | null = null;
let initialised = false;
let wanted = false;       // the visitor's choice
let hidden = false;
const listeners = new Set<(on: boolean) => void>();

export function soundAvailable(): boolean {
  return !!loader;
}

export function soundOn(): boolean {
  return wanted;
}

export function onSoundChange(fn: (on: boolean) => void): () => void {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

export async function setSound(on: boolean): Promise<void> {
  wanted = on;
  listeners.forEach((l) => l(on));
  if (!loader) return;
  if (on) {
    if (!api) api = await loader();
    if (!initialised) {
      initialised = true;
      try {
        await api.init({ baseUrl: import.meta.env.BASE_URL });
      } catch (e) {
        console.warn('[sound] init failed', e);
      }
      return;
    }
    if (!hidden) api.setMuted(false);
  } else if (api) {
    api.setMuted(true);
  }
}

document.addEventListener('visibilitychange', () => {
  hidden = document.visibilityState === 'hidden';
  if (!api || !initialised) return;
  if (hidden) api.setMuted(true);
  else if (wanted) api.setMuted(false);
});

export function soundEvent(name: string, payload?: object) {
  api?.event(name, payload);
}

export function soundStir(speed: number) {
  api?.pointerStir(speed);
}

export function soundHoverCell() {
  api?.hoverCell();
}

/**
 * Milliseconds of wall time until the next slot of the shared grid. With sound running this is the sound
 * engine's own grid phase, as heard; muted, the same tempo on the page's clock (next slot at least leadMs ahead).
 * subdiv 0.5 = eighth notes (333 ms), 1 = beats.
 */
export function msToGrid(subdiv = 0.5, leadMs = 20): number {
  const heard = api?.msToNextSlot?.(subdiv, leadMs);
  if (typeof heard === 'number') return heard;
  const step = BEAT_MS * subdiv;
  const now = performance.now();
  const k = Math.ceil((now + leadMs) / step - 1e-6);
  return Math.max(0, k * step - now);
}

/**
 * Fires a product event so that its sound and its visual land on the same grid slot:
 * the sound is requested now (the engine places it on its next slot), the visual waits for that slot.
 */
export function landTogether(name: string, payload: object | undefined, visual: () => void, subdiv = 0.5) {
  const wait = msToGrid(subdiv, 20);
  soundEvent(name, payload);
  if (wait < 8) visual();
  else window.setTimeout(visual, wait);
}
