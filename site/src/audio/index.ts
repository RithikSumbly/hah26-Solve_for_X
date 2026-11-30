// Public interface of the Mithridate sound engine. Importing this file does nothing:
// no AudioContext, no fetch, no timers until init() is called from a user gesture.
import { Engine, type InitOptions } from './engine';

export type ImmuneEventName =
  | 'detected' | 'injection_found' | 'candidate_born' | 'candidate_destroyed' | 'dose_round'
  | 'winner' | 'certificate' | 'gate' | 'ring' | 'bound'
  | (string & {});

export type { InitOptions };

let engine: Engine | null = null;
const get = (): Engine => (engine ??= new Engine());

/** Build the graph and start fetching assets. Call from the first user unmute. Resolves when the graph is ready. */
export function init(opts?: InitOptions): Promise<void> {
  return get().init(opts);
}

/** Mute with a short fade, then suspend the context. Unmute resumes it. Before init, setMuted(false) calls init(). */
export function setMuted(muted: boolean): void {
  if (!engine && muted) return;
  get().setMuted(muted);
}

/** Map an ImmuneEvent to its sound. Unknown names are ignored. Payload fields used: mutants, caught, generation, reason, verdict, needsHuman. */
export function event(name: ImmuneEventName, payload?: object): void {
  engine?.event(name, payload);
}

/** Pointer stir foley. speed 0..1 (normalised pointer speed); call as often as pointermove fires. */
export function pointerStir(speed: number): void {
  engine?.pointerStir(speed);
}

/** A faint membrane touch when the pointer enters a cell. */
export function hoverCell(): void {
  engine?.hoverCell();
}

/**
 * The grid phase, for visuals that must land with a sound: milliseconds until the next slot of the shared
 * 90 BPM grid as heard (subdiv 0.5 = eighth notes). Null when there is no running sound to land with.
 */
export function msToNextSlot(subdiv = 0.5, leadMs = 20): number | null {
  return engine ? engine.msToNextSlot(subdiv, leadMs) : null;
}
