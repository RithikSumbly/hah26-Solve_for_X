// Plays a run's real ImmuneEvents at a readable tempo on the shared 90 BPM grid, so each visual lands with
// its sound. Timing is presentation only; every payload is the engine's own.

import type { ImmuneEvent } from '../engine/types';
import { msToGrid, soundEvent } from '../lib/sound';
import { BEAT_MS } from '../lib/motion';

export type Handler = (ev: ImmuneEvent, fast: boolean) => void;

function soundPayload(ev: ImmuneEvent): object | undefined {
  switch (ev.type) {
    case 'dose_round': return { generation: ev.generation, mutants: ev.tested, caught: ev.caught };
    case 'candidate_destroyed': return { reason: ev.reason };
    case 'gate': return { verdict: ev.verdict };
    case 'ring': return { needsHuman: ev.needsHuman };
    default: return undefined;
  }
}

const SUBDIV: Partial<Record<ImmuneEvent['type'], number>> = { dose_round: 1, winner: 1 };

export class Player {
  private token = 0;
  playing = false;

  stop() {
    this.token++;
    this.playing = false;
  }

  /**
   * Plays events in order. Consecutive events of the same chordable type share a grid slot (at most two,
   * matching the sound engine's voice limit). `hold(ev)` returns extra eighth notes to rest after an event.
   * If stopped, the remaining events are applied instantly without sound.
   */
  async play(events: ImmuneEvent[], handler: Handler, hold: (ev: ImmuneEvent, i: number) => number, silent = false, quiet?: (ev: ImmuneEvent, i: number) => boolean): Promise<void> {
    const my = ++this.token;
    this.playing = true;
    let i = 0;
    const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
    while (i < events.length) {
      if (my !== this.token) {
        for (; i < events.length; i++) handler(events[i], true);
        return;
      }
      // quiet events are applied at once, without their own slot or sound (counters still move)
      if (quiet && quiet(events[i], i)) {
        handler(events[i], true);
        i++;
        continue;
      }
      const ev = events[i];
      const chord: ImmuneEvent[] = [ev];
      if (ev.type === 'candidate_born') {
        while (chord.length < 2 && i + chord.length < events.length && events[i + chord.length].type === 'candidate_born') chord.push(events[i + chord.length]);
      }
      const subdiv = SUBDIV[ev.type] ?? 0.5;
      const wait = msToGrid(subdiv, 24);
      if (!silent) chord.forEach((c) => soundEvent(c.type, soundPayload(c)));
      await sleep(wait);
      if (my !== this.token) { for (; i < events.length; i++) handler(events[i], true); return; }
      chord.forEach((c) => handler(c, false));
      const rest = Math.max(...chord.map((c, k) => hold(c, i + k)));
      i += chord.length;
      if (rest > 0) await sleep(rest * BEAT_MS * 0.5 - 30);
    }
    if (my === this.token) this.playing = false;
  }
}
