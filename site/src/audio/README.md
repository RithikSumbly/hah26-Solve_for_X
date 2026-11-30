# Mithridate sound

## Premise
Submerged and warm, like resting inside something alive. Spacious, very quiet, slow. Calm, warm and alive, with quiet vigilance: you are watching an immune system think. Game references: ABZU (submerged calm, awe without threat) and INSIDE (restraint, every sound means something).

## Never
Heartbeat loops, sonar pings, beeps, alarms, squelch or gore, rising pitch, audible loops, anything shrill, slowed playback. Every sound is checked against this list and the premise above.

## Interface (site/src/audio/index.ts)
```ts
init(opts?: { baseUrl?: string; muted?: boolean }): Promise<void>  // call from the first user unmute; nothing is fetched before it
setMuted(muted: boolean): void      // 120 ms fade, context suspended 1.2 s later; unmute resumes. setMuted(false) before init calls init()
event(name: string, payload?: object): void  // ImmuneEvent names; unknown names are ignored
pointerStir(speed: number): void    // 0..1, call on every pointermove
hoverCell(): void
```
Payload fields read: `dose_round {generation, mutants, caught}`, `candidate_destroyed {reason: "self" | "invalid"}`, `gate {verdict: "reject" | "shadow"}`, `ring {needsHuman}`. `rollback` is also accepted as a name. Events while muted are ignored (chord state still advances).

## Event map
| Event | Sound |
|---|---|
| detected | soft water swell |
| injection_found | one very quiet glass tick, pitched down |
| candidate_born | soft droplet (round robin of 4, rate 0.82-1.0) |
| candidate_destroyed | bubble dissolving, lowpass sweeping down, rate 0.72-0.92 (louder if reason is self) |
| dose_round | up to 8 quiet ticks on the current chord, 16th-note spacing; variants that were not caught sit a semitone below the chord |
| winner | swell plus one very quiet bell on the chord |
| certificate | glass ampoule clink |
| gate | reject: low bubble dissolving; shadow: one soft droplet |
| ring | needsHuman: one viscous drop; otherwise a quiet droplet |
| rollback | the viscous drop with a reversed envelope (swells in, is cut short), never reversed time |
| bound | soft low thock, two warm bells on the chord, a ripple swell, bed ducked 4 dB for 1.6 s |

## Rules in the engine
- One key: five chords (Dmaj9, Bm7, Gmaj7, Em7, Asus2) advance on each new `dose_round` generation. Sampled material only ever plays at rate <= 1 (down only).
- Events quantise to the 90 BPM grid (eighth notes, 333 ms; dose ticks to the beat) so simultaneous events land as one chord. Visuals should use the same grid origin of init time; pass the same step.
- Bed: three grain layers (hydrophone x2, room tone) of 9-15 s grains from random offsets, half-sine envelopes at 50% overlap (equal power), +-9 cents detune, pan per grain. Rare spots every 6-16 s (bubble, pressure shift, far drop), never the same kind twice.
- Bed level follows activity: about -36 LUFS idle, about -22 LUFS during a walkthrough, decaying over 24 s.
- Master chain: HPF 28 Hz, high shelf -3 dB at 6 kHz, LPF 12 kHz, safety compressor, soft ceiling at 0.89 (-1 dBFS). Every source (including reverb returns) goes through it; the bed's reverb send is scaled by the same activity gain.
- Voice limits, cooldowns and round robin with jitter; reduced motion = quieter events, fewer ticks, spots 1.7x rarer, no pad movement, half stir level.
- Control loop 160 ms. The context is suspended shortly after mute. Suspending on tab hide is not built in: the site may call setMuted(true) on visibilitychange.
- Synthesis (brown noise bed, sine droplets, additive bell and clink) plays only while the real assets load or fail to load.

## Files
`params.json` is the single source for levels, chords and event settings (run `tools/gen_params.py` to regenerate `params.ts`). `tools/process.py` builds assets from `site/audio-src` (raw, gitignored) into `site/public/audio`. `tools/render.py` renders the offline walkthrough and writes `METRICS.md` and previews in `notes/audio-previews/`. Credits: `site/public/CREDITS.txt`.

Run: `uv run --with numpy --with scipy --with soundfile --with pyloudnorm --with lameenc python process.py`, then `... python render.py`.
