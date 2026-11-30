# Sound metrics

Generated 2026-11-29 by tools/render.py from the shipped assets in public/audio and src/audio/params.json.
These are measurements of an offline reimplementation of the engine mix. The live Web Audio engine has not been measured in a browser, and nothing here has been heard by a human.

| Metric | Value | Target | Pass |
|---|---|---|---|
| NaN or Inf in 90 s walkthrough | False | none | yes |
| Sample peak | -7.07 dBFS | <= -1 dBFS | yes |
| True peak (4x oversampled) | -7.06 dBTP | <= -1 dBTP | yes |
| DC offset (max channel mean) | 3.28e-07 | < 1e-3 | yes |
| Integrated loudness, active part (8-76 s) | -23.4 LUFS | -24 to -20 | yes |
| Integrated loudness, whole 90 s | -24.0 LUFS | info | yes |
| Integrated loudness, idle tail (80-90 s) | -28.4 LUFS | info | yes |
| Idle bed, 60 s no events | -36.8 LUFS | about -36 | yes |
| Bed at full activity, 60 s | -20.2 LUFS | -24 to -20 | yes |
| Energy above 8 kHz, walkthrough | -85.9 dB of total | < -35 dB | yes |
| Energy above 8 kHz, idle bed | -139.3 dB of total | < -45 dB | yes |
| Median spectral frequency, walkthrough | 167 Hz | warm (< 600 Hz) | yes |
| Largest derivative jump / local RMS (click scan) | 7.9 | < 40 | yes |
| Bed pitch drift (pad partial near 220 Hz, 180 s) | -0.0096 cents/s (span 7.76 cents) | 0 cents/s | yes |
| Pad partial prominence over local noise | 15.2 dB | audible as a tone floor only if > 6 dB | info |
| Bed spectral-centroid drift (180 s) | 0.110 cents/s (range 275-293 Hz) | about 0 | yes |
| Safety compressor max gain reduction | 0.31 dB | rarely engaged | yes |
| Event timing vs 90 BPM eighth-note grid, max error | 0.33 ms | < 1 ms | yes |
| Spot sounds: same kind twice in a row (idle 60 s) | 0 | 0 | yes |

Spot kinds in the 60 s idle render: spot-farDrop, spot-bubble, spot-farDrop, spot-pressure, spot-bubble. Gaps in seconds: [9.2, 15.7, 9.2, 15.1].

## Loop seams (equal-power crossfaded loops)

| Asset | Seam jump / 99.9th percentile jump | Level step across seam (0.5 s rms) | Pass |
|---|---|---|---|
| bed_water_a | 0.35 | +0.53 dB | yes |
| bed_water_b | 0.14 | +0.97 dB | yes |
| bed_room | 1.52 | -0.29 dB | yes |
| swirl | 0.40 | -0.02 dB | yes |

## Event peaks before the master chain (dBFS, loudest voice, count in the 90 s walkthrough)

| Event sound | Peak | Count |
|---|---|---|
| bell1 | -9.5 | 1 |
| bell2 | -10.8 | 1 |
| born | -20.9 | 7 |
| certificate | -20.7 | 1 |
| destroyed | -19.8 | 4 |
| gate-shadow | -26.9 | 1 |
| hover | -34.9 | 7 |
| inj | -33.2 | 1 |
| ring-human | -20.0 | 1 |
| rollback | -28.2 | 1 |
| swell | -10.8 | 3 |
| thock | -7.1 | 1 |
| tick | -27.1 | 24 |
| winner-bell | -27.2 | 1 |

Loudest event-only sample after the master chain: -7.2 dBFS. Brand target: event peaks about -6 dBFS; the bind is the one loud moment, the rest are deliberately lower so they sit with the bed.

## What the offline model does not capture
- The safety compressor is a 64-sample block model, not the browser's DynamicsCompressor.
- The pointer swirl uses a fixed band in the render; live, the band centre follows pointer speed (260 to 1900 Hz).
- Stereo panning uses a simple law, not the Web Audio StereoPanner.
- Pad amplitude modulation is modelled multiplicatively.
- Browser decoding of ogg or mp3 and the device speaker response are not modelled.
- The render runs the shipped assets through the same params; the TypeScript was type-checked but not run in a browser by this builder.

Previews for listening: notes/audio-previews/walkthrough-90s.ogg, bed-idle-60s.ogg, events-sampler.ogg.
