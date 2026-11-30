# Third-party material

Mithridate's own code is under the licence in [LICENSE](LICENSE). The datasets, detection rules, sounds and fonts below are not: each keeps its own licence and its authors' copyright. This list is generated from the manifests that ship in this repository.

## Datasets

Windows Sysmon process-creation events in `data/corpus/` and the browser samples in `data/corpus-web/` (drawn from the same files with seed 20261129). Each file's source URL, licence, sha256, labelling rule and caveats are in [data/corpus/manifest.json](data/corpus/manifest.json); the licence texts are in [data/corpus/LICENSES/](data/corpus/LICENSES/).

| Source | Licence | Used for | Files | Events | Licence text |
|---|---|---|---|---|---|
| [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) | Apache-2.0 | normal activity | 2 | 12,454 | [NextronSystems-evtx-baseline-Apache-2.0.txt](data/corpus/LICENSES/NextronSystems-evtx-baseline-Apache-2.0.txt) |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | MIT | attacks | 9 | 10 | [OTRF-Security-Datasets-MIT.txt](data/corpus/LICENSES/OTRF-Security-Datasets-MIT.txt) |
| [splunk/attack_data](https://github.com/splunk/attack_data) | Apache-2.0 | attacks | 19 | 356 | [splunk-attack_data-Apache-2.0.txt](data/corpus/LICENSES/splunk-attack_data-Apache-2.0.txt) |

The normal-activity logs were donated to NextronSystems/evtx-baseline by phantinuss, frack113, Neo23x0, pH-T and nasbench.

Not in this repository (ship:false in the manifest): `unknown.background.jsonl`.

## Detection rules

`data/rules/sigmahq/` holds 1,193 rules from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), `rules/windows/process_creation` at commit `ddf1d4f`, under the [Detection Rule License (DRL) 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Each rule keeps its author and reference fields, and copyright stays with the rule authors. See [ATTRIBUTION.md](data/rules/sigmahq/ATTRIBUTION.md) and [LICENSE-DRL-1.1.txt](data/rules/sigmahq/LICENSE-DRL-1.1.txt). `engine/out/web/sigmahq.rules.json` bundles the same rules for the browser, and the site build carries the notices into `dist/rules/NOTICES.json`.

## Sounds

The site's sounds in `site/public/audio/` are processed from 9 freesound.org recordings. Titles, links and processing are in [site/public/CREDITS.txt](site/public/CREDITS.txt). The room impulse response and the synthesised tones are made in code and have no source recording.

| Recording | Author | Licence | Used for |
|---|---|---|---|
| [Underwater Ambience.wav](https://freesound.org/people/Tim_Verberne/sounds/482167/) | Tim_Verberne | CC0 1.0 | bed_water_a, bed_water_b, swirl |
| [Underwater Movement.wav](https://freesound.org/people/Tim_Verberne/sounds/484187/) | Tim_Verberne | CC0 1.0 | swish_1..3 |
| [ambient low hum (aircon)](https://freesound.org/people/TimBahrij/sounds/234918/) | TimBahrij | CC0 1.0 | bed_room |
| [Single Water Bubbles](https://freesound.org/people/Kinoton/sounds/395556/) | Kinoton | CC0 1.0 | bubble_1..6 |
| [Glass Clink.wav](https://freesound.org/people/Trainscough5407/sounds/404477/) | Trainscough5407 | CC0 1.0 | glass_a |
| [glasses clinking](https://freesound.org/people/waheegle/sounds/738633/) | waheegle | CC0 1.0 | glass_b |
| [Drip.wav](https://freesound.org/people/Lunardrive/sounds/22438/) | Lunardrive | CC0 1.0 | drop_a |
| [water_drop.wav](https://freesound.org/people/velkstar/sounds/425209/) | velkstar | CC0 1.0 | drop_b |
| [viscous liquid fall in.aiff](https://freesound.org/people/bevibeldesign/sounds/315931/) | bevibeldesign | CC0 1.0 | viscous |

## Fonts

| Font | Files in site/public/fonts (the console carries the same files in console/public/fonts) | Licence | Copyright |
|---|---|---|---|
| Hanken Grotesk | `hanken-grotesk-latin-ext.woff2`, `hanken-grotesk-latin.woff2` | SIL Open Font License 1.1 ([OFL-hankengrotesk.txt](site/public/fonts/OFL-hankengrotesk.txt)) | Copyright 2021 The Hanken Grotesk Project Authors (https://github.com/marcologous/hanken-grotesk) |
| Martian Mono | `martian-mono-latin-ext.woff2`, `martian-mono-latin.woff2` | SIL Open Font License 1.1 ([OFL-martianmono.txt](site/public/fonts/OFL-martianmono.txt)) | Copyright 2021 The Martian Mono Project Authors (https://github.com/evilmartians/mono) |
| Newsreader | `newsreader-italic-latin.woff2`, `newsreader-latin-ext.woff2`, `newsreader-latin.woff2` | SIL Open Font License 1.1 ([OFL-newsreader.txt](site/public/fonts/OFL-newsreader.txt)) | Copyright 2020 The Newsreader Project Authors (http://github.com/productiontype/Newsreader) |

## Software dependencies

npm and PyPI packages are installed from the lockfiles (`engine/`, `server/`, `console/`, `site/`, `harness/`, `data/`) and are not part of this repository; each keeps its own licence.
