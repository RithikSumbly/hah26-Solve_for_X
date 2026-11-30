# Numbers ledger

README.md is generated. Its text lives in [README.template.md](README.template.md), where every number that comes from an engine or harness run is a named placeholder such as `{{bench.gap_fresh_ours_caught}}`. [fill_numbers.mjs](fill_numbers.mjs) reads each source, renders README.md, and writes [numbers.json](numbers.json) (formatted value, raw value, source file, path read, read time, and each source's sha256) and the tables at the end of this file. It stops with exit code 1, and writes nothing, if a source or a path is missing, a value has the wrong kind, an invariant breaks, or a sentence in the template no longer fits the data.

```sh
(cd engine && npm run bench)              # after any engine change
node docs/regenerate.mjs                  # the one command after a new bench: key moment, README, deck numbers, deck check
node docs/fill_numbers.mjs --key-run      # re-runs the key moment (needs the signing key in notes/private/), then fills
node docs/fill_numbers.mjs                # fills from the sources as they are
node docs/fill_numbers.mjs --check        # exit 1 if README.md is not what the sources render
```

Formats: counts with thousands separators (1,179); percentages are recall times 100, rounded to a whole percent, except that a value just under 100% or just over 0% keeps one decimal (645 of 647 is 99.7%, never 100%); milliseconds as whole numbers, the visitor's dose timings to two decimals; seconds to one decimal place.

## Sources

| Source | Written by | Read for |
|---|---|---|
| `engine/out/bench.json` | `cd engine && npm run bench` | every `bench.*`, `innate.*`, `sec.*`, `exp.*`, `dose.*`, `rules.*`, `gen.*`, `holdout.*`, `norule.*`, `ra.*`, `tree.gap_*`, `tree.covered`, `tree.gap_files_covered`, `policy.*` value, the current column of the version table and the novelty curve |
| `docs/history/bench-engine-0.1.0.json` | `engine/out/bench.json` as committed in 95ae31b (git blob a904a1d; `git hash-object` on the file prints it) | the engine 0.1.0 column of the version table, the 0.1.0 novelty curve, `drop.*` |
| `docs/history/bench-engine-0.2.0.json` | `git show bf18b2f:engine/out/bench.json` | the engine 0.2.0 column, `drop.*` |
| `docs/history/bench-engine-0.3.0.json` | `git show 61b9a15:engine/out/bench.json` | the engine 0.3.0 column once engine/out/bench.json holds a later version; while it is current, the script requires it to equal engine/out/bench.json apart from timings |
| `docs/history/changes.md` | written by hand, one section per engine version | the notes under the version table; a version without a section prints a warning and shows only its numbers |
| `data/corpus/manifest.json` | `cd data && uv run build.py` | corpus sizes, hosts, sources, the SigmaHQ commit, the rule-of-three bound |
| `data/corpus-web/manifest.json` | the same | the browser's sample size |
| `engine/gate.config.json` | ships with the engine | the gate thresholds |
| `engine/out/bench/certificates/T1197__bitsadmin.json` | `npm run bench` | SigmaHQ rule counts by level, the number of gate checks and the number of mutation families |
| `harness/out/sigmahq_matches.json` | the parity harness (`harness/parity.py`) | SigmaHQ's catches on the originals, parity events, the `cmd.exe` wrappers among the misses, and a second count of coverage one process later that must equal the bench's |
| `engine/out/match-sigmahq.json` | `npm run match` | checked against the harness (events, rules) |
| output of `python3 harness/compare.py harness/out/sigmahq_matches.json engine/out/match-sigmahq.json` | run by the script | `parity.rules_compared`, `parity.rules_identical` |
| `docs/key-moment/` | `node docs/fill_numbers.mjs --key-run` | every `key.*` value |

compare.py exits with status 1 while one rule (`7dc2dedd-7603-461a-bc13-15803d132355`, which names the field `Provider_Name`) is refused by pySigma and compiled by the engine; the script accepts 0 or 1 and requires `different: 0`. The README states this.

## The key moment

One response to event `57078923e927435a` (Defender switched off with `reg.exe`, T1562.001), a real attack event that no SigmaHQ process-creation rule catches. `--key-run` writes the event to `docs/key-moment/T1562.001__57078923e927435a.jsonl`, copies `engine/src` to a throwaway directory and runs `MITHRIDATE_PROPOSER=off node src/cli/main.ts respond --incident <that file> --out docs/key-moment` there. Since engine 0.3.0 the CLI writes no ledger without `--ledger`, and the copy keeps anything else it might write out of `engine/out`. `--engine-src <dir>` runs another copy of the engine (the 0.3.0 run of 30 Nov 2026 used `git archive 61b9a15 engine`, because engine round 4 was about to edit `engine/src`). It needs the project signing key in `notes/private/`; without it the certificate would be unsigned and the script refuses it. Outputs: `run.log` (the CLI's report, local paths removed), `events.jsonl` (every event of the response, with times), and the certificate, rule and ADS document under `certificates/`, `rules/` and `ads/`. The site's hosted demo runs on 5,000-event samples and opens on a different incident, so the README row names its source. `npm run verify -- ../docs/key-moment/certificates/<rule id>.json` from `engine/` checks the signature.

## Checks the script enforces

- Gap rows add up: their count equals shadow plus reject, and their variant sums equal all variants minus the like-for-like ones, for Mithridate and for SigmaHQ; the bench's own headline agrees with those sums.
- Per-file comparisons add up to the file counts, with files that have no rule (`noRule`) counted on their own; files without a rule, bred rules and released rules add up across rows, headline and verdicts.
- The bench, the manifest and the harness agree on attack files, attack events, holdout size, the events SigmaHQ misses, rule count and parity events; half A plus half B is all attack events; attack files and events by source add up.
- Coverage one process later: the bench's count of misses with a caught child or grandchild, and of gap files where every miss is covered, equal the script's own computation from the harness match lists and the ProcessGuid links.
- compare.py reports no rule with different matches.
- Exactly one slipped variant was answered as a new incident (the README row is singular), while the like-for-like variants no SigmaHQ rule caught (`cmp.slipped`) equal tested minus caught, and there is more than one of them, as the Proof row says.
- Bred rules equal released plus comparison rules; the held-out family split by verdict adds up to the whole; later antigen groups add up to shadow, reject and known.
- No rejected response, first or later antigen group, carries a rule, and both file-level rejections give "No behaviour to anchor a rule": the README says the gate's measured checks, the holdout included, rejected nothing in this benchmark. All bred rules together hit 0 holdout events; the later groups' released rules hit 0 and no event is left past the cap of groups.
- The rule bred from the slipped variant is still bitsadmin plus `/transfer`, which the README names as a repair of SigmaHQ's own logic.
- The key-moment certificate is signed, comes from the same engine version as the bench, read the same benign files (sha256) and the same holdout, and its seed is the key event; no harness match list contains the key event.
- A snapshot in `docs/history/` of the current engine version equals `engine/out/bench.json` apart from timings, so a re-run under an unchanged version number is caught.
- Sentences whose wording depends on the data: the quote-insertion row (v1 slipped on `/tr"ansfer"`, one dose learned the quote class, v2 caught every placement, an unrelated line was refused); the rule-of-three bound next to zero holdout hits; the secondary-response paragraph; the novelty figures on the events SigmaHQ misses; and the version notes for 0.2.0, 0.3.0 and 0.4.0. If any of these stops being true, the script names the sentence to rewrite.

## Numbers the README states directly

Each was checked against its source on 30 Nov 2026.

| Number in README | Source | Status |
|---|---|---|
| SIEMs cover about 21% of ATT&CK techniques; data could support over 90% | CardinalOps 2025 via Help Net Security, verified in research/01-problem-evidence.md | sourced |
| attackers could easily evade almost half of widespread SIEM rules | Uetz et al., USENIX Security 2024, abstract page opened 30 Nov 2026 | sourced |
| AMIDES: four weeks of events from a large enterprise network, a majority of more than 500 hand-crafted evasions, no false alerts, open source | the same abstract (usenix.org and arXiv 2311.10197), opened 30 Nov 2026 | sourced |
| Panther Data Replay: the customer's own logs, last 15 days, up to 20 GB, before a rule is enabled | docs.panther.com/detections/testing/data-replay, opened 30 Nov 2026 | sourced |
| the reasons in the mutation-family table, including quote (Beukema 2021) and parent | `FAMILY_REASONS` in `engine/src/mutate/index.ts` at 61b9a15; the count of families is filled from the certificate | checked |
| fields capped at 32,768 characters | `MAX_FIELD_CHARS` in `engine/src/sigma/view.ts`; `MITHRIDATE_MAX_FIELD_CHARS` in `server/src/config.ts` | checked |
| canary dwell one hour, approval expiry 15 minutes, response budget five minutes | `server/src/config.ts` defaults 3600 s, 900 s, 300,000 ms | checked |
| ledger checkpoint every 100 entries and every five minutes | `server/src/config.ts` (100) and `server/src/service.ts` (`startTimer(300_000)`) | checked |
| canary host group of named hosts or a keyed-hash share | `server/src/canary.ts` | checked |
| ports 5173 and 8787; Node 24 or later | `site/vite.config.ts`, `server/src/config.ts`, `server/package.json` engines (`>=24`); the engine needs 23.6 and Vite 20.19 or 22.12 | checked |
| nine CC0 recordings by eight authors | `site/public/CREDITS.txt` | checked |
| Cotool (YC Spring 2025) writes and tunes detections with human approvals, for teams such as Ramp and ClickHouse | the YC company page, ycombinator.com/companies/cotool, recorded as verified in research/04-yc-strategy.md on 29 Nov 2026 (it also names EliseAI and Legora); not re-opened on 30 Nov | sourced |

## Values

<!-- BEGIN values, generated by docs/fill_numbers.mjs; edit the script, not this table -->
Filled 2026-12-01 from the sources below by `node docs/fill_numbers.mjs`; [docs/numbers.json](numbers.json) has each raw value, the source's sha256 and the read time.

### engine/out/bench.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{bench.engine}}` | engine that produced the benchmark | summary.engine | mithridate-engine 0.4.2 | filled 2026-12-01 |
| `{{bench.seed}}` | response seed | summary.seed | 1 | filled 2026-12-01 |
| `{{bench.generated}}` | time the benchmark was generated | summary.generatedAt | 30 November 2026, 08:53 UTC | filled 2026-12-01 |
| `{{bench.files}}` | attack files | summary.files | 28 | filled 2026-12-01 |
| `{{bench.attack_events}}` | attack events | summary.attackEvents | 366 | filled 2026-12-01 |
| `{{bench.known_files}}` | files SigmaHQ already catches in full | summary.verdicts.known | 15 | filled 2026-12-01 |
| `{{bench.known_fresh_tested}}` | fresh variants tested on those files | summary.freshVariantsKnownRows.ours.tested | 772 | filled 2026-12-01 |
| `{{bench.known_fresh_ours_caught}}` | of those, caught by the rule bred for comparison | summary.freshVariantsKnownRows.ours.caught | 737 | filled 2026-12-01 |
| `{{bench.known_fresh_ours_pct}}` | its recall | summary.freshVariantsKnownRows.ours.recall | 95% | filled 2026-12-01 |
| `{{bench.known_fresh_sigmahq_caught}}` | the same variants caught by any SigmaHQ rule | summary.freshVariantsKnownRows.sigmahqAny.caught | 768 | filled 2026-12-01 |
| `{{bench.known_fresh_sigmahq_pct}}` | SigmaHQ's recall on them | summary.freshVariantsKnownRows.sigmahqAny.recall | 99% | filled 2026-12-01 |
| `{{bench.known_fresh_sigmahq_med_caught}}` | the same variants caught by SigmaHQ medium-and-above rules | summary.freshVariantsKnownRows.sigmahqMediumPlus.caught | 759 | filled 2026-12-01 |
| `{{bench.known_ours_better}}` | known files where Mithridate caught more | summary.perFileComparison.knownRows.oursBetter | 1 | filled 2026-12-01 |
| `{{bench.known_ties}}` | known files with equal counts | summary.perFileComparison.knownRows.ties | 10 | filled 2026-12-01 |
| `{{bench.known_norule}}` | known files where no rule was bred for comparison | summary.perFileComparison.knownRows.noRule | 0 | filled 2026-12-01 |
| `{{bench.gap_files}}` | files where SigmaHQ misses at least one original event | count of rows[?verdict!='known'] | 13 | filled 2026-12-01 |
| `{{bench.gap_fresh_tested}}` | fresh variants tested on those files | sum of rows[?verdict!='known'].ours.tested | 526 | filled 2026-12-01 |
| `{{bench.gap_fresh_ours_caught}}` | of those, caught by Mithridate's bred rule | sum of rows[?verdict!='known'].ours.caught | 524 | filled 2026-12-01 |
| `{{bench.gap_fresh_sigmahq_caught}}` | of the same variants, caught by any SigmaHQ rule | sum of rows[?verdict!='known'].sigmahqAny.caught | 173 | filled 2026-12-01 |
| `{{bench.gap_fresh_ours_pct}}` | Mithridate's recall on them | sum of rows[?verdict!='known'].ours.caught / sum of .ours.tested | 99.6% | filled 2026-12-01 |
| `{{bench.gap_fresh_sigmahq_pct}}` | SigmaHQ's recall on them | sum of rows[?verdict!='known'].sigmahqAny.caught / sum of .ours.tested | 33% | filled 2026-12-01 |
| `{{bench.gap_ours_better}}` | gap files where Mithridate caught more | summary.perFileComparison.gapRows.oursBetter | 11 | filled 2026-12-01 |
| `{{bench.gap_ties}}` | gap files with equal counts | summary.perFileComparison.gapRows.ties | 0 | filled 2026-12-01 |
| `{{bench.gap_norule}}` | gap files with no released rule | summary.perFileComparison.gapRows.noRule | 2 | filled 2026-12-01 |
| `{{tree.gap_total}}` | process trees in the gap files | summary.trees.gapTrees.total | 165 | filled 2026-12-01 |
| `{{tree.gap_sigmahq}}` | of those, trees SigmaHQ catches somewhere | summary.trees.gapTrees.sigmahq | 140 | filled 2026-12-01 |
| `{{tree.gap_union}}` | of those, trees SigmaHQ or a released Mithridate rule catches | summary.trees.gapTrees.union | 150 | filled 2026-12-01 |
| `{{gen.b_caught}}` | report half: other-file events caught | summary.generalisationByHalf[half=='B'].allRules.caught | 74 | filled 2026-12-01 |
| `{{gen.b_total}}` | report half: other-file events | summary.generalisationByHalf[half=='B'].allRules.total | 509 | filled 2026-12-01 |
| `{{gen.b_pct}}` | report half: share caught | summary.generalisationByHalf[half=='B'].allRules.caught / .total | 14.5% | filled 2026-12-01 |
| `{{gen.a_caught}}` | tuning half: other-file events caught | summary.generalisationByHalf[half=='A'].allRules.caught | 2 | filled 2026-12-01 |
| `{{gen.a_total}}` | tuning half: other-file events | summary.generalisationByHalf[half=='A'].allRules.total | 49 | filled 2026-12-01 |
| `{{holdout.released_rules}}` | rules released to shadow | summary.headline.holdout.oursReleased.rules | 11 | filled 2026-12-01 |
| `{{holdout.released_hits}}` | holdout events hit by them | summary.headline.holdout.oursReleased.hits | 0 | filled 2026-12-01 |
| `{{holdout.bred_rules}}` | all bred rules, rejected ones included | summary.headline.holdout.oursAllBred.rules | 26 | filled 2026-12-01 |
| `{{holdout.bred_hits}}` | holdout events hit by them | summary.headline.holdout.oursAllBred.hits | 0 | filled 2026-12-01 |
| `{{holdout.comparison_rules}}` | rules bred only for comparison, on files SigmaHQ already catches | count of rows[?verdict=='known' && rule] | 15 | filled 2026-12-01 |
| `{{cmp.slipped}}` | like-for-like fresh variants that no SigmaHQ rule caught | sum of rows[?verdict=='known'].sigmahqMissedVariants | 4 | filled 2026-12-01 |
| `{{variant.rule_cell}}` | the rule bred from the slipped variant, escaped for a table cell | rows[?variant][0].variant.rule, detection block | `CommandLine\\|contains: /transfer` and (`OriginalFileName: bitsadmin.exe` or `CommandLine\\|contains: bitsadmin`) | filled 2026-12-01 |
| `{{ho.released_caught}}` | held-out family variants caught by the released rules | sum of rows[?verdict=='shadow'].heldOutOurs.caught | 132 | filled 2026-12-01 |
| `{{ho.released_tested}}` | held-out family variants on the files with a released rule | sum of rows[?verdict=='shadow'].heldOutOurs.tested | 132 | filled 2026-12-01 |
| `{{ho.known_caught}}` | held-out family variants caught by the comparison rules | sum of rows[?verdict=='known'].heldOutOurs.caught | 139 | filled 2026-12-01 |
| `{{ho.known_tested}}` | held-out family variants on the like-for-like files | sum of rows[?verdict=='known'].heldOutOurs.tested | 169 | filled 2026-12-01 |
| `{{ho.known_sigmahq}}` | of those, caught by SigmaHQ | sum of rows[?verdict=='known'].heldOutSigmahq.caught | 167 | filled 2026-12-01 |
| `{{grp.multi}}` | attack files with more than one antigen group | summary.groups.filesWithMoreThanOneGroup | 15 | filled 2026-12-01 |
| `{{grp.later}}` | antigen groups bred beyond the first, all files | summary.groups.laterGroups | 56 | filled 2026-12-01 |
| `{{grp.later_shadow}}` | of those, released to shadow | summary.groups.laterShadow | 24 | filled 2026-12-01 |
| `{{grp.later_reject}}` | of those, rejected | summary.groups.laterReject | 14 | filled 2026-12-01 |
| `{{grp.later_known}}` | of those, already caught by SigmaHQ | summary.groups.laterKnown | 18 | filled 2026-12-01 |
| `{{grp.later_released_holdout}}` | holdout hits of the later groups' released rules | summary.groups.laterReleasedHoldoutHits | 0 | filled 2026-12-01 |
| `{{ra.single}}` | single quote-pair placements tested | summary.reviewAttacks.siblings[label~'every placement of one quote pair'].variants | 190 | filled 2026-12-01 |
| `{{ra.single_v1}}` | of those, caught by rule v1 | summary.reviewAttacks.siblings[...one quote pair].v1 | 146 | filled 2026-12-01 |
| `{{ra.single_v2}}` | of those, caught by rule v2 | summary.reviewAttacks.siblings[...one quote pair].v2 | 190 | filled 2026-12-01 |
| `{{ra.single_sigmahq}}` | of those, caught by SigmaHQ | summary.reviewAttacks.siblings[...one quote pair].sigmahq | 0 | filled 2026-12-01 |
| `{{ra.family}}` | quote-family variants tested | summary.reviewAttacks.siblings[label~'quote family variants'].variants | 200 | filled 2026-12-01 |
| `{{ra.family_v1}}` | of those, caught by rule v1 | summary.reviewAttacks.siblings[...quote family].v1 | 140 | filled 2026-12-01 |
| `{{ra.family_v2}}` | of those, caught by rule v2 | summary.reviewAttacks.siblings[...quote family].v2 | 200 | filled 2026-12-01 |
| `{{ra.family_sigmahq}}` | of those, caught by SigmaHQ | summary.reviewAttacks.siblings[...quote family].sigmahq | 0 | filled 2026-12-01 |
| `{{ra.train}}` | quote variants the dose trained on | summary.reviewAttacks.dose.learnedTrainingVariants | 16 | filled 2026-12-01 |
| `{{policy.entries}}` | entries in the atom policy | summary.policy.entries.length | 28 | filled 2026-12-01 |
| `{{bench.heldout_tested}}` | variants from the family each rule never trained on | summary.heldOutFamily.ours.tested | 301 | filled 2026-12-01 |
| `{{bench.heldout_ours_pct}}` | Mithridate's recall on them | summary.heldOutFamily.ours.recall | 90% | filled 2026-12-01 |
| `{{bench.heldout_sigmahq_pct}}` | SigmaHQ's recall on the same variants | summary.heldOutFamily.sigmahqAny.recall | 91% | filled 2026-12-01 |
| `{{bench.holdout_events}}` | unique benign holdout events | summary.holdout.events | 6,313 | filled 2026-12-01 |
| `{{bench.holdout_sigmahq_any}}` | holdout events hit by any SigmaHQ rule | summary.holdout.sigmahqAnyRuleUniqueEventsHit | 236 | filled 2026-12-01 |
| `{{bench.holdout_sigmahq_medium_plus}}` | holdout events hit by SigmaHQ rules at medium level or higher | summary.holdout.sigmahqMediumPlusUniqueEventsHit | 30 | filled 2026-12-01 |
| `{{bench.verdict_known}}` | files left alone because SigmaHQ already catches them | summary.verdicts.known | 15 | filled 2026-12-01 |
| `{{bench.verdict_shadow}}` | files whose rule was released to shadow | summary.verdicts.shadow | 11 | filled 2026-12-01 |
| `{{bench.verdict_reject}}` | files whose rule the gate rejected | summary.verdicts.reject | 2 | filled 2026-12-01 |
| `{{bench.variant_tested}}` | further variants tested on the rule bred from it | rows[?variant][0].variant.ours.tested | 57 | filled 2026-12-01 |
| `{{bench.variant_ours_caught}}` | of those, caught by that rule | rows[?variant][0].variant.ours.caught | 56 | filled 2026-12-01 |
| `{{bench.variant_sigmahq_caught}}` | of the same variants, caught by SigmaHQ | rows[?variant][0].variant.sigmahqAny.caught | 9 | filled 2026-12-01 |
| `{{bench.context_ms}}` | one-time setup: baseline fit and ruleset compile | summary.timing.contextMs | 1,010 | filled 2026-12-01 |
| `{{bench.median_response_ms}}` | median time of one response | summary.timing.medianResponseMs | 777 | filled 2026-12-01 |
| `{{bench.total_s}}` | whole benchmark, seconds | summary.timing.totalMs / 1000 | 119.9 | filled 2026-12-01 |
| `{{bench.second_sample_caught}}` | events of other files of the same technique caught | summary.secondSample.caught | 76 | filled 2026-12-01 |
| `{{bench.second_sample_events}}` | events of other files of the same technique | summary.secondSample.events | 558 | filled 2026-12-01 |
| `{{bench.second_sample_pct1}}` | share caught | summary.secondSample.caught / summary.secondSample.events | 13.6% | filled 2026-12-01 |
| `{{innate.events_b}}` | attack events in half B (report) | summary.innate.split.eventsB | 276 | filled 2026-12-01 |
| `{{innate.v3_all_1}}` | default model, all attack events flagged at 1% | summary.innate.curves[label==chosen].points[alpha==0.01].all.caught | 124 | filled 2026-12-01 |
| `{{innate.v3_b_1}}` | default model, half B flagged at 1% | summary.innate.curves[label==chosen].points[alpha==0.01].halfB.caught | 98 | filled 2026-12-01 |
| `{{innate.missed_total}}` | attack events no SigmaHQ rule catches | summary.innate.curves[label==chosen].points[alpha==0.01].sigmahqMissed.total | 79 | filled 2026-12-01 |
| `{{innate.v3_missed_1}}` | default model, SigmaHQ-missed events flagged at 1% | summary.innate.curves[label==chosen].points[alpha==0.01].sigmahqMissed.caught | 2 | filled 2026-12-01 |
| `{{innate.v3_missed_5}}` | default model, SigmaHQ-missed events flagged at 5% | summary.innate.curves[label==chosen].points[alpha==0.05].sigmahqMissed.caught | 49 | filled 2026-12-01 |
| `{{innate.v3_holdout_1}}` | default model, holdout flag rate at 1% | summary.innate.curves[label==chosen].points[alpha==0.01].holdout.caught / .holdout.total | 1.8% | filled 2026-12-01 |
| `{{sec.steps}}` | secondary-response steps | summary.secondaryResponse.steps | 11 | filled 2026-12-01 |
| `{{sec.both}}` | steps where both responses found a complete rule | summary.secondaryResponse.bothMatured | 1 | filled 2026-12-01 |
| `{{sec.secondary_only}}` | steps where only the memory-started response did | summary.secondaryResponse.secondaryOnly | 10 | filled 2026-12-01 |
| `{{sec.naive_only}}` | steps where only the control did | summary.secondaryResponse.naiveOnly | 0 | filled 2026-12-01 |
| `{{sec.gen_tie}}` | steps where both needed the same number of generations | summary.secondaryResponse.generations.tie | 1 | filled 2026-12-01 |
| `{{sec.sel_secondary}}` | median selection time, memory-started (ms) | summary.secondaryResponse.selectionMs.secondaryMedian | 11 | filled 2026-12-01 |
| `{{sec.sel_naive}}` | median selection time, control (ms) | summary.secondaryResponse.selectionMs.naiveMedian | 10 | filled 2026-12-01 |
| `{{exp.techniques}}` | techniques with more than one file | count of summary.exposureSummary | 9 | filled 2026-12-01 |
| `{{exp.all_detected}}` | techniques where every file ended up detected | count of summary.exposureSummary[?finalFilesDetected==files] | 7 | filled 2026-12-01 |
| `{{exp.oos_files}}` | files tested before their own exposure | sum of summary.exposureSummary[].outOfSample.files | 12 | filled 2026-12-01 |
| `{{exp.oos_detected}}` | of those, already detected by the memory of earlier files | sum of summary.exposureSummary[].outOfSample.detected | 1 | filled 2026-12-01 |
| `{{exp.self_hits_max}}` | most benign training events any remembered rule fired on | max of summary.exposureSummary[].selfHitsMax | 0 | filled 2026-12-01 |
| `{{dose.variants}}` | fresh command-line-only variants replayed through evaluateVariant | summary.dose.variants | 445 | filled 2026-12-01 |
| `{{dose.agreement}}` | times it agreed with the full rule test | summary.dose.agreement | 445 | filled 2026-12-01 |
| `{{dose.warm_median}}` | median warm time per variant (ms) | summary.dose.warmMs.median | 0.51 | filled 2026-12-01 |
| `{{dose.warm_p95}}` | 95th percentile warm time (ms) | summary.dose.warmMs.p95 | 2.37 | filled 2026-12-01 |
| `{{dose.cold_median}}` | median first call per rule (ms) | summary.dose.coldMs.median | 0.91 | filled 2026-12-01 |

### engine/out/bench/certificates/T1197__bitsadmin.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{fam.count}}` | mutation families | body.metrics.mutants.perFamily.length | 11 | filled 2026-12-01 |
| `{{gate.checks}}` | checks the gate runs | body.gate.checks.length | 8 | filled 2026-12-01 |
| `{{sigmahq.medium_plus_rules}}` | SigmaHQ rules at medium, high or critical level | body.metrics.sigmahq.byLevel[?group=='medium/high/critical'].rules | 1,133 | filled 2026-12-01 |
| `{{sigmahq.low_rules}}` | SigmaHQ rules at informational or low level | body.metrics.sigmahq.byLevel[?group=='informational/low'].rules | 60 | filled 2026-12-01 |
| `{{model.id}}` | model recorded in the benchmark certificate | body.model.id | none | filled 2026-12-01 |

### data/corpus/manifest.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{manifest.benign_train}}` | benign training events (self) | totals.benign_train | 6,141 | filled 2026-12-01 |
| `{{manifest.benign_holdout}}` | benign held-out events | totals.benign_holdout | 6,313 | filled 2026-12-01 |
| `{{manifest.train_hosts}}` | lab hosts in the training baseline | count of benign_stats[?split=='train'] | 4 | filled 2026-12-01 |
| `{{manifest.holdout_hosts}}` | lab hosts held out | count of benign_stats[?split=='holdout'] | 3 | filled 2026-12-01 |
| `{{manifest.all_hosts}}` | lab hosts in all | count of benign_stats | 7 | filled 2026-12-01 |
| `{{manifest.attack_events}}` | attack events | totals.attack_events | 366 | filled 2026-12-01 |
| `{{manifest.techniques}}` | ATT&CK techniques | totals.attack_techniques.length | 16 | filled 2026-12-01 |
| `{{manifest.rules}}` | SigmaHQ process-creation rules | rules.count | 1,193 | filled 2026-12-01 |
| `{{manifest.rules_commit}}` | SigmaHQ commit | rules.commit, first 7 characters | ddf1d4f | filled 2026-12-01 |
| `{{manifest.splunk_events}}` | attack events from splunk/attack_data | sum of files[attacks/*, source_id splunk:*].events | 356 | filled 2026-12-01 |
| `{{manifest.splunk_files}}` | attack files from splunk/attack_data | count of files[attacks/*, source_id splunk:*] | 19 | filled 2026-12-01 |
| `{{manifest.otrf_events}}` | attack events from OTRF Security-Datasets | sum of files[attacks/*, source_id otrf:*].events | 10 | filled 2026-12-01 |
| `{{manifest.otrf_files}}` | attack files from OTRF Security-Datasets | count of files[attacks/*, source_id otrf:*] | 9 | filled 2026-12-01 |
| `{{manifest.holdout_bound_10k}}` | the same bound per 10,000 events | 3 / totals.benign_holdout * 10000 | 4.8 | filled 2026-12-01 |

### data/corpus-web/manifest.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{web.cap}}` | benign events per file in the browser's sample | cap_per_benign_file | 5,000 | filled 2026-12-01 |

### data/corpus/attacks/T1197__bitsadmin.jsonl

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{bits.events}}` | events in the BITS jobs incident | line count of data/corpus/attacks/T1197__bitsadmin.jsonl | 9 | filled 2026-12-01 |

### engine/gate.config.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{gate.mutant_recall}}` | least share of fresh variants a rule must catch | mutantRecallMin | 70% | filled 2026-12-01 |
| `{{gate.min_mutants}}` | least number of fresh variants | minMutantsTested | 30 | filled 2026-12-01 |
| `{{gate.holdout_min}}` | least number of held-out events | holdoutMinEvents | 1,000 | filled 2026-12-01 |
| `{{gate.runtime_share}}` | most a rule may add to the ruleset's running time | runtimeShareMax | 5% | filled 2026-12-01 |

### python3 harness/compare.py harness/out/sigmahq_matches.json engine/out/match-sigmahq.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{parity.rules_compared}}` | rules both evaluators ran | first line, the number after 'rules compared:' | 1,192 | filled 2026-12-01 |
| `{{parity.rules_identical}}` | of those, rules that matched exactly the same events | first line, the number after 'identical:' | 1,192 | filled 2026-12-01 |

### harness/out/sigmahq_matches.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{parity.events}}` | real events both evaluators read | meta.events | 6,679 | filled 2026-12-01 |

### docs/key-moment/run.log

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{key.context_ms}}` | one-time setup: baseline fit and ruleset compile | the number after 'context' on the line starting 'context' | 873 | filled 2026-12-01 |
| `{{key.response_ms}}` | time from incident to signed certificate, after setup | the number after 'response' on the line starting 'context' | 2,775 | filled 2026-12-01 |

### docs/key-moment/events.jsonl

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{key.bred_ms}}` | time from incident to the winning rule | t of the event with type 'winner' | 388 | filled 2026-12-01 |

### docs/key-moment/certificates/695f1bb8-abaf-5123-9928-25ecca8e92ea.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{key.ruleset_pass_ms}}` | one timed pass of the whole SigmaHQ ruleset over the holdout | body.metrics.cost.rulesetMsPer100k * body.metrics.holdout.events / 100000 | 2,327 | filled 2026-12-01 |
| `{{key.fresh_caught}}` | fresh variants caught | body.metrics.mutants.all.caught | 67 | filled 2026-12-01 |
| `{{key.fresh_tested}}` | fresh variants tested | body.metrics.mutants.all.tested | 67 | filled 2026-12-01 |
| `{{key.train_caught}}` | fresh variants caught in the families it trained on | body.metrics.mutants.trainingFamilies.caught | 55 | filled 2026-12-01 |
| `{{key.train_tested}}` | fresh variants tested in those families | body.metrics.mutants.trainingFamilies.tested | 55 | filled 2026-12-01 |
| `{{key.heldout_family}}` | the family it never trained on | body.metrics.mutants.heldOutFamily | argorder | filled 2026-12-01 |
| `{{key.heldout_caught}}` | variants of that family caught | body.metrics.mutants.heldOut.caught | 12 | filled 2026-12-01 |
| `{{key.heldout_tested}}` | variants of that family tested | body.metrics.mutants.heldOut.tested | 12 | filled 2026-12-01 |
| `{{key.sigmahq_fresh_caught}}` | the same variants caught by any SigmaHQ rule | body.metrics.sigmahq.mutantsCaught | 13 | filled 2026-12-01 |
| `{{key.holdout_hits}}` | hits on held-out benign events | body.metrics.holdout.hits | 0 | filled 2026-12-01 |
| `{{key.holdout_events}}` | held-out benign events | body.metrics.holdout.events | 6,313 | filled 2026-12-01 |
| `{{key.verdict}}` | the gate's verdict | body.gate.verdict | shadow | filled 2026-12-01 |
| `{{key.rule_cell}}` | the rule's detection, escaped for a table cell | body.rule.yaml, detection block | `CommandLine\\|contains\\|all: AntiSpyware, Defender` | filled 2026-12-01 |

### harness/export/out/parity.json

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{export.rules}}` | rules the export parity run checked | rows.length | 1,195 | filled 2026-12-01 |
| `{{export.bred_rules}}` | of those, rules from engine/out/rules (the rest are SigmaHQ's) | rows.length minus manifest rules.count | 2 | filled 2026-12-01 |
| `{{export.events}}` | corpus events each exported query was evaluated on | events | 14,104 | filled 2026-12-01 |
| `{{export.targets}}` | query languages and products exported to | summary, number of targets | 6 | filled 2026-12-01 |
| `{{export.neg_cells}}` | cells the negative control altered | negative_control[*].mutated, summed | 745 | filled 2026-12-01 |
| `{{export.neg_detected}}` | of those, cells where the checker reported different hits | negative_control[*].detected, summed | 745 | filled 2026-12-01 |
| `{{export.pysigma}}` | pySigma version the exports ran on | versions.pysigma | 1.5.1 | filled 2026-12-01 |

### site/public/CREDITS.txt

| Placeholder | Meaning | Path | Value | Status |
|---|---|---|---|---|
| `{{credits.sounds}}` | CC0 recordings credited in site/public/CREDITS.txt | count of lines of the form "title" by author | 9 | filled 2026-12-01 |
| `{{credits.authors}}` | their authors | the authors on those lines, sorted | bevibeldesign, Kinoton, Lunardrive, Tim_Verberne, TimBahrij, Trainscough5407, velkstar and waheegle | filled 2026-12-01 |

The table `{{block:export_matrix}}` (the SIEM export round-trip parity matrix: per target, how many rules fell in each status) is read from harness/export/out/parity.json, summary[target][status].

The table `{{block:libraries}}` (libraries and their installed versions, from each package-lock.json and uv.lock) is read from the package-lock.json of engine, server, mcp, site, console and transparency, and the uv.lock of data, harness and harness/export, package-lock.json packages[node_modules/<name>].version; uv.lock [[package]] version.

The table `{{block:innate_curve}}` (novelty against the benign alert rate, default model and the engine 0.1.0 model) is read from engine/out/bench.json, summary.innate.curves[label==chosen and label=='v2 (engine 0.1.0)'].points[*]: oofRate, all, halfB, sigmahqMissed, holdout.
<!-- END values -->
