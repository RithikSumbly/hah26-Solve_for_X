# Mithridate bench

Seed 1. Generated 2026-11-30T08:53:04.802Z by mithridate-engine 0.4.2. Every attack file is treated as unseen: the baseline and self are benign.train only, the holdout is read only by the experiment, and SigmaHQ is the existing ruleset (1193 rule files).

Fresh variants are seed set B, generated after selection, with exact duplicates of training variants removed. "Ours" and "SigmaHQ" are scored on the same variants. Ties are reported as ties.

## Headline (never blended)

- Like-for-like: on the 15 files where SigmaHQ already catches every original event (nothing deployed, our rule bred for comparison only), fresh variants caught: ours 737/772 (95%), SigmaHQ any rule 768/772 (99%), SigmaHQ medium+ 759/772 (98%). Per file: 1 ours better, 10 ties, 4 SigmaHQ better.
- Coverage gaps: on the 13 files where SigmaHQ missed 79 original events, 11 bred rules passed the gate (shadow) and 2 were rejected. Fresh variants caught: ours 524/526 (100%), SigmaHQ 173/526 (33%) (low by construction: it missed the originals). Per file: 11 ours better, 0 ties, 0 SigmaHQ better, 2 with no rule (rejected: no command-line behaviour to anchor one).
- Process trees: 37 of the 79 attack events SigmaHQ misses have a descendant process that SigmaHQ catches. On 6 of the 13 gap files every miss is covered one process later; on 7 every process tree has a SigmaHQ-caught event. Gap-file trees with a caught event: SigmaHQ 140/165, SigmaHQ or our released rules 150/165.
- Benign holdout (6313 unique events from hosts not in training): our 11 released rules hit 0 (zero is required by the gate); all 26 bred rules, rejected ones included, hit 0. SigmaHQ medium+ (the fair comparison): 9 of 1133 rules fire, on 30 events. SigmaHQ all rules: 18 of 1193 fire, on 236 events.
- Cross-procedure (a rule bred on one file, tested on the other files of its technique), report half B: 74/509 (14.5%) with every bred rule, 74/509 (14.5%) with only the 15 rules that passed the gate's quality checks. Tuning half A: 2/49 (4.1%); 2/49 (4.1%).

## Summary (continuity with earlier runs)

- Attack files: 28 (366 events). SigmaHQ already catches 287 original events with any rule, 275 with medium/high/critical rules.
- Innate layer (novelty, 1% out-of-fold benign rate): flagged 124 of 366 attack events.
- Verdicts: 15 known (nothing deployed), 11 shadow, 2 reject.
- Fresh variants, all files with a bred rule, blended (not a fair comparison: it mixes the like-for-like files with gap files where SigmaHQ missed the original by construction; kept for continuity): ours 1261/1298 (97%); SigmaHQ any rule 941/1298 (72%); SigmaHQ medium+ 932/1298 (72%).
- Blind families (a mutation family tested on a file's fresh variants where our rule caught none): 1 in total, across 1 of 26 files with a bred rule.
- Held-out mutation family only: ours 271/301 (90%); SigmaHQ 275/301 (91%).
- Like-for-like (files SigmaHQ already catches, so the rule is bred for comparison only): ours 737/772 (95%) vs SigmaHQ any rule 768/772 (99%) (medium+ 759/772 (98%)); per file 1 ours better, 10 ties, 4 SigmaHQ better.
- Coverage gaps (files where SigmaHQ missed at least one original event): per file 11 ours better, 0 ties, 0 SigmaHQ better. SigmaHQ's low recall here is expected, since it missed the originals.
- Benign holdout (6313 unique events): our bred rules hit 0 events in total (0 rules with any hit). The SigmaHQ ruleset hits 236 unique holdout events with any rule, 30 with medium+ rules.
- Second sample (other files of the same technique): our rules caught 76 of 558 events; 46 of 301 events of the same program.
- Variants of caught incidents that slipped past every SigmaHQ rule, run as their own incident: 1; 1 reached shadow.
- Antigen groups (round 4): 15 files have more than one group. Beyond group 0, 56 groups were bred: 24 shadow, 14 reject, 18 known. Released later-group rules hit 0 holdout events (all bred later groups: 2). 0 events were past the group cap. Every per-file figure in this report uses group 0.
- Timing: context 1010 ms (baseline fit and ruleset compile), median response 777 ms, whole bench 119942 ms.

## Per file

| File | Events | SigmaHQ on originals (any / med+) | Innate | Verdict | Seeds | Ours on fresh variants | SigmaHQ any / med+ on same | Held-out family: ours / SigmaHQ | Quote family: ours / SigmaHQ | Blind families | Ours on holdout (95% upper) | SigmaHQ firing rules on holdout (low / med+) | Second sample (same program) | Process trees caught: SigmaHQ / ours / either | SigmaHQ misses with a caught descendant | Result |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| T1003.001__lsass-dump | 17 | 17 / 17 | 0 | known | 6 notprocdump.exe | 48/48 (100%) | 48/48 (100%) / 48/48 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/1 (0/0) | 10/10 / 3/10 / 10/10 | none missed | tie |
| T1003.001__otrf-comsvcs-minidump | 1 | 1 / 1 | 0 | known | 1 rundll32.exe | 31/31 (100%) | 31/31 (100%) / 31/31 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 2/17 (1/1) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1036.003__renamed-system-binary | 7 | 7 / 7 | 6 | known | 3 lsm.exe | 48/48 (100%) | 48/48 (100%) / 48/48 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | none | 7/7 / 3/7 / 7/7 | none missed | tie |
| T1047__otrf-wmic-xsl | 1 | 1 / 1 | 0 | known | 1 wmic.exe | 30/30 (100%) | 30/30 (100%) / 30/30 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/16 (0/8) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1047__wmic-atomics | 16 | 8 / 7 | 4 | shadow | 2 cmd.exe | 48/48 (100%) | 14/48 (29%) / 14/48 (29%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | 0/1 (0/0) | 8/8 / 2/8 / 8/8 | 8 of 8 (all covered one process later) | ours better |
| T1053.005__otrf-empire-schtasks | 1 | 1 / 1 | 1 | known | 1 schtasks.exe | 67/67 (100%) | 67/67 (100%) / 67/67 (100%) | argorder: 12/12 (100%) / 12/12 (100%) | 12/12 / 12/12 | 0 | 0/6313 (4.8/10k) | 2 / 1 | 0/14 (0/8) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1053.005__schtasks-create | 14 | 4 / 3 | 5 | shadow | 1 schtasks.exe | 65/67 (97%) | 14/67 (21%) / 14/67 (21%) | argorder: 12/12 (100%) / 0/12 (0%) | 10/12 / 0/12 | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/1 (0/1) | 3/6 / 2/6 / 4/6 | 3 of 10 | ours better |
| T1059.001__download-cradle | 30 | 30 / 29 | 16 | known | 9 cmd.exe | 52/52 (100%) | 52/52 (100%) / 52/52 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | 0/84 (0/27) | 21/21 / 18/21 / 21/21 | none missed | tie |
| T1059.001__encoded-hidden-powershell | 60 | 59 / 59 | 38 | shadow | 1 cmd.exe | 44/44 (100%) | 14/44 (32%) / 14/44 (32%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | 4/54 (0/18) | 23/23 / 3/23 / 23/23 | 1 of 1 (all covered one process later) | ours better |
| T1059.001__encoded-powershell | 1 | 1 / 1 | 1 | known | 1 powershell.exe | 56/56 (100%) | 56/56 (100%) / 56/56 (100%) | argorder: 1/1 (100%) / 1/1 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 10 / 0 | 0/113 (0/77) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1059.001__obfuscated-powershell | 23 | 23 / 22 | 16 | known | 12 powershell.exe | 86/91 (95%) | 91/91 (100%) / 91/91 (100%) | argorder: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 10 / 0 | 51/91 (35/64) | 10/10 / 8/10 / 10/10 | none missed | SigmaHQ better |
| T1070.001__wevtutil-clear | 3 | 2 / 2 | 1 | shadow | 1 cmd.exe | 44/44 (100%) | 16/44 (36%) / 16/44 (36%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | none | 2/2 / 1/2 / 2/2 | 1 of 1 (all covered one process later) | ours better |
| T1105__certutil-urlcache | 15 | 13 / 12 | 13 | shadow | 2 cmd.exe | 48/48 (100%) | 18/48 (38%) / 18/48 (38%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | none | 12/12 / 1/12 / 12/12 | 2 of 2 (all covered one process later) | ours better |
| T1140__certutil-decode | 6 | 6 / 6 | 0 | known | 1 certutil.exe | 45/55 (82%) | 55/55 (100%) / 55/55 (100%) | quote: 2/12 (17%) / 12/12 (100%) | 2/12 / 12/12 (held out) | 0 | 0/6313 (4.8/10k) | 0 / 0 | none | 4/4 / 1/4 / 4/4 | none missed | SigmaHQ better |
| T1197__bitsadmin | 9 | 3 / 3 | 2 | shadow | 1 cmd.exe | 43/43 (100%) | 14/43 (33%) / 14/43 (33%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | 0/1 (0/0) | 3/3 / 1/3 / 3/3 | 2 of 6 | ours better |
| T1197__otrf-bitsadmin-download | 1 | 1 / 1 | 1 | known | 1 bitsadmin.exe | 54/56 (96%) | 52/56 (93%) / 52/56 (93%) | quote: 10/12 (83%) / 10/12 (83%) | 10/12 / 10/12 (held out) | 0 | 0/6313 (4.8/10k) | 0 / 0 | 2/9 (1/6) | 1/1 / 1/1 / 1/1 | none missed | ours better |
| T1218.003__otrf-cmstp-uac | 1 | 1 / 1 | 0 | known | 1 cmstp.exe | 43/43 (100%) | 43/43 (100%) / 43/43 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | none | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1218.005__mshta | 39 | 32 / 30 | 1 | shadow | 7 mshta.exe | 36/36 (100%) | 19/36 (53%) / 19/36 (53%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/2 (0/2) | 30/37 / 24/37 / 37/37 | 0 of 7 | ours better |
| T1218.005__otrf-mshta-javascript-sct | 1 | 1 / 1 | 1 | known | 1 mshta.exe | 32/32 (100%) | 32/32 (100%) / 32/32 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/40 (0/36) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1218.005__otrf-mshta-vbscript-hta | 1 | 1 / 1 | 0 | known | 1 mshta.exe | 32/32 (100%) | 32/32 (100%) / 32/32 (100%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | 2/40 (2/36) | 1/1 / 1/1 / 1/1 | none missed | tie |
| T1218.010__otrf-regsvr32-sct | 1 | 1 / 1 | 1 | known | 1 regsvr32.exe | 49/55 (89%) | 55/55 (100%) / 55/55 (100%) | quote: 6/12 (50%) / 12/12 (100%) | 6/12 / 12/12 (held out) | 0 | 0/6313 (4.8/10k) | 0 / 0 | 14/26 (7/13) | 1/1 / 1/1 / 1/1 | none missed | SigmaHQ better |
| T1218.010__regsvr32-scrobj | 26 | 13 / 13 | 5 | shadow | 7 cmd.exe | 56/56 (100%) | 22/56 (39%) / 22/56 (39%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | 1/1 (0/0) | 13/13 / 7/13 / 13/13 | 13 of 13 (all covered one process later) | ours better |
| T1218.011__rundll32-mshtml-and-dll | 33 | 26 / 26 | 8 | shadow | 2 rundll32.exe | 31/31 (100%) | 15/31 (48%) / 15/31 (48%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 0 | none | 17/21 / 4/21 / 18/21 | 1 of 7 | ours better |
| T1490__shadow-copy-delete | 12 | 7 / 7 | 0 | shadow | 1 cmd.exe | 42/42 (100%) | 14/42 (33%) / 14/42 (33%) | rename: 12/12 (100%) / 12/12 (100%) | does not apply | 0 | 0/6313 (4.8/10k) | 0 / 1 | none | 6/6 / 1/6 / 6/6 | 5 of 5 (all covered one process later) | ours better |
| T1548.002__otrf-fodhelper | 2 | 0 / 0 | 0 | reject | 1 fodhelper.exe | n/a | n/a / n/a | none: n/a / n/a | does not apply | n/a | n/a | n/a | 0/20 (0/2) | 0/2 / no rule / 0/2 | 0 of 2 | n/a |
| T1548.002__uac-bypass-fodhelper-eventvwr | 20 | 9 / 4 | 0 | reject | 1 fodhelper.exe | n/a | n/a / n/a | none: n/a / n/a | does not apply | n/a | n/a | n/a | 0/2 (0/2) | 8/11 / no rule / 8/11 | 1 of 11 | n/a |
| T1562.001__defender-disable-atomics | 21 | 15 / 15 | 4 | shadow | 1 reg.exe | 67/67 (100%) | 13/67 (19%) / 13/67 (19%) | argorder: 12/12 (100%) / 0/12 (0%) | 12/12 / 0/12 | 0 | 0/6313 (4.8/10k) | 0 / 0 | 0/4 (0/0) | 15/21 / 1/21 / 16/21 | 0 of 6 | ours better |
| T1562.001__defender-tamper | 4 | 4 / 4 | 0 | known | 3 powershell.exe | 64/76 (84%) | 76/76 (100%) / 67/76 (88%) | encode: 0/12 (0%) / 12/12 (100%) | does not apply | 1: encode | 0/6313 (4.8/10k) | 10 / 0 | 0/21 (0/0) | 4/4 / 3/4 / 4/4 | none missed | SigmaHQ better |

## Variants that slipped past SigmaHQ

SigmaHQ caught the original incident, but this fresh, behaviour-preserving variant fired no SigmaHQ rule. It was run as a new incident; the certificate records the real event it was derived from.

| File | Family | Derived from | Variant command line | Verdict | Ours on its fresh variants | SigmaHQ on same | Ours on holdout | Result |
|---|---|---|---|---|---|---|---|---|
| T1197__otrf-bitsadmin-download | whitespace | d0a014434c2989aa | `bitsadmin.exe  	/transfer /Download 	/priority Foreground https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1197/T1197.md   C:\Users` | shadow | 56/57 (98%) | 9/57 (16%) | 0 | ours better |

## Reading this table

- "known" means SigmaHQ already catches every original event: nothing is deployed, and the bred rule is shown only for comparison. These rows are the like-for-like comparison.
- On shadow and reject rows SigmaHQ missed the original event, so its recall on that event's variants is low by construction; read those rows for coverage gained, not as a contest.
- A zero on the holdout is printed with its rule-of-three bound (3/n at 95%). The holdout is lab captures from hosts different from training; it is not a production false-positive rate.
- SigmaHQ medium+ means rules at level medium, high or critical; informational and low rules are often hunting rules not deployed as alerts.
- Second sample: events of other attack files with the same ATT&CK label. A rule bred on one sample that misses the other sample generalises poorly; that is reported, not hidden.

## Coverage per process tree

An incident is a tree of processes: Sysmon links each process to its parent by ProcessGuid and ParentProcessGuid. A rule that misses a cmd.exe /c wrapper but catches the program the wrapper starts has seen the incident one process later, so coverage is also counted per tree, for SigmaHQ and for our rules (our rule of each file, released or not; "released" counts only shadow rules).

- SigmaHQ misses 79 attack events; 37 of them have a descendant process SigmaHQ catches (37 a child or grandchild).
- Gap files where every SigmaHQ miss has a caught descendant (covered one process later): 6 of 13: T1047__wmic-atomics, T1059.001__encoded-hidden-powershell, T1070.001__wevtutil-clear, T1105__certutil-urlcache, T1218.010__regsvr32-scrobj, T1490__shadow-copy-delete.
- Gap files where every process tree has a SigmaHQ-caught event: 7 of 13: T1047__wmic-atomics, T1059.001__encoded-hidden-powershell, T1070.001__wevtutil-clear, T1105__certutil-urlcache, T1197__bitsadmin, T1218.010__regsvr32-scrobj, T1490__shadow-copy-delete.
- Trees with a caught event, all files: SigmaHQ 205/230; ours 92/230 (released only 47); either 215/230. Gap files only: SigmaHQ 140/165; ours 47/165 (released only 47); either 150/165.

| Gap file | Verdict | Trees | SigmaHQ trees | Our trees | Either | SigmaHQ misses with a caught descendant |
|---|---|---|---|---|---|---|
| T1047__wmic-atomics | shadow | 8 | 8 | 2 | 8 | 8 of 8 (all) |
| T1053.005__schtasks-create | shadow | 6 | 3 | 2 | 4 | 3 of 10 |
| T1059.001__encoded-hidden-powershell | shadow | 23 | 23 | 3 | 23 | 1 of 1 (all) |
| T1070.001__wevtutil-clear | shadow | 2 | 2 | 1 | 2 | 1 of 1 (all) |
| T1105__certutil-urlcache | shadow | 12 | 12 | 1 | 12 | 2 of 2 (all) |
| T1197__bitsadmin | shadow | 3 | 3 | 1 | 3 | 2 of 6 |
| T1218.005__mshta | shadow | 37 | 30 | 24 | 37 | 0 of 7 |
| T1218.010__regsvr32-scrobj | shadow | 13 | 13 | 7 | 13 | 13 of 13 (all) |
| T1218.011__rundll32-mshtml-and-dll | shadow | 21 | 17 | 4 | 18 | 1 of 7 |
| T1490__shadow-copy-delete | shadow | 6 | 6 | 1 | 6 | 5 of 5 (all) |
| T1548.002__otrf-fodhelper | reject | 2 | 0 | no rule | 0 | 0 of 2 |
| T1548.002__uac-bypass-fodhelper-eventvwr | reject | 11 | 8 | no rule | 8 | 1 of 11 |
| T1562.001__defender-disable-atomics | shadow | 21 | 15 | 1 | 16 | 0 of 6 |

## Cross-procedure generalisation by technique half

The ATT&CK techniques are split by the salted hash fixed in round 2 (mithridate-split:). Choices that needed measurement on attack data were made on half A; half B is the report half. The round-3 atom policy (below) was written from the product review's named failures and from reading bred rules of every file, so it is not blind to half B; no numeric setting was chosen by measuring recall on half B.

| Half | Techniques | Every bred rule (round-2 measure) | Only rules that passed the gate's quality checks |
|---|---|---|---|
| A (tuning) | T1218.003, T1197, T1490, T1036.003, T1047, T1140, T1548.002, T1105 | 2/49 (4.1%) | 2/49 (4.1%) from 4 rules |
| B (report) | T1218.010, T1003.001, T1053.005, T1070.001, T1059.001, T1218.005, T1562.001, T1218.011 | 74/509 (14.5%) | 74/509 (14.5%) from 15 rules |

## Atom policy (what may never become a rule condition, and why)

Applied to every atom before selection (src/policy.ts). Shadow rules containing a harness string: 0. Atoms of this bench's seeds affected per entry (excluded, or for generic and context entries kept but never allowed to anchor a rule), with examples:

| Entry | Kind | Action | Atoms affected here | Examples | Reason |
|---|---|---|---|---|---|
| harness.atomic-red-team | harness | exclude | 23 | `atomic-red-team`, `atomics`, `/RP At0micStrong` | Atomic Red Team: its folder (C:\AtomicRedTeam\atomics), PowerShell module (Invoke-AtomicTest, PathToAtomicsFolder), and the 'Atomic' prefix its tests give to job, task, file and password names. It names the emulation framework, not the attack. |
| harness.red-canary | harness | exclude | 6 | `redcanaryco` | redcanaryco, the GitHub owner of the Atomic Red Team repository, appears in every payload URL of its tests. |
| harness.technique-id | harness | exclude | 9 | `T1036.003`, `T1220`, `T1197` | An ATT&CK technique id. Emulation frameworks write it into paths, file, task and job names (T1218.010\src, T1053_005_OnLogon); an intrusion does not label its files with the technique it uses. |
| harness.otrf-lab | harness | exclude | 4 | `wardog`, `/TN MordorElevated`, `MordorElevated` | Names from the OTRF Security Datasets (Mordor) lab: its user (wardog), domain (theshire) and task names (MordorElevated). |
| harness.attack-range | harness | exclude | 0 |  | Host and domain names of Splunk's Attack Range, where the splunk/attack_data captures were recorded. |
| harness.test-harnesses | harness | exclude | 1 | `TestHarnesses` | Red Canary's AtomicTestHarnesses folder and test file names (TestHarnesses, Test.hta). |
| harness.stand-in-payload | harness | exclude | 0 |  | calc.exe is the stand-in payload of emulation tests (it proves that execution happened); an intrusion runs something else. |
| harness.test-string | harness | exclude | 0 |  | A stand-in string that an emulation test prints or writes (Write-Host "Hello World"); it is the test's output, not what the command does. |
| one-run.url | one-run | exclude | 0 |  | A URL: where this run fetched its payload. The same command works from any host. |
| one-run.host | one-run | exclude | 6 | `raw.githubusercontent.com` | A host name, domain or IP address of this run. |
| one-run.user-path | one-run | exclude | 0 |  | A user profile, temp, download or staging path: where this run kept its files, chosen by the operator. |
| one-run.sample-identity | one-run | exclude | 1 | `Administrator` | The user, domain or host name of the sample host. |
| one-run.guid | one-run | exclude | 0 |  | A GUID: generated for one object of one run. |
| one-run.hex | one-run | exclude | 1 | `E460BD7-F1C3-4B2E-88BF-4E770A288AF5` | A long hex string: a hash, address or key of one run. |
| one-run.base64 | one-run | exclude | 20 | `ACAAJABuAHUAbABsAAoAJABlAHgAZQBjAF8AdwByAGEAcABwAGUAcgBfAHMA`, `ACAAPQAgACQAaQBuAHAAdQB0ACAAfAAgAE8AdQB0AC0AUwB0AHIAaQBuAGcA`, `ACkACgBJAGYAIAAoAC0AbgBvAHQAIAAkAHMAcABsAGkAdABfAHAAYQByAHQA` | A run of Base64 text: a piece of this run's encoded payload. What the payload does is read from the decoded script instead. |
| one-run.number | one-run | exclude | 0 |  | A bare number: a process id, port, time or size of one run. |
| one-run.random-name | one-run | exclude | 0 |  | A name that looks generated (ten or more letters in one case, under a fifth of them vowels): a random file, job or folder name of one run. |
| generic.registry-type | generic | penalise | 2 | `/t REG_DWORD`, `REG_DWORD` | A registry value type (REG_DWORD, REG_SZ): every reg.exe add uses one, installers and policy scripts included. |
| generic.modifier | generic | penalise | 32 | `-accepteula`, `accepteula`, `/c echo` | A generic modifier switch (force, quiet, silent, all, yes, command, priority) that thousands of benign scripts pass. |
| generic.enum-value | generic | penalise | 12 | `full`, `list`, `csv` | A documented enum value of a switch (Hidden, Bypass, Foreground, Daily, REG_SZ): it sets how a tool runs, not what it does. |
| generic.path-word | generic | penalise | 14 | `System32`, `windows`, `HKLM` | A registry hive or a folder name every Windows path contains (HKLM, Software, Microsoft, Windows, System32): it locates, it does not act. |
| generic.verb | generic | penalise | 12 | `echo`, `get`, `Create` | A verb that every administration tool takes (add, delete, query, get, set, create, start, stop): it names an action class, not this behaviour. |
| generic.powershell | generic | penalise | 24 | `NonI`, `-exec bypass`, `-exec` | A PowerShell host switch, common parameter or enum value (-NoProfile, -WindowStyle Hidden, -ExecutionPolicy Bypass, -Force) that benign automation passes every day; the script it runs is what acts. |
| generic.file-type | generic | penalise | 9 | `.dll`, `.txt`, `.ps1` | A common file type (.ps1, .txt, .exe, .dll, .bat, .log, .tmp, .dat, .zip): it says a file is involved, not what is done with it. |
| context.launcher-parent | context | exclude | 32 | `\powershell.exe`, `\cmd.exe`, `\WmiPrvSE.exe` | The parent is a shell, Explorer or a WMI, WinRM, service or task host: how this process was launched. Atomic Red Team starts every test from powershell.exe or cmd.exe /c, and an attacker picks the launcher as freely, so it is never a condition. |
| context.parent | context | context | 2 | `\procdump.exe`, `\notprocdump.exe` | The parent process is context. It may join a rule, but a rule must also name what the process itself does (a command-line condition), because an attacker can relaunch the same child from another parent. |
| one-run.script-literal | one-run | exclude | 31 | `raw.githubusercontent.com`, `PowerShellMafia`, `PowerSploit` | Text inside a string literal of the PowerShell script: the payload's data (a URL, a file name, a message), not the code that runs. |
| one-run.only-in-run-values | one-run | exclude | 42 | `Windows`, `Temp`, `lsass_dump.dmp` | Occurs only inside URLs, user or temp paths, or harness paths of the seed events: a piece of this run's locations, not of the behaviour. |

## The review's attacks on the dose scene, re-run

Incident: the whitespace variant mcff11667f67bb81 of real event d0a014434c2989aa, `bitsadmin.exe  	/transfer /Download 	/priority Foreground https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1197/T1197.md   C:\Users\wardog\AppData\Local\Temp\bitsadmin1_fl`. Antibody v1 (primary response): shadow.

```yaml
detection:
  selection:
    CommandLine|contains: '/transfer'
  selection_alt1:
    - OriginalFileName: 'bitsadmin.exe'
    - CommandLine|contains: 'bitsadmin'
  condition: selection and selection_alt1
```

Dosed with `bitsadmin.exe  	/tr"ansfer" /Download 	/priority Foreground https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1197/T1197.md   C:\Users\wardog\AppData\Local\Temp\bitsadmin1_`: learned. Evasion named: quote insertion; families learned: quote (16 training variants). Matured. Antibody fc28ba5c-b3d6-5347-bded-8055ec79c8c2 passed the gate and binds this variant. Learned the evasion class (quote insertion) from 16 training variants of every seed, not only from this one.

```yaml
detection:
  selection:
    CommandLine|re|i: '\/["^]{0,8}t["^]{0,8}r["^]{0,8}a["^]{0,8}n["^]{0,8}s["^]{0,8}f["^]{0,8}e["^]{0,8}r'
  selection_alt1:
    - OriginalFileName: 'bitsadmin.exe'
    - CommandLine|contains: 'bitsadmin'
  condition: selection and selection_alt1
```

| Attempt | Still the attack? | Caught by v1 | Caught by v2 | SigmaHQ rules firing |
|---|---|---|---|---|
| review attempt 1: quote insertion in the verb (/tr"ansfer") | yes | no | yes | 0 |
| review attempt 2: quote insertion in the job name (/Down"load") | yes | yes | yes | 0 |
| sibling: quote insertion in /priority (/pri"ority") | yes | yes | yes | 0 |
| review attempt 3: the job renamed (/Download to /UpdateJob) | yes | yes | yes | 0 |
| review bug 1: an unrelated command line | no: No longer the same attack, not learned: it runs notepad and drops -transfer, which define what the incident did. | no | no | 0 |

| Sibling class | Variants | v1 | v2 | SigmaHQ (any rule) |
|---|---|---|---|---|
| every placement of one quote pair in every argument up to 24 characters | 190 | 146/190 | 190/190 | 0/190 |
| quote family variants (one to three arguments, seeds 7919 to 3167600) | 200 | 140/200 | 200/200 | 0/200 |

Run on the full corpus with the bench seed. v1 is the primary response to the dose scene's incident; an antibody counts only if the gate released it (shadow) or it passed every quality check. The first related attempt that v1 misses is dosed through respondDose, which learns the evasion class; v2 is the antibody after that one dose. SigmaHQ counts are rules that fire on the same variant.


## Innate layer: detection against the benign flag rate

The novelty threshold is the (1 - a) quantile of out-of-fold scores of the 6,141 benign training events, so a is the benign flag rate to expect on events like them. Model v3 (default) adds program identity with OriginalFileName, Witten-Bell smoothed pair and argument rarity judged against each program's own history, the folder a binary ran from, an indicator set (URL, encoded content, obfuscation characters, hidden PowerShell) and privilege context (account class and integrity, never the account name). Model v2 is the engine 0.1.0 baseline.

Tuning discipline: techniques are split by a salted hash fixed before any result (mithridate-split:). Every choice that needed attack data (combination rule and pair form, table below) was made on half A only (T1218.003, T1197, T1490, T1036.003, T1047, T1140, T1548.002, T1105; 90 events). Half B (T1218.010, T1003.001, T1053.005, T1070.001, T1059.001, T1218.005, T1562.001, T1218.011; 276 events) is the report half. The benign holdout (other hosts) was read only after the configuration was frozen. The person who designed the features had seen the attack file names, so the feature vocabulary is not blind; the numeric choices are.

| Out-of-fold benign rate | v2: all | v2: half B | v2: SigmaHQ-missed | v3: all | v3: half B | v3: SigmaHQ-missed | v3: per-technique mean | Holdout flag rate v2 / v3 |
|---|---|---|---|---|---|---|---|---|
| 0.10% (measured 0.11%) | 0/366 (0%) | 0/276 (0%) | 0/79 (0%) | 32/366 (8.7%) | 29/276 (11%) | 0/79 (0%) | 8.3% | 0.3% / 0.1% |
| 0.25% (measured 0.26%) | 3/366 (0.8%) | 0/276 (0%) | 0/79 (0%) | 43/366 (12%) | 39/276 (14%) | 1/79 (1.3%) | 11.3% | 0.6% / 0.2% |
| 0.50% (measured 0.50%) | 18/366 (4.9%) | 10/276 (3.6%) | 1/79 (1.3%) | 68/366 (19%) | 54/276 (20%) | 1/79 (1.3%) | 17.3% | 1.0% / 0.9% |
| 1% (measured 1.01%) | 48/366 (13%) | 32/276 (12%) | 4/79 (5.1%) | 124/366 (34%) | 98/276 (36%) | 2/79 (2.5%) | 26.8% | 2.4% / 1.8% |
| 2% (measured 2.00%) | 81/366 (22%) | 51/276 (18%) | 6/79 (7.6%) | 198/366 (54%) | 163/276 (59%) | 15/79 (19%) | 45.5% | 3.7% / 2.8% |
| 5% (measured 5.00%) | 208/366 (57%) | 161/276 (58%) | 23/79 (29%) | 290/366 (79%) | 222/276 (80%) | 49/79 (62%) | 76.2% | 8.0% / 9.2% |

At the default operating point (1%): v3 flags 124/366 (34%) of attack events (half B 98/276 (36%)), v2 48/366 (13%) (half B 32/276 (12%)). Holdout flag rate (hosts never seen): v3 1.8%, v2 2.4%. Of the 79 attack events no SigmaHQ rule catches, v3 flags 2 at 1% and 49 at 5%: the innate layer is not what finds them, which is why respond() defaults to the "reported" policy. Fit 356 ms, 103 microseconds per event.

Ablations at 1%, reported for information; none was used to choose. 2 score higher than the default on both halves (without context (account and integrity); without location), which suggests the Fisher sum pays for noisy components; switching now would be choosing on the report half, so the frozen default stays.

| Configuration | All | Half A | Half B | SigmaHQ-missed | Holdout flag rate |
|---|---|---|---|---|---|
| v2 (engine 0.1.0) | 48/366 (13%) | 16/90 (18%) | 32/276 (12%) | 4/79 (5.1%) | 2.4% |
| v3 (default) | 124/366 (34%) | 26/90 (29%) | 98/276 (36%) | 2/79 (2.5%) | 1.8% |
| v3 without context (account and integrity) | 155/366 (42%) | 29/90 (32%) | 126/276 (46%) | 7/79 (8.9%) | 1.9% |
| v3 without indicators | 37/366 (10%) | 10/90 (11%) | 27/276 (9.8%) | 1/79 (1.3%) | 1.7% |
| v3 without location | 172/366 (47%) | 28/90 (31%) | 144/276 (52%) | 10/79 (13%) | 1.6% |

Selection on half A (every configuration compared, half-A events only; criterion fixed in advance: recall at 1%, then the mean over the operating points):

| Configuration | 0.10% | 0.25% | 0.50% | 1% | 2% | 5% |
|---|---|---|---|---|---|---|
| v2 (engine 0.1.0) | 0/90 | 3/90 | 8/90 | 16/90 | 30/90 | 47/90 |
| v3, conditional pair, fisher | 1/90 | 2/90 | 14/90 | 24/90 | 36/90 | 57/90 |
| v3, conditional pair, cauchy | 5/90 | 7/90 | 9/90 | 11/90 | 16/90 | 45/90 |
| v3, conditional pair, tippett | 5/90 | 7/90 | 9/90 | 10/90 | 12/90 | 45/90 |
| v3, conditional pair, surprisal | 1/90 | 1/90 | 1/90 | 22/90 | 37/90 | 69/90 |
| v3, pmi pair, fisher (chosen) | 3/90 | 4/90 | 14/90 | 26/90 | 35/90 | 68/90 |
| v3, pmi pair, cauchy | 5/90 | 7/90 | 9/90 | 12/90 | 15/90 | 50/90 |
| v3, pmi pair, tippett | 5/90 | 7/90 | 9/90 | 10/90 | 12/90 | 45/90 |
| v3, pmi pair, surprisal | 1/90 | 1/90 | 3/90 | 25/90 | 44/90 | 69/90 |

Reasons for a flagged half-B event (otrf-empire-schtasks, d611214d5f26f3ba, 41.27 bits against 30.06):

- The command line carries encoded content; schtasks.exe never did in 43 benign runs, and 88 of 6,141 benign events do. (<0.1% of benign events are as unusual.)
- Rarest arguments for schtasks.exe (a signed Windows binary that can run other code or move files (LOLBAS)): "-noni" (never in benign training); "convert" (never in benign training); "debug" (never in benign training). (<0.1% of benign events are as unusual.)
- powershell.exe never started schtasks.exe; it started 5 other programs 22 times. (1.7% of benign events are as unusual.)
- schtasks.exe ran at High integrity as an interactive user; 5 of its 43 benign runs did. (3.7% of benign events are as unusual.)
- Foreign: 41.3 bits against a threshold of 30.1 bits, which 1% of benign training events exceed out of fold (<0.1% are at least this foreign).

Reasons for an unflagged half-B event (lsass-dump, 8dcf09eb74f542fd, 17.95 bits against 30.06):

- Rarest arguments for powershell.exe (a command shell): names a dmp file (never in benign training); "cmd" (never in benign training); "exist" (never in benign training). (0.9% of benign events are as unusual.)
- Within self: 18.0 bits against a threshold of 30.1 bits.

## Secondary immune response against its primary control

Each secondary step re-enters selection from the current memory antibody to cover a new file of the same technique: generation 0 is the memory antibody and copies of it repaired to bind the new seeds, and naive proposals join only as later immigrants. The control is a primary response to exactly the same seeds, mutants and selection budget, from the naive repertoire only. Both stop at the first generation whose best candidate binds every seed and every training variant. "From memory" means the winner's lineage starts at the memory antibody. (Memory-first was adopted after a first run in which naive proposals, mixed into generation 0, won 5 of 8 steps; that run is described in BUILD_LOG.)

- Steps: 11. Both matured: 1; only the secondary: 10; only the control: 0; neither: 0.
- Generations to a complete antibody, where both matured: secondary fewer 0, tie 1, control fewer 0. Candidates born up to it: secondary fewer 1, tie 0, control fewer 0.
- Median selection time where both matured: secondary 11 ms, control 10 ms. Median whole response: secondary 217 ms, control 57 ms (includes the experiment, measured on this machine).
- Winner descends from the memory antibody: 11 of 11. Passed the gate's quality checks: secondary 10, control 1.

| Technique | New file | Secondary: verdict, from memory, generations to complete, born, selection ms | Control: verdict, generations to complete, born, selection ms | Faster |
|---|---|---|---|---|
| T1003.001 | otrf-comsvcs-minidump (1 new seed) | known, yes, 1, 3, 8 | known, never, 0, 0 | only secondary matured |
| T1047 | wmic-atomics (2 new seeds) | shadow, yes, 1, 24, 77 | reject, never, 0, 0 | only secondary matured |
| T1053.005 | schtasks-create (1 new seed) | reject, yes, never, 100, 644 | reject, never, 24, 5 | only secondary matured |
| T1059.001 | encoded-hidden-powershell (1 new seed) | shadow, yes, 1, 4, 11 | shadow, 1, 7, 10 | tie |
| T1059.001 | encoded-powershell (1 new seed) | known, yes, never, 27, 91 | known, never, 0, 0 | only secondary matured |
| T1059.001 | obfuscated-powershell (12 new seeds) | known, yes, never, 39, 100 | known, never, 0, 0 | only secondary matured |
| T1197 | otrf-bitsadmin-download (1 new seed) | known, yes, never, 79, 354 | known, never, 0, 0 | only secondary matured |
| T1218.005 | otrf-mshta-javascript-sct (1 new seed) | known, yes, 1, 5, 11 | known, never, 0, 0 | only secondary matured |
| T1218.005 | otrf-mshta-vbscript-hta (1 new seed) | known, yes, 1, 7, 13 | known, never, 0, 0 | only secondary matured |
| T1218.010 | regsvr32-scrobj (3 new seeds) | shadow, yes, never, 61, 325 | reject, never, 0, 0 | only secondary matured |
| T1562.001 | defender-tamper (3 new seeds) | known, yes, never, 50, 85 | known, never, 0, 0 | only secondary matured |

## Immune memory over exposures

Protocol: files of a technique in name order; until a memory exists each file is a primary response, then each further file is a secondary response from the memory. An antibody becomes or replaces the memory only if it binds every seed and passes the gate's quality checks (every check except new coverage over SigmaHQ). After every exposure the current antibody is tested on every file of the technique; a file marked * has not been an exposure yet, so its coverage is out of sample. Self hits are benign training events the antibody fires on (negative selection keeps this at zero by construction; counted anyway). Holdout hits are from that step's experiment.

Read the antibodies, not only the counts: each step's YAML is in bench.json (exposureCurves[].steps[].yaml). A matured antibody accumulates alternatives. Since round 3 the atom policy removes harness strings, test strings and one run's values before selection, so round 2's example (an alternative "Hello", printed by one test) can no longer occur; with 6,141 benign events neither negative selection nor the holdout can rule out every remaining instance string, so they are penalised and listed. Where the holdout did catch a too-broad version, the memory was kept and the step shows reject.

Every file detected: 7 of 9 techniques. Out of sample (a file's coverage just before its own exposure, by the memory of the files before it): 1 of 12 files already had an event bound. Self hits: 0 at every step.

### T1003.001 (2 files): every file detected after 2 exposures

| Exposure | File | Response | Verdict | Memory | lsass-dump | otrf-comsvcs-minidump | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | lsass-dump | primary | known | updated | 8/17 | 0/1* | 8/18 (44%) | 0/6141 | 0 |
| 2 | otrf-comsvcs-minidump | secondary | known | updated | 10/17 | 1/1 | 11/18 (61%) | 0/6141 | 0 |

### T1047 (2 files): every file detected after 2 exposures

| Exposure | File | Response | Verdict | Memory | otrf-wmic-xsl | wmic-atomics | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | otrf-wmic-xsl | primary | known | updated | 1/1 | 0/16* | 1/17 (5.9%) | 0/6141 | 0 |
| 2 | wmic-atomics | secondary | shadow | updated | 1/1 | 4/16 | 5/17 (29%) | 0/6141 | 0 |

### T1053.005 (2 files): never detected every file

| Exposure | File | Response | Verdict | Memory | otrf-empire-schtasks | schtasks-create | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | otrf-empire-schtasks | primary | known | updated | 1/1 | 0/14* | 1/15 (6.7%) | 0/6141 | 0 |
| 2 | schtasks-create | secondary | reject | kept | 1/1 | 0/14 | 1/15 (6.7%) | 0/6141 | 2 |

### T1059.001 (4 files): every file detected after 4 exposures

| Exposure | File | Response | Verdict | Memory | download-cradle | encoded-hidden-powershell | encoded-powershell | obfuscated-powershell | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|---|---|
| 1 | download-cradle | primary | known | updated | 27/30 | 0/60* | 0/1* | 0/23* | 27/114 (24%) | 0/6141 | 0 |
| 2 | encoded-hidden-powershell | secondary | shadow | updated | 27/30 | 4/60 | 0/1* | 0/23* | 31/114 (27%) | 0/6141 | 0 |
| 3 | encoded-powershell | secondary | known | updated | 27/30 | 4/60 | 1/1 | 0/23* | 32/114 (28%) | 0/6141 | 0 |
| 4 | obfuscated-powershell | secondary | known | updated | 27/30 | 55/60 | 1/1 | 20/23 | 103/114 (90%) | 0/6141 | 0 |

### T1197 (2 files): every file detected after 2 exposures

| Exposure | File | Response | Verdict | Memory | bitsadmin | otrf-bitsadmin-download | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | bitsadmin | primary | shadow | updated | 1/9 | 0/1* | 1/10 (10%) | 0/6141 | 0 |
| 2 | otrf-bitsadmin-download | secondary | known | updated | 4/9 | 1/1 | 5/10 (50%) | 0/6141 | 0 |

### T1218.005 (3 files): every file detected after 3 exposures

| Exposure | File | Response | Verdict | Memory | mshta | otrf-mshta-javascript-sct | otrf-mshta-vbscript-hta | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|---|
| 1 | mshta | primary | shadow | updated | 26/39 | 0/1* | 0/1* | 26/41 (63%) | 0/6141 | 0 |
| 2 | otrf-mshta-javascript-sct | secondary | known | updated | 26/39 | 1/1 | 0/1* | 27/41 (66%) | 0/6141 | 0 |
| 3 | otrf-mshta-vbscript-hta | secondary | known | updated | 28/39 | 1/1 | 1/1 | 30/41 (73%) | 0/6141 | 0 |

### T1218.010 (2 files): every file detected after 1 exposure

| Exposure | File | Response | Verdict | Memory | otrf-regsvr32-sct | regsvr32-scrobj | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | otrf-regsvr32-sct | primary | known | updated | 1/1 | 14/26* | 15/27 (56%) | 0/6141 | 0 |
| 2 | regsvr32-scrobj | secondary | shadow | updated | 1/1 | 17/26 | 18/27 (67%) | 0/6141 | 0 |

### T1548.002 (2 files): never detected every file

| Exposure | File | Response | Verdict | Memory | otrf-fodhelper | uac-bypass-fodhelper-eventvwr | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | otrf-fodhelper | primary | reject | none | 0/2 | 0/20* | 0/22 (0%) | 0/6141 | n/a |
| 2 | uac-bypass-fodhelper-eventvwr | primary | reject | none | 0/2 | 0/20 | 0/22 (0%) | 0/6141 | n/a |

### T1562.001 (2 files): every file detected after 2 exposures

| Exposure | File | Response | Verdict | Memory | defender-disable-atomics | defender-tamper | All events | Self hits | Holdout hits |
|---|---|---|---|---|---|---|---|---|---|
| 1 | defender-disable-atomics | primary | shadow | updated | 1/21 | 0/4* | 1/25 (4.0%) | 0/6141 | 0 |
| 2 | defender-tamper | secondary | known | updated | 1/21 | 3/4 | 4/25 (16%) | 0/6141 | 0 |

## Generalisation across procedures (primary rules only)

Each primary rule bred on one file (row), tested on every other file of the same technique (column), as caught/events. This is the honest cross-procedure number before any secondary response: 76/558 (14%) overall. Ties are ties and misses are shown.

**T1003.001** (rule bred on the row's file; 2/18 (11%) across files)

| Rule from | lsass-dump | otrf-comsvcs-minidump |
|---|---|---|
| lsass-dump | (own) | 0/1 |
| otrf-comsvcs-minidump | 2/17 | (own) |

**T1047** (rule bred on the row's file; 0/17 (0%) across files)

| Rule from | otrf-wmic-xsl | wmic-atomics |
|---|---|---|
| otrf-wmic-xsl | (own) | 0/16 |
| wmic-atomics | 0/1 | (own) |

**T1053.005** (rule bred on the row's file; 0/15 (0%) across files)

| Rule from | otrf-empire-schtasks | schtasks-create |
|---|---|---|
| otrf-empire-schtasks | (own) | 0/14 |
| schtasks-create | 0/1 | (own) |

**T1059.001** (rule bred on the row's file; 55/342 (16%) across files)

| Rule from | download-cradle | encoded-hidden-powershell | encoded-powershell | obfuscated-powershell |
|---|---|---|---|---|
| download-cradle | (own) | 0/60 | 0/1 | 0/23 |
| encoded-hidden-powershell | 4/30 | (own) | 0/1 | 0/23 |
| encoded-powershell | 0/30 | 0/60 | (own) | 0/23 |
| obfuscated-powershell | 0/30 | 51/60 | 0/1 | (own) |

**T1197** (rule bred on the row's file; 2/10 (20%) across files)

| Rule from | bitsadmin | otrf-bitsadmin-download |
|---|---|---|
| bitsadmin | (own) | 0/1 |
| otrf-bitsadmin-download | 2/9 | (own) |

**T1218.005** (rule bred on the row's file; 2/82 (2.4%) across files)

| Rule from | mshta | otrf-mshta-javascript-sct | otrf-mshta-vbscript-hta |
|---|---|---|---|
| mshta | (own) | 0/1 | 0/1 |
| otrf-mshta-javascript-sct | 0/39 | (own) | 0/1 |
| otrf-mshta-vbscript-hta | 2/39 | 0/1 | (own) |

**T1218.010** (rule bred on the row's file; 15/27 (56%) across files)

| Rule from | otrf-regsvr32-sct | regsvr32-scrobj |
|---|---|---|
| otrf-regsvr32-sct | (own) | 14/26 |
| regsvr32-scrobj | 1/1 | (own) |

**T1548.002** (rule bred on the row's file; 0/22 (0%) across files)

| Rule from | otrf-fodhelper | uac-bypass-fodhelper-eventvwr |
|---|---|---|
| otrf-fodhelper | (own) | no rule |
| uac-bypass-fodhelper-eventvwr | no rule | (own) |

**T1562.001** (rule bred on the row's file; 0/25 (0%) across files)

| Rule from | defender-disable-atomics | defender-tamper |
|---|---|---|
| defender-disable-atomics | (own) | 0/4 |
| defender-tamper | 0/21 | (own) |

## The visitor's dose (evaluate path)

Every fresh certificate variant that changed only the command line (445) was replayed through evaluateVariant: the real source event with the variant's command line, tested clause by clause, plus all SigmaHQ rules, the injection scan and the novelty score. It agreed with the rule on the variant itself 445 of 445 times; 408 were bound. Warm latency: median 0.505 ms, 95th percentile 2.368 ms, max 6.049 ms. Cold (first call per antibody, which compiles it): median 0.913 ms, max 6.279 ms. Measured on this machine.


## Summiting the Pyramid robustness

MITRE CTID Summiting the Pyramid level per rule (1 easiest to evade, 5 hardest), scored by STP's own method: ANDed observables take the lowest level, ORed the highest. Method, mapping table and sources in `engine/src/stp.ts`.

| Rules | Level (lower end) | Level (upper end, ambiguous resolved up) | Limiting field |
|---|---|---|---|
| Our bred rules (65) | L1 2, L2 63, L3 0, L4 0, L5 0 | L1 2, L2 0, L3 63, L4 0, L5 0 | CommandLine 62, Image 2, OriginalFileName 1 |
| Of those, released to shadow (35) | L1 0, L2 35, L3 0, L4 0, L5 0 | | |
| SigmaHQ rules that fire on these attack files (95) | L1 26, L2 69, L3 0, L4 0, L5 0 | L1 26, L2 0, L3 68, L4 0, L5 1 | OriginalFileName 48, CommandLine 21, Image 18, ParentImage 8 |

STP level 1 is the easiest to evade, 5 the hardest. 'level' is the lower end of the interval STP's own pages allow (a field two pages disagree on, or that no page maps, is scored at its lowest); 'levelMaxIfAmbiguousResolvedUp' is the upper end. The event-source column is not scored: STP's pages disagree on Sysmon Event ID 1. Modifiers are not scored: STP gives no rule for match modes.

Level names: 1 Ephemeral; 2 Implementation / Attacker-Controlled; 3 System-Constrained Interaction; 4 Low-Variance Behaviors / Core Sometimes; 5 Invariant Behaviors / Core to Technique.

## Rule algebra: bred rules against SigmaHQ, decided

Each rule below was related to all 1193 SigmaHQ rules (1193 modelled exactly) by the rule algebra (engine/src/algebra): subsumption both ways and overlap, decided over the event domain, not sampled. Every non-subsumption and every overlap comes with a witness event that the engine's compiled rules were run on; witnesses the engine contradicted: 0. Domain: sysmon-eid1 (CONTRACT section 3).

- Rules checked: 77 (65 bred, 1 variant, 1 dose, 10 memory); rule pairs decided: 91861; undecided pairs: 0.
- Duplicates of a SigmaHQ rule (a SigmaHQ rule matches every event the bred rule matches): 2.
  - T1003.001__lsass-dump.jsonl group 0 (bench verdict known): inside ffa6861c-4461-4f59-8a41-578c39f3f23e (LSASS Dump Keyword In CommandLine)
  - T1003.001__lsass-dump.jsonl group 4 (bench verdict known): inside ffa6861c-4461-4f59-8a41-578c39f3f23e (LSASS Dump Keyword In CommandLine)
- Strict generalisations (the bred rule matches every event a SigmaHQ rule matches, and more): 4 rules.
  - T1053.005__otrf-empire-schtasks.jsonl group 0: 56c217c3-2de2-479b-990f-5c109ba8458f (HackTool - Default PowerSploit/Empire Scheduled Task Creation)
  - T1218.005__otrf-mshta-vbscript-hta.jsonl group 0: 921aa10f-2e74-4cca-9498-98f9ca4d6fdf (Registry Modification Attempt Via VBScript)
  - memory T1059.001 after exposure 2 (T1059.001__encoded-hidden-powershell.jsonl): e6c54d94-498c-4562-a37c-b469d8e9a275 (Suspicious PowerShell Download and Execute Pattern)
  - memory T1218.005 after exposure 3 (T1218.005__otrf-mshta-vbscript-hta.jsonl): ac20ae82-8758-4f38-958e-b44a3140ca88 (Invoke-Obfuscation Via Use MSHTA)
- Union coverage (is there an event the bred rule fires and no SigmaHQ rule fires?): new coverage 75, covered by a union of SigmaHQ rules 2, never fires 0, undecided 0.
- Relations over all pairs: subsumed by 2, equivalent 0, generalises 4, overlaps 91427, disjoint 428, undecided 0.
- Narrowing suggestions from SigmaHQ's own exclusions (applies only where the bred rule lies inside the SigmaHQ rule's selections or those selections fire on the incident): 557.
- Differential check: 434 subsumption and disjointness verdicts run on every corpus event (5563880 evaluations): 0 contradictions.
- Time: 57.3 s in all; one rule against all 1193 SigmaHQ rules (with union coverage and narrowing) median 470 ms, p95 2142 ms, max 3233 ms; 0.585 ms per rule pair.

| Rule | From | Bench verdict | Inside SigmaHQ | Generalises | Overlaps | Disjoint | Undecided | New coverage witness (no SigmaHQ rule fires) |
|---|---|---|---|---|---|---|---|---|
| Foreign notprocdump.exe behaviour from incident 60443016 | T1003.001__lsass-dump.jsonl group 0 | known | 1 | 0 | 1189 | 3 | 0 | none: covered by ffa6861c |
| Foreign rundll32.exe behaviour from incident 60443016 | T1003.001__lsass-dump.jsonl group 1 | known | 0 | 0 | 1187 | 6 | 0 | `CommandLine="comsvcs.dll.dmp"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 60443016 | T1003.001__lsass-dump.jsonl group 2 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine=".dmp"  Image="\cmd.exe"  OriginalFileName="cmd.exe"  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 60443016 | T1003.001__lsass-dump.jsonl group 3 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine="cmd"  Image="\reg.exe"  OriginalFileName="powershell.exe"  ParentImage=":\windows\explorer.exe"  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 60443016 | T1003.001__lsass-dump.jsonl group 4 | known | 1 | 0 | 1189 | 3 | 0 | none: covered by ffa6861c |
| Foreign rundll32.exe behaviour from incident e9a977fb | T1003.001__otrf-comsvcs-minidump.jsonl group 0 | known | 0 | 0 | 1187 | 6 | 0 | `CommandLine="comsvcs.dll.dmp"  Image=""  UtcTime=""` |
| Foreign lsm.exe behaviour from incident 82fefa8d | T1036.003__renamed-system-binary.jsonl group 0 | known | 0 | 0 | 1169 | 24 | 0 | `CommandLine=""  Image="\7z.exe"  OriginalFileName="cmd.exe"  UtcTime=""` |
| Foreign taskhostw.exe behaviour from incident 82fefa8d | T1036.003__renamed-system-binary.jsonl group 3 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine=""  Image="\reg.exe"  OriginalFileName="powershell.exe"  ParentImage=":\windows\explorer.exe"  UtcTime=""` |
| Foreign WMIC.exe behaviour from incident 236f238b | T1047__otrf-wmic-xsl.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine=".xsl/format"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident b11cf797 | T1047__wmic-atomics.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="captionwmic"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident b11cf797 | T1047__wmic-atomics.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="wmic/format"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident b11cf797 | T1047__wmic-atomics.jsonl group 2 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/password/user"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident b11cf797 | T1047__wmic-atomics.jsonl group 3 | shadow | 0 | 0 | 1170 | 23 | 0 | `CommandLine="notepad.exe"  Image="\7z.exe"  OriginalFileName="cmd.exe"  UtcTime=""` |
| Foreign schtasks.exe behaviour from incident 13a44b5b | T1053.005__otrf-empire-schtasks.jsonl group 0 | known | 0 | 1 | 1189 | 3 | 0 | `CommandLine="powershell.exe/tr"  Image=""  UtcTime=""` |
| Foreign schtasks.exe behaviour from incident 82c4b002 | T1053.005__schtasks-create.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/rp/s"  Image=""  UtcTime=""` |
| Foreign schtasks.exe behaviour from incident 82c4b002 | T1053.005__schtasks-create.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/delete/tn spawn"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 82c4b002 | T1053.005__schtasks-create.jsonl group 4 | shadow | 0 | 0 | 1189 | 4 | 0 | `CommandLine="nul/delete"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 82c4b002 | T1053.005__schtasks-create.jsonl group 5 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="schtasks/tn spawn"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 82c4b002 | T1053.005__schtasks-create.jsonl group 7 | shadow | 0 | 0 | 1189 | 4 | 0 | `CommandLine="/ru system/sc onstart"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 01b260b9 | T1059.001__download-cradle.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="iexnew-object"  Image=""  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 01b260b9 | T1059.001__download-cradle.jsonl group 1 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine="new-object"  Image="\reg.exe"  OriginalFileName="powershell.exe"  ParentImage=":\windows\explorer.exe"  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 01b260b9 | T1059.001__download-cradle.jsonl group 2 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="ascii.getstringtext.encoding"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident e84d9f78 | T1059.001__encoded-hidden-powershell.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="downloadfilenet.webclient"  Image=""  UtcTime=""` |
| Foreign powershell.exe behaviour from incident c1f90a25 | T1059.001__encoded-powershell.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="bypasswrite-host"  Image=""  UtcTime=""` |
| Foreign powershell.exe behaviour from incident cf0d1c4f | T1059.001__obfuscated-powershell.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="-e aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-no"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident cf0d1c4f | T1059.001__obfuscated-powershell.jsonl group 1 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="encodedcommandpowershell"  Image=""  UtcTime=""` |
| Foreign powershell.exe behaviour from incident cf0d1c4f | T1059.001__obfuscated-powershell.jsonl group 2 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="chareplac"  Image=""  UtcTime=""` |
| Foreign powershell.exe behaviour from incident cf0d1c4f | T1059.001__obfuscated-powershell.jsonl group 3 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="whoami-non"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 5a27cbcf | T1070.001__wevtutil-clear.jsonl group 0 | shadow | 0 | 0 | 1170 | 23 | 0 | `CommandLine="wevtutil cl"  Image="\7z.exe"  OriginalFileName="cmd.exe"  UtcTime=""` |
| Foreign cmd.exe behaviour from incident d49f1183 | T1105__certutil-urlcache.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="certutil-urlcache"  Image=""  UtcTime=""` |
| Foreign certutil.exe behaviour from incident 74d2a508 | T1140__certutil-decode.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="-decodehex"  Image="\reg.exe"  OriginalFileName="certutil.exe"  UtcTime=""` |
| Foreign certutil.exe behaviour from incident 74d2a508 | T1140__certutil-decode.jsonl group 1 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="—decode"  Image="\reg.exe"  OriginalFileName="certutil.exe"  UtcTime=""` |
| Foreign certutil.exe behaviour from incident 74d2a508 | T1140__certutil-decode.jsonl group 2 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="encode"  Image="\reg.exe"  OriginalFileName="certutil.exe"  UtcTime=""` |
| Foreign certutil.exe behaviour from incident 74d2a508 | T1140__certutil-decode.jsonl group 3 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="-decode"  Image="\reg.exe"  OriginalFileName="certutil.exe"  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 74d2a508 | T1140__certutil-decode.jsonl group 4 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="encode-decode"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/addfile/complete"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/download/transfer"  Image=""  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 2 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/resume"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 3 | shadow | 0 | 0 | 1189 | 4 | 0 | `CommandLine="/create"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 4 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/complete"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 62fd6a67 | T1197__bitsadmin.jsonl group 5 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="notepad.exe/setnotifycmdline"  Image=""  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 00079174 | T1197__otrf-bitsadmin-download.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/transfer"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Foreign bitsadmin.exe behaviour from incident 73f10025 | T1197__otrf-bitsadmin-download.jsonl variant (whitespace) | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/transfer"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Foreign cmstp.exe behaviour from incident 568479f8 | T1218.003__otrf-cmstp-uac.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine=".inf/au"  Image=""  UtcTime=""` |
| Foreign mshta.exe behaviour from incident 34c5c6c2 | T1218.005__mshta.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine=".hta"  Image="\reg.exe"  OriginalFileName="mshta.exe"  UtcTime=""` |
| Foreign mshta.exe behaviour from incident 3ecc88e7 | T1218.005__otrf-mshta-javascript-sct.jsonl group 0 | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="getobject.sct"  Image=""  UtcTime=""` |
| Foreign mshta.exe behaviour from incident 0deaaae9 | T1218.005__otrf-mshta-vbscript-hta.jsonl group 0 | known | 0 | 1 | 1188 | 4 | 0 | `CommandLine="createobjectwscript.shell"  Image=""  UtcTime=""` |
| Foreign regsvr32.exe behaviour from incident a68fb310 | T1218.010__otrf-regsvr32-sct.jsonl group 0 | known | 0 | 0 | 1187 | 6 | 0 | `CommandLine="scrobj.dll/i"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident d941ef8c | T1218.010__regsvr32-scrobj.jsonl group 0 | shadow | 0 | 0 | 1187 | 6 | 0 | `CommandLine="scrobj.dll/i"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident d941ef8c | T1218.010__regsvr32-scrobj.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="processor_architecturegsvr32.exe"  Image=""  UtcTime=""` |
| Foreign rundll32.exe behaviour from incident 4ff18302 | T1218.011__rundll32-mshtml-and-dll.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="dllregister.dll"  Image="\reg.exe"  OriginalFileName="rundll32.exe"  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | T1490__shadow-copy-delete.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="catalogwbadmin"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | T1490__shadow-copy-delete.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="systemstatebackup-keepversions"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | T1490__shadow-copy-delete.jsonl group 2 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="shadowsvssadmin"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | T1490__shadow-copy-delete.jsonl group 3 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="bootstatuspolicy/set"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | T1490__shadow-copy-delete.jsonl group 4 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="shadowcopywmic"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident f0c4ed6b | T1548.002__uac-bypass-fodhelper-eventvwr.jsonl group 2 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="ms-settingsreg"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident f0c4ed6b | T1548.002__uac-bypass-fodhelper-eventvwr.jsonl group 4 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="mscfilereg"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 0 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="antispywaredefender"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 1 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="antivirusdword"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 2 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="currentcontrolwindefend"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 3 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="explorerstartupapproved"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 4 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="currentdefender"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 369040e9 | T1562.001__defender-disable-atomics.jsonl group 5 | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="defender"  Image="\reg.exe"  OriginalFileName="reg.exe"  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 2ec4f7d0 | T1562.001__defender-tamper.jsonl group 0 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine="add-mppreference"  Image="\reg.exe"  OriginalFileName="powershell.exe"  ParentImage=":\windows\explorer.exe"  UtcTime=""` |
| Foreign powershell.exe behaviour from incident 2ec4f7d0 | T1562.001__defender-tamper.jsonl group 1 | known | 0 | 0 | 1170 | 23 | 0 | `CommandLine="exclusionpath"  Image="\reg.exe"  OriginalFileName="powershell.exe"  ParentImage=":\windows\explorer.exe"  UtcTime=""` |
| Matured bitsadmin.exe antibody from memory d30a9fe5, incident afb6a061 | reviewAttacks.dose (learned from one dose) | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="/transfer"  Image=""  OriginalFileName="bitsadmin.exe"  UtcTime=""` |
| Matured notprocdump.exe antibody from memory f04f913a, incident e9a977fb | memory T1003.001 after exposure 2 (T1003.001__otrf-comsvcs-minidump.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine=".dmpcomsvcs.dll"  Image=""  UtcTime=""` |
| Matured WMIC.exe antibody from memory 1b611ebb, incident b11cf797 | memory T1047 after exposure 2 (T1047__wmic-atomics.jsonl) | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="spooler.xsl"  Image=""  UtcTime=""` |
| Matured cmd.exe antibody from memory eccbc7fe, incident e84d9f78 | memory T1059.001 after exposure 2 (T1059.001__encoded-hidden-powershell.jsonl) | shadow | 0 | 1 | 1189 | 3 | 0 | `CommandLine="iexnew-object"  Image=""  UtcTime=""` |
| Matured cmd.exe antibody from memory a3d3d1b7, incident c1f90a25 | memory T1059.001 after exposure 3 (T1059.001__encoded-powershell.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="new-objectpowershell"  Image=""  UtcTime=""` |
| Matured cmd.exe antibody from memory 617a3714, incident cf0d1c4f | memory T1059.001 after exposure 4 (T1059.001__obfuscated-powershell.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="new-objectpowershell"  Image=""  UtcTime=""` |
| Matured cmd.exe antibody from memory 8d7b6cdd, incident 00079174 | memory T1197 after exposure 2 (T1197__otrf-bitsadmin-download.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="bitsadmin/addfile"  Image=""  UtcTime=""` |
| Matured mshta.exe antibody from memory e809f201, incident 3ecc88e7 | memory T1218.005 after exposure 2 (T1218.005__otrf-mshta-javascript-sct.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine=".hta"  Image="\reg.exe"  OriginalFileName="mshta.exe"  UtcTime=""` |
| Matured mshta.exe antibody from memory b63e14c6, incident 0deaaae9 | memory T1218.005 after exposure 3 (T1218.005__otrf-mshta-vbscript-hta.jsonl) | known | 0 | 1 | 1189 | 3 | 0 | `CommandLine=".hta"  Image="\reg.exe"  OriginalFileName="mshta.exe"  UtcTime=""` |
| Matured regsvr32.exe antibody from memory f635b799, incident d941ef8c | memory T1218.010 after exposure 2 (T1218.010__regsvr32-scrobj.jsonl) | shadow | 0 | 0 | 1190 | 3 | 0 | `CommandLine="regsvr32.exescrobj.dll"  Image=""  UtcTime=""` |
| Matured reg.exe antibody from memory daa94bb5, incident 2ec4f7d0 | memory T1562.001 after exposure 2 (T1562.001__defender-tamper.jsonl) | known | 0 | 0 | 1190 | 3 | 0 | `CommandLine="add-mppreference"  Image=""  UtcTime=""` |

Exact verdicts over the event domain (Sysmon EID 1 per CONTRACT section 3: Image, CommandLine and UtcTime present, any field outside the schema absent). Each non-subsumption and overlap carries a witness event that the engine's compiled rules were run on; faults counts witnesses the engine contradicted. Inside SigmaHQ (a duplicate) means a SigmaHQ rule matches every event the bred rule matches, so it should not ship. New coverage means an event exists that the bred rule fires and no SigmaHQ rule fires (engine-checked on all of them). Overlap is common between unrelated rules: any two rules whose conditions can hold at once overlap.
