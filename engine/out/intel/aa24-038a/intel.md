# Intel to proven rules: AA24-038A

Report: https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a (retrieved 2026-11-30T07:08:17Z). Generated 2026-11-30T08:53:34.353Z.

Every event below was simulated from the report. Only the CommandLine is the report's own words; the other fields are assumed and marked. Synthetic events are never benign evidence: false positives are measured on real held-out benign events only, and the real-recording cross-check is reported apart.

## Summary

| Measure | Count |
|---|---|
| Observables (command lines) | 14 |
| Threat detection opportunities | 7 |
| Covered by existing rules | 1 |
| Covered but brittle | 0 |
| Gaps | 6 |
| Rules bred | 4 |
| Verdicts | shadow 3, reject 1, known 0; 6 further responses bred no rule |
| False positives on real held-out events | 0 by rules released to shadow, 0 by all bred rules including rejected ones (each rule measured on 6313 events) |
| Real-recording cross-check | 0 hits on 0 real events, from 0 rules |

## 1. tasklist (gap, priority high)

TDO `ce2318e538708a1f`. Techniques: T1057 (mention). 3 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 24593): "tasklist /v"

Simulated event:

```json
{
  "id": "63a366b30cb2f517",
  "UtcTime": "2026-11-30 07:08:17.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\tasklist.exe",
  "OriginalFileName": "tasklist.exe",
  "Company": "Microsoft Corporation",
  "Description": "Lists the current running tasks",
  "CommandLine": "tasklist /v",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1057",
  "_synthetic": true,
  "_tdo": "ce2318e538708a1f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 3 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 2. taskkill rdpservice.exe (gap, priority high)

TDO `4dc038316f83d11a`. Techniques: T1057 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 24673): "taskkill /f /im rdpservice.exe"

Simulated event:

```json
{
  "id": "6601b512dc4533f4",
  "UtcTime": "2026-11-30 07:08:20.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\taskkill.exe",
  "OriginalFileName": "taskkill.exe",
  "Company": "Microsoft Corporation",
  "Description": "Terminates Processes",
  "CommandLine": "taskkill /f /im rdpservice.exe",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1057",
  "_synthetic": true,
  "_tdo": "4dc038316f83d11a"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 2 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `dcdb4989-b791-5e08-9fd1-165f46e05a4a` (rules/dcdb4989-b791-5e08-9fd1-165f46e05a4a.yml), certificate signed, certificates/dcdb4989-b791-5e08-9fd1-165f46e05a4a.json.

```yaml
title: 'Foreign taskkill.exe behaviour from incident de6849f9'
id: dcdb4989-b791-5e08-9fd1-165f46e05a4a
status: experimental
description: 'Bred by Mithridate from 2 seed events of incident de6849f9e73d. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1057
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'r["^]{0,8}d["^]{0,8}p["^]{0,8}s["^]{0,8}e["^]{0,8}r["^]{0,8}v["^]{0,8}i["^]{0,8}c["^]{0,8}e["^]{0,8}\.["^]{0,8}e["^]{0,8}x["^]{0,8}e'
  selection_alt1:
    - OriginalFileName: 'taskkill.exe'
    - CommandLine|contains: 'taskkill'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 2/2 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 3/48 (6.3%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "r[\"^]{0,8}d[\"^]{0,8}p[\"^]{0,8}s[\"^]{0,8}e[\"^]{0,8}r[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 3. net user (covered, priority high)

TDO `390adb7d63efeee5`. Techniques: T1007 (mention), T1016.001 (mention), T1087.001 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 24762): "net user"

Simulated event:

```json
{
  "id": "be322df7d501cbf9",
  "UtcTime": "2026-11-30 07:08:22.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\net.exe",
  "OriginalFileName": "net.exe",
  "Company": "Microsoft Corporation",
  "Description": "Net Command",
  "CommandLine": "net user",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Users\\neo\\AppData\\Local\\Temp\\2\\c47cc410-3738-11ed-a241-000d3a4c4092\\Ninite.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1007",
  "_synthetic": true,
  "_tdo": "390adb7d63efeee5"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 1 existing SigmaHQ rule.
- Local Accounts Discovery (low, `502b42de-4306-40b4-9596-6f590c81f073`): catches 2 original events, 19/37 (51.4%) of variants

Robustness: the covering rules together catch 19/37 (51.4%) of 37 behaviour-preserving variants; the whole ruleset catches 31/37 (83.8%).

Nothing bred: the existing coverage survives variants.

## 4. net start (gap, priority high)

TDO `b065abdaf45586fa`. Techniques: T1007 (mention), T1016.001 (mention), T1087.001 (mention). 3 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 25270): "net start"

Simulated event:

```json
{
  "id": "757ebf199850d47a",
  "UtcTime": "2026-11-30 07:08:24.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\net.exe",
  "OriginalFileName": "net.exe",
  "Company": "Microsoft Corporation",
  "Description": "Net Command",
  "CommandLine": "net start",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Users\\neo\\AppData\\Local\\Temp\\2\\c47cc410-3738-11ed-a241-000d3a4c4092\\Ninite.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1007",
  "_synthetic": true,
  "_tdo": "b065abdaf45586fa"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 3 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 5. ping (gap, priority medium)

TDO `2ecbb1ab8961ca3a`. Techniques: T1007 (mention), T1016.001 (mention). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 72387): "ping -n 1 {redacted IP address}"

Simulated event:

```json
{
  "id": "5d206ccd7011c25f",
  "UtcTime": "2026-11-30 07:08:27.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\ping.exe",
  "OriginalFileName": "ping.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "ping -n 1 {redacted IP address}",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1007",
  "_synthetic": true,
  "_tdo": "2ecbb1ab8961ca3a"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `78d8657e-1373-5be4-a09b-3e242f099d0b` (rules/78d8657e-1373-5be4-a09b-3e242f099d0b.yml), certificate signed, certificates/78d8657e-1373-5be4-a09b-3e242f099d0b.json.

```yaml
title: 'Foreign ping.exe behaviour from incident aac0360c'
id: 78d8657e-1373-5be4-a09b-3e242f099d0b
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident aac0360cb5d9. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1007
  - attack.t1016.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
        - 'redacted'
        - 'address'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 46/55 (83.6%) |
| Held-out mutation family (quote) | 3/12 (25.0%) |
| All SigmaHQ rules on the same variants | 5/55 (9.1%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains|all "*redacted*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 6. ping (gap, priority medium)

TDO `300c89e294e5033c`. Techniques: T1007 (mention), T1016.001 (mention). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 72485): "ping -n 1 -w 1 {redacted IP address}"

Simulated event:

```json
{
  "id": "3bd481ddc71a7297",
  "UtcTime": "2026-11-30 07:08:28.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\ping.exe",
  "OriginalFileName": "ping.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "ping -n 1 -w 1 {redacted IP address}",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": "T1007",
  "_synthetic": true,
  "_tdo": "300c89e294e5033c"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `aebb4682-f65c-58e2-9d7d-e8ab0498f559` (rules/aebb4682-f65c-58e2-9d7d-e8ab0498f559.yml), certificate signed, certificates/aebb4682-f65c-58e2-9d7d-e8ab0498f559.json.

```yaml
title: 'Foreign ping.exe behaviour from incident 400b7ba4'
id: aebb4682-f65c-58e2-9d7d-e8ab0498f559
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 400b7ba48d9e. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1007
  - attack.t1016.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
        - 'redacted'
        - 'address'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 47/55 (85.5%) |
| Held-out mutation family (quote) | 4/12 (33.3%) |
| All SigmaHQ rules on the same variants | 5/55 (9.1%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains|all "*redacted*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 7. netstat (gap, priority medium)

TDO `f2da178f1c6b6173`. Techniques: none printed in the report. 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a, character 73931): "netstat -ano"

Simulated event:

```json
{
  "id": "4611be05776a70d2",
  "UtcTime": "2026-11-30 07:08:29.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\NETSTAT.EXE",
  "OriginalFileName": "netstat.exe",
  "Company": "Microsoft Corporation",
  "Description": "TCP/IP Netstat Command",
  "CommandLine": "netstat -ano",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\WindowsAzure\\GuestAgent_2.7.41491.1057_2022-09-18_091613\\WaAppAgent.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "f2da178f1c6b6173"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 2 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** Not deployed: mutant count 28, needs >= 30. Too few variants to trust yet. Dose it again.

Rule `529c9099-9038-5bb3-86eb-1912213754df` (rules/529c9099-9038-5bb3-86eb-1912213754df.yml), certificate not signed (certificates/529c9099-9038-5bb3-86eb-1912213754df.json holds the unsigned body; only rules released to shadow are signed).

```yaml
title: 'Foreign NETSTAT.EXE behaviour from incident b104d10e'
id: 529c9099-9038-5bb3-86eb-1912213754df
status: experimental
description: 'Bred by Mithridate from 2 seed events of incident b104d10e9ff0. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: '-ano'
  selection_alt1:
    - OriginalFileName: 'netstat.exe'
    - CommandLine|contains: 'netstat'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 2/2 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 28/28 (100.0%) |
| Held-out mutation family (pathalias) | 4/4 (100.0%) |
| All SigmaHQ rules on the same variants | 6/28 (21.4%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains "*-ano*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |
