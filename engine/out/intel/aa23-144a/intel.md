# Intel to proven rules: AA23-144A

Report: https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a (retrieved 2026-11-30T07:08:16Z). Generated 2026-11-30T08:53:22.559Z.

Every event below was simulated from the report. Only the CommandLine is the report's own words; the other fields are assumed and marked. Synthetic events are never benign evidence: false positives are measured on real held-out benign events only, and the real-recording cross-check is reported apart.

## Summary

| Measure | Count |
|---|---|
| Observables (command lines) | 68 |
| Threat detection opportunities | 51 |
| Covered by existing rules | 36 |
| Covered but brittle | 2 |
| Gaps | 13 |
| Rules bred | 13 |
| Verdicts | shadow 10, reject 3, known 0; 5 further responses bred no rule |
| False positives on real held-out events | 0 by rules released to shadow, 6 by all bred rules including rejected ones (each rule measured on 6313 events) |
| Real-recording cross-check | 0 hits on 71 real events, from 4 rules |

## 1. wmic process call create (covered, priority high)

TDO `c42b6c70c94e0d5a`. Techniques: T1003.003 (same-section), T1047 (same-section), T1059.003 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 8524): "wmic process call create "ntdsutil \"ac i ntds\" ifm \"create full C:\Windows\Temp\pro"

Simulated event:

```json
{
  "id": "bf430fa8c4941075",
  "UtcTime": "2026-11-30 07:08:16.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic process call create \"ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\pro",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "c42b6c70c94e0d5a"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 3 existing SigmaHQ rules.
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 2 original events, 52/52 (100.0%) of variants
- Process Creation Attempt via Wmic.EXE (medium, `526be59f-a573-4eea-b5f7-f0973207634d`): catches 2 original events, 52/52 (100.0%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 2 original events, 52/52 (100.0%) of variants

Robustness: the covering rules together catch 52/52 (100.0%) of 52 behaviour-preserving variants; the whole ruleset catches 52/52 (100.0%).

Nothing bred: the existing coverage survives variants.

## 2. wmic process call create (covered, priority high)

TDO `00b18ddb499aa81f`. Techniques: T1003.003 (same-section), T1047 (same-section), T1059.003 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 8611): "wmic process call create "cmd.exe /c ntdsutil \"ac i ntds\" ifm \"create full C:\Windows\Temp\Pro""

Simulated event:

```json
{
  "id": "983b2a5899fb0027",
  "UtcTime": "2026-11-30 07:08:18.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic process call create \"cmd.exe /c ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\Pro\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "00b18ddb499aa81f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 3 existing SigmaHQ rules.
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 2 original events, 44/44 (100.0%) of variants
- Process Creation Attempt via Wmic.EXE (medium, `526be59f-a573-4eea-b5f7-f0973207634d`): catches 2 original events, 44/44 (100.0%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 2 original events, 44/44 (100.0%) of variants

Robustness: the covering rules together catch 44/44 (100.0%) of 44 behaviour-preserving variants; the whole ruleset catches 44/44 (100.0%).

Nothing bred: the existing coverage survives variants.

## 3. wmic process call create (covered, priority high)

TDO `0615944c149b314d`. Techniques: T1003.003 (same-section), T1047 (same-section), T1059.003 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 8710): "wmic process call create "cmd.exe /c mkdir C:\Windows\Temp\tmp & ntdsutil \"ac i ntds\" ifm \"create full C:\Windows\Temp\tmp\""

Simulated event:

```json
{
  "id": "e606f624377c7029",
  "UtcTime": "2026-11-30 07:08:20.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic process call create \"cmd.exe /c mkdir C:\\Windows\\Temp\\tmp & ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\tmp\\\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "0615944c149b314d"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 3 existing SigmaHQ rules.
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 2 original events, 44/44 (100.0%) of variants
- Process Creation Attempt via Wmic.EXE (medium, `526be59f-a573-4eea-b5f7-f0973207634d`): catches 2 original events, 44/44 (100.0%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 2 original events, 44/44 (100.0%) of variants

Robustness: the covering rules together catch 44/44 (100.0%) of 44 behaviour-preserving variants; the whole ruleset catches 44/44 (100.0%).

Nothing bred: the existing coverage survives variants.

## 4. cmd wmic process call (covered, priority high)

TDO `d064cd9459b0d4b2`. Techniques: T1003.003 (same-section), T1047 (same-section). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 8838): ""cmd.exe" /c wmic process call create "cmd.exe /c mkdir C:\windows\Temp\McAfee_Logs & ntdsutil \"ac i ntds\" ifm \"create full C:\Windows\Temp\McAfee_Logs\""

Simulated event:

```json
{
  "id": "4425f56afe6ced42",
  "UtcTime": "2026-11-30 07:08:22.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "\"cmd.exe\" /c wmic process call create \"cmd.exe /c mkdir C:\\windows\\Temp\\McAfee_Logs & ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\McAfee_Logs\\\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "d064cd9459b0d4b2"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 2 existing SigmaHQ rules.
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 2 original events, 61/64 (95.3%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 2 original events, 59/64 (92.2%) of variants

Robustness: the covering rules together catch 63/64 (98.4%) of 64 behaviour-preserving variants; the whole ruleset catches 63/64 (98.4%).

Nothing bred: the existing coverage survives variants.

## 5. ldifde subtree (covered, priority high)

TDO `64fcbf2f5ab9b398`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17891): "ldifde.exe -f c:\windows\temp\<filename>.txt -p subtree"

Simulated event:

```json
{
  "id": "a2a73e6797f2e62f",
  "UtcTime": "2026-11-30 07:08:24.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\ldifde.exe",
  "OriginalFileName": "ldifde.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "ldifde.exe -f c:\\windows\\temp\\<filename>.txt -p subtree",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "64fcbf2f5ab9b398"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 1 existing SigmaHQ rule.
- Active Directory Structure Export Via Ldifde.EXE (medium, `4f7a6757-ff79-46db-9687-66501a02d9ec`): catches 2 original events, 52/52 (100.0%) of variants

Robustness: the covering rules together catch 52/52 (100.0%) of 52 behaviour-preserving variants; the whole ruleset catches 52/52 (100.0%).

Nothing bred: the existing coverage survives variants.

## 6. reg query (gap, priority high)

TDO `cfd63384f8d99791`. Techniques: T1003 (same-section), T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section), T1555 (same-section). 8 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18195): "reg query hklm\software\"

Simulated event:

```json
{
  "id": "668806dc8f8ec4d0",
  "UtcTime": "2026-11-30 07:08:26.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\reg.exe",
  "OriginalFileName": "reg.exe",
  "Company": "Microsoft Corporation",
  "Description": "Registry Console Tool",
  "CommandLine": "reg query hklm\\software\\",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\Microsoft VS Code\\Code.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003",
  "_synthetic": true,
  "_tdo": "cfd63384f8d99791"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 8 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7` (rules/a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.yml), certificate signed, certificates/a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.json.

```yaml
title: 'Foreign reg.exe behaviour from incident 46523765'
id: a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 465237650acf. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1003
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
  - attack.t1555
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'R["^]{0,8}E["^]{0,8}D["^]{0,8}A["^]{0,8}C["^]{0,8}T["^]{0,8}E["^]{0,8}D'
  selection_alt1:
    - OriginalFileName: 'reg.exe'
    - CommandLine|contains: 'reg'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "R[\"^]{0,8}E[\"^]{0,8}D[\"^]{0,8}A[\"^]{0,8}C[\"^]{0,8}T[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

Real-recording cross-check (events recorded from real lab runs of the same technique; not synthetic, reported apart):

- T1003.001__lsass-dump.jsonl: 0 of 17 events hit (the recording does not run this executable)
- T1003.001__otrf-comsvcs-minidump.jsonl: 0 of 1 events hit (the recording does not run this executable)

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `83f151ca-9b5f-5534-a639-d42f666ab577` (rules/83f151ca-9b5f-5534-a639-d42f666ab577.yml), certificate signed, certificates/83f151ca-9b5f-5534-a639-d42f666ab577.json.

```yaml
title: 'Foreign reg.exe behaviour from incident 46523765'
id: 83f151ca-9b5f-5534-a639-d42f666ab577
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 465237650acf. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1003
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
  - attack.t1555
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'r["^]{0,8}e["^]{0,8}a["^]{0,8}l["^]{0,8}v["^]{0,8}n["^]{0,8}c'
    OriginalFileName: 'reg.exe'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "r[\"^]{0,8}e[\"^]{0,8}a[\"^]{0,8}l[\"^]{0,8}v[\"^]{0,8}n[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

Real-recording cross-check (events recorded from real lab runs of the same technique; not synthetic, reported apart):

- T1003.001__lsass-dump.jsonl: 0 of 17 events hit (the recording does not run this executable)
- T1003.001__otrf-comsvcs-minidump.jsonl: 0 of 1 events hit (the recording does not run this executable)

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `7a00145d-ec2b-5b3a-b1d3-ffa768cfd66d` (rules/7a00145d-ec2b-5b3a-b1d3-ffa768cfd66d.yml), certificate signed, certificates/7a00145d-ec2b-5b3a-b1d3-ffa768cfd66d.json.

```yaml
title: 'Foreign reg.exe behaviour from incident 46523765'
id: 7a00145d-ec2b-5b3a-b1d3-ffa768cfd66d
status: experimental
description: 'Bred by Mithridate from 2 seed events of incident 465237650acf. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1003
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
  - attack.t1555
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'O["^]{0,8}p["^]{0,8}e["^]{0,8}n["^]{0,8}S["^]{0,8}S["^]{0,8}H'
  selection_alt1:
    - OriginalFileName: 'reg.exe'
    - CommandLine|contains: 'reg'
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
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "O[\"^]{0,8}p[\"^]{0,8}e[\"^]{0,8}n[\"^]{0,8}S[\"^]{0,8}S[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

Real-recording cross-check (events recorded from real lab runs of the same technique; not synthetic, reported apart):

- T1003.001__lsass-dump.jsonl: 0 of 17 events hit (the recording does not run this executable)
- T1003.001__otrf-comsvcs-minidump.jsonl: 0 of 1 events hit (the recording does not run this executable)

## 7. powershell start-process hidden (covered, priority high)

TDO `66f6368254140c44`. Techniques: T1033 (mention), T1059.001 (mention). 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19717): "powershell start-process -filepath c:\windows\temp\<filename>.bat -windowstyle Hidden"

Simulated event:

```json
{
  "id": "f3de361fffbefccb",
  "UtcTime": "2026-11-30 07:08:34.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "OriginalFileName": "PowerShell.EXE",
  "Company": "Microsoft Corporation",
  "Description": "Windows PowerShell",
  "CommandLine": "powershell start-process -filepath c:\\windows\\temp\\<filename>.bat -windowstyle Hidden",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1033",
  "_synthetic": true,
  "_tdo": "66f6368254140c44"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 2 existing SigmaHQ rules.
- Potentially Suspicious Powershell Script Execution From Temp Folder (medium, `a6a39bdb-935c-4f0a-ab77-35f4bbf44d33`): catches 2 original events, 56/78 (71.8%) of variants
- Non Interactive PowerShell Process Spawned (low, `f4bbd493-b796-416e-bbf2-121235348529`): catches 2 original events, 77/78 (98.7%) of variants

Robustness: the covering rules together catch 78/78 (100.0%) of 78 behaviour-preserving variants; the whole ruleset catches 78/78 (100.0%).

Nothing bred: the existing coverage survives variants.

## 8. cmd wmic path get (gap, priority medium)

TDO `22ab7bcb758c0165`. Techniques: T1059.003 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 5227): "cmd.exe /C "wmic path win32_logicaldisk get caption,filesystem,freespace,size,volumename""

Simulated event:

```json
{
  "id": "297d75e661f5c64d",
  "UtcTime": "2026-11-30 07:08:36.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /C \"wmic path win32_logicaldisk get caption,filesystem,freespace,size,volumename\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1059.003",
  "_synthetic": true,
  "_tdo": "22ab7bcb758c0165"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `52daeb3b-c364-5e1f-99a5-c2e1c5fb096e` (rules/52daeb3b-c364-5e1f-99a5-c2e1c5fb096e.yml), certificate signed, certificates/52daeb3b-c364-5e1f-99a5-c2e1c5fb096e.json.

```yaml
title: 'Foreign cmd.exe behaviour from incident 20833b6a'
id: 52daeb3b-c364-5e1f-99a5-c2e1c5fb096e
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 20833b6a9f90. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1059.003
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains|all:
        - 'caption'
        - 'filesystem'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 43/43 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 15/43 (34.9%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains|all "*caption*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 9. cmd vssadmin create shadow (covered, priority medium)

TDO `050110d98ff6a83f`. Techniques: T1003.003 (same-section), T1047 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 7085): "cmd /c vssadmin create shadow /for=C: > C:\Windows\Temp\<filename>.tmp cmd /c copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy3\Windows\NTDS\ntds.dit C:\Windows\Temp > C:\Windows\Temp\<filename>.tmp"

Simulated event:

```json
{
  "id": "765c4db6f8311bb5",
  "UtcTime": "2026-11-30 07:08:37.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd /c vssadmin create shadow /for=C: > C:\\Windows\\Temp\\<filename>.tmp cmd /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy3\\Windows\\NTDS\\ntds.dit C:\\Windows\\Temp > C:\\Windows\\Temp\\<filename>.tmp",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "050110d98ff6a83f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 6 existing SigmaHQ rules.
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 64/64 (100.0%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 1 original event, 57/64 (89.1%) of variants
- Potentially Suspicious CMD Shell Output Redirect (medium, `8e0bb260-d4b2-4fff-bb8d-3f82118e6892`): catches 1 original event, 64/64 (100.0%) of variants
- Copy From VolumeShadowCopy Via Cmd.EXE (high, `c73124a7-3e89-44a3-bdc1-25fe4df754b1`): catches 1 original event, 55/64 (85.9%) of variants
- Copying Sensitive Files with Credential Data (high, `e7be6119-fc37-43f0-ad4f-1f3f99be2f9f`): catches 1 original event, 61/64 (95.3%) of variants
- Sensitive File Access Via Volume Shadow Copy Backup (high, `f57f8d16-1f39-4dcb-a604-6c73d9b54b3d`): catches 1 original event, 56/64 (87.5%) of variants

Robustness: the covering rules together catch 64/64 (100.0%) of 64 behaviour-preserving variants; the whole ruleset catches 64/64 (100.0%).

Nothing bred: the existing coverage survives variants.

## 10. cmd wmic process call (covered, priority medium)

TDO `46416c1cb0e90717`. Techniques: T1003.003 (same-section), T1047 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 8995): "cmd.exe /Q /c wmic process call create "cmd.exe /c mkdir C:\Windows\Temp\tmp & ntdsutil \"ac i ntds\" ifm \"create full C:\Windows\Temp\tmp\" 1> \\127.0.0.1\ADMIN$\ 2>&1"

Simulated event:

```json
{
  "id": "92c19524e8582438",
  "UtcTime": "2026-11-30 07:08:38.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /Q /c wmic process call create \"cmd.exe /c mkdir C:\\Windows\\Temp\\tmp & ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\tmp\\\" 1> \\\\127.0.0.1\\ADMIN$\\ 2>&1",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003.003",
  "_synthetic": true,
  "_tdo": "46416c1cb0e90717"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 5 existing SigmaHQ rules.
- HackTool - CrackMapExec Execution Patterns (high, `058f4380-962d-40a5-afce-50207d36d7e2`): catches 1 original event, 40/64 (62.5%) of variants
- HackTool - Potential Impacket Lateral Movement Activity (high, `10c14723-61c7-4c75-92ca-9af245723ad2`): catches 1 original event, 54/64 (84.4%) of variants
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 1 original event, 61/64 (95.3%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 1 original event, 55/64 (85.9%) of variants
- Suspicious Redirection to Local Admin Share (high, `ab9e3b40-0c85-4ba1-aede-455d226fd124`): catches 1 original event, 64/64 (100.0%) of variants

Robustness: the covering rules together catch 64/64 (100.0%) of 64 behaviour-preserving variants; the whole ruleset catches 64/64 (100.0%).

Nothing bred: the existing coverage survives variants.

## 11. cmd (covered, priority medium)

TDO `7856e0e25e342273`. Techniques: none printed in the report. 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17051): "cmd.exe /Q /c *dir 1> \\127.0.0.1\ADMIN$\__1684956600.123456 2>&1"

Simulated event:

```json
{
  "id": "db9e308d482c44e2",
  "UtcTime": "2026-11-30 07:08:39.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /Q /c *dir 1> \\\\127.0.0.1\\ADMIN$\\__1684956600.123456 2>&1",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "7856e0e25e342273"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 4 existing SigmaHQ rules.
- HackTool - CrackMapExec Execution Patterns (high, `058f4380-962d-40a5-afce-50207d36d7e2`): catches 2 original events, 38/68 (55.9%) of variants
- HackTool - Potential Impacket Lateral Movement Activity (high, `10c14723-61c7-4c75-92ca-9af245723ad2`): catches 2 original events, 38/68 (55.9%) of variants
- Suspicious Redirection to Local Admin Share (high, `ab9e3b40-0c85-4ba1-aede-455d226fd124`): catches 2 original events, 62/68 (91.2%) of variants
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 34/68 (50.0%) of variants

Robustness: the covering rules together catch 68/68 (100.0%) of 68 behaviour-preserving variants; the whole ruleset catches 68/68 (100.0%).

Nothing bred: the existing coverage survives variants.

## 12. arp (brittle, priority medium)

TDO `9b776a0e9670e5d7`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17744): "arp -a"

Simulated event:

```json
{
  "id": "21cda982d5b40c5a",
  "UtcTime": "2026-11-30 07:08:41.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\ARP.EXE",
  "OriginalFileName": "arp.exe",
  "Company": "Microsoft Corporation",
  "Description": "TCP/IP Arp Command",
  "CommandLine": "arp -a",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\WindowsAzure\\GuestAgent_2.7.41491.1057_2022-09-18_091613\\WaAppAgent.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "9b776a0e9670e5d7"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Suspicious Network Command (low, `a29c1813-ab1f-4dde-b489-330b952e91ae`): catches 1 original event, 4/32 (12.5%) of variants

Robustness: the covering rules together catch 4/32 (12.5%) of 32 behaviour-preserving variants; the whole ruleset catches 9/32 (28.1%).

Bred against the ruleset without the 1 brittle covering rule (recorded in the certificate's corpus list).

**Verdict: reject.** No candidate survived. 0 touched self, 3 were invalid.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 13. curl (covered, priority medium)

TDO `ee2f81e0097cac96`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17751): "curl www.ip-api[.]com"

Simulated event:

```json
{
  "id": "6f8d739d9576e411",
  "UtcTime": "2026-11-30 07:08:42.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\curl.exe",
  "OriginalFileName": "curl.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "curl www.ip-api[.]com",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "ee2f81e0097cac96"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Usage Of Web Request Commands And Cmdlets (medium, `9fc51a3c-81b3-4fa7-b35f-7c02cf10fd2d`): catches 1 original event, 27/43 (62.8%) of variants

Robustness: the covering rules together catch 27/43 (62.8%) of 43 behaviour-preserving variants; the whole ruleset catches 40/43 (93.0%).

Nothing bred: the existing coverage survives variants.

## 14. dnscmd . (covered, priority medium)

TDO `098c69dc76c8a848`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17773): "dnscmd . /enumrecords /zone {REDACTED}"

Simulated event:

```json
{
  "id": "b42ebfc0dddfbbed",
  "UtcTime": "2026-11-30 07:08:43.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\dnscmd.exe",
  "OriginalFileName": "dnscmd.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "dnscmd . /enumrecords /zone {REDACTED}",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "098c69dc76c8a848"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Potential Discovery Activity Via Dnscmd.EXE (medium, `b6457d63-d2a2-4e29-859d-4e7affc153d1`): catches 1 original event, 32/44 (72.7%) of variants

Robustness: the covering rules together catch 32/44 (72.7%) of 44 behaviour-preserving variants; the whole ruleset catches 34/44 (77.3%).

Nothing bred: the existing coverage survives variants.

## 15. dnscmd . (covered, priority medium)

TDO `e9ab60bfa30b31da`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17812): "dnscmd . /enumzones"

Simulated event:

```json
{
  "id": "93236086f84ac1c4",
  "UtcTime": "2026-11-30 07:08:44.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\dnscmd.exe",
  "OriginalFileName": "dnscmd.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "dnscmd . /enumzones",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "e9ab60bfa30b31da"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Potential Discovery Activity Via Dnscmd.EXE (medium, `b6457d63-d2a2-4e29-859d-4e7affc153d1`): catches 1 original event, 32/44 (72.7%) of variants

Robustness: the covering rules together catch 32/44 (72.7%) of 44 behaviour-preserving variants; the whole ruleset catches 35/44 (79.5%).

Nothing bred: the existing coverage survives variants.

## 16. dnscmd . (covered, priority medium)

TDO `a38db46d80926e2e`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17832): "dnscmd /enumrecords {REDACTED} . /additional"

Simulated event:

```json
{
  "id": "07d4f55785c65bf5",
  "UtcTime": "2026-11-30 07:08:45.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\dnscmd.exe",
  "OriginalFileName": "dnscmd.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "dnscmd /enumrecords {REDACTED} . /additional",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "a38db46d80926e2e"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Potential Discovery Activity Via Dnscmd.EXE (medium, `b6457d63-d2a2-4e29-859d-4e7affc153d1`): catches 1 original event, 32/44 (72.7%) of variants

Robustness: the covering rules together catch 32/44 (72.7%) of 44 behaviour-preserving variants; the whole ruleset catches 35/44 (79.5%).

Nothing bred: the existing coverage survives variants.

## 17. ipconfig (brittle, priority medium)

TDO `5fe8a1bcea599558`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17877): "ipconfig /all"

Simulated event:

```json
{
  "id": "7c4d14c8d2709ba4",
  "UtcTime": "2026-11-30 07:08:46.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\ipconfig.exe",
  "OriginalFileName": "ipconfig.exe",
  "Company": "Microsoft Corporation",
  "Description": "IP Configuration Utility",
  "CommandLine": "ipconfig /all",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\WindowsAzure\\GuestAgent_2.7.41491.1057_2022-09-18_091613\\WaAppAgent.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "5fe8a1bcea599558"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Suspicious Network Command (low, `a29c1813-ab1f-4dde-b489-330b952e91ae`): catches 1 original event, 4/32 (12.5%) of variants

Robustness: the covering rules together catch 4/32 (12.5%) of 32 behaviour-preserving variants; the whole ruleset catches 8/32 (25.0%).

Bred against the ruleset without the 1 brittle covering rule (recorded in the certificate's corpus list).

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 18. net localgroup administrators (covered, priority medium)

TDO `8d8d578d6e20cfbc`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17947): "net localgroup administrators"

Simulated event:

```json
{
  "id": "325604ee92f26fb4",
  "UtcTime": "2026-11-30 07:08:47.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\net.exe",
  "OriginalFileName": "net.exe",
  "Company": "Microsoft Corporation",
  "Description": "Net Command",
  "CommandLine": "net localgroup administrators",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Users\\neo\\AppData\\Local\\Temp\\2\\c47cc410-3738-11ed-a241-000d3a4c4092\\Ninite.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "8d8d578d6e20cfbc"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Suspicious Group And Account Reconnaissance Activity Using Net.EXE (medium, `d95de845-b83c-4a9a-8a6a-4fc802ebf6c0`): catches 1 original event, 36/51 (70.6%) of variants

Robustness: the covering rules together catch 36/51 (70.6%) of 51 behaviour-preserving variants; the whole ruleset catches 36/51 (70.6%).

Nothing bred: the existing coverage survives variants.

## 19. net group net group (covered, priority medium)

TDO `82796c2fcea16fc8`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 17977): "net group /dom net group "Domain Admins" /dom"

Simulated event:

```json
{
  "id": "2f95923f0da7cbf2",
  "UtcTime": "2026-11-30 07:08:48.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\net.exe",
  "OriginalFileName": "net.exe",
  "Company": "Microsoft Corporation",
  "Description": "Net Command",
  "CommandLine": "net group /dom net group \"Domain Admins\" /dom",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Users\\neo\\AppData\\Local\\Temp\\2\\c47cc410-3738-11ed-a241-000d3a4c4092\\Ninite.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "82796c2fcea16fc8"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Suspicious Group And Account Reconnaissance Activity Using Net.EXE (medium, `d95de845-b83c-4a9a-8a6a-4fc802ebf6c0`): catches 1 original event, 49/51 (96.1%) of variants

Robustness: the covering rules together catch 49/51 (96.1%) of 51 behaviour-preserving variants; the whole ruleset catches 49/51 (96.1%).

Nothing bred: the existing coverage survives variants.

## 20. netsh interface firewall show (gap, priority medium)

TDO `65a001e2cafc9cda`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18023): "netsh interface firewall show all"

Simulated event:

```json
{
  "id": "60bb33f09858be02",
  "UtcTime": "2026-11-30 07:08:49.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh interface firewall show all",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "65a001e2cafc9cda"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `209dca9e-57d7-5b29-8a2b-396e727af206` (rules/209dca9e-57d7-5b29-8a2b-396e727af206.yml), certificate signed, certificates/209dca9e-57d7-5b29-8a2b-396e727af206.json.

```yaml
title: 'Foreign netsh.exe behaviour from incident 73134bad'
id: 209dca9e-57d7-5b29-8a2b-396e727af206
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 73134bad99f0. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'i["^]{0,8}n["^]{0,8}t["^]{0,8}e["^]{0,8}r["^]{0,8}f["^]{0,8}a["^]{0,8}c["^]{0,8}e'
  selection_alt1:
    - OriginalFileName: 'netsh.exe'
    - CommandLine|contains: 'netsh'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "i[\"^]{0,8}n[\"^]{0,8}t[\"^]{0,8}e[\"^]{0,8}r[\"^]{0,8}f[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 21. netsh interface portproxy show (gap, priority medium)

TDO `4d40f019ae2e19e7`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18057): "netsh interface portproxy show all"

Simulated event:

```json
{
  "id": "69482da5ac5b3384",
  "UtcTime": "2026-11-30 07:08:50.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh interface portproxy show all",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "4d40f019ae2e19e7"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `b00ff5ab-c425-5845-ac7d-85de5148f777` (rules/b00ff5ab-c425-5845-ac7d-85de5148f777.yml), certificate signed, certificates/b00ff5ab-c425-5845-ac7d-85de5148f777.json.

```yaml
title: 'Foreign netsh.exe behaviour from incident b46eb5d6'
id: b00ff5ab-c425-5845-ac7d-85de5148f777
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident b46eb5d6e322. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'i["^]{0,8}n["^]{0,8}t["^]{0,8}e["^]{0,8}r["^]{0,8}f["^]{0,8}a["^]{0,8}c["^]{0,8}e'
  selection_alt1:
    - OriginalFileName: 'netsh.exe'
    - CommandLine|contains: 'netsh'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "i[\"^]{0,8}n[\"^]{0,8}t[\"^]{0,8}e[\"^]{0,8}r[\"^]{0,8}f[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 22. netsh interface portproxy show (gap, priority medium)

TDO `7876035df51048d6`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18092): "netsh interface portproxy show v4tov4"

Simulated event:

```json
{
  "id": "8010d75635d1a9db",
  "UtcTime": "2026-11-30 07:08:51.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh interface portproxy show v4tov4",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "7876035df51048d6"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `ad771de8-e3f7-5482-a733-fde01beede02` (rules/ad771de8-e3f7-5482-a733-fde01beede02.yml), certificate signed, certificates/ad771de8-e3f7-5482-a733-fde01beede02.json.

```yaml
title: 'Foreign netsh.exe behaviour from incident 3ef34fe8'
id: ad771de8-e3f7-5482-a733-fde01beede02
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 3ef34fe88f5c. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'i["^]{0,8}n["^]{0,8}t["^]{0,8}e["^]{0,8}r["^]{0,8}f["^]{0,8}a["^]{0,8}c["^]{0,8}e'
  selection_alt1:
    - OriginalFileName: 'netsh.exe'
    - CommandLine|contains: 'netsh'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "i[\"^]{0,8}n[\"^]{0,8}t[\"^]{0,8}e[\"^]{0,8}r[\"^]{0,8}f[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 23. netsh firewall show all (gap, priority medium)

TDO `5cedb7f2e7c4df0a`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18130): "netsh firewall show all"

Simulated event:

```json
{
  "id": "09c5708423cba09c",
  "UtcTime": "2026-11-30 07:08:52.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh firewall show all",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "5cedb7f2e7c4df0a"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** Not deployed: mutant recall 60.4%, needs >= 70.0%. Dosed with 48 fresh variants (seed set B). Survived 29.

Rule `2e9c1de8-8c22-560d-b453-d133f7df8970` (rules/2e9c1de8-8c22-560d-b453-d133f7df8970.yml), certificate not signed (certificates/2e9c1de8-8c22-560d-b453-d133f7df8970.json holds the unsigned body; only rules released to shadow are signed).

```yaml
title: 'Foreign netsh.exe behaviour from incident 84779d46'
id: 2e9c1de8-8c22-560d-b453-d133f7df8970
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 84779d46929b. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: '(?:^|[\\/ \t"])netsh(?:\.exe)?"?[ \t]{1,8}firewall\b'
    CommandLine|contains: 'firewall'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 29/48 (60.4%) |
| Held-out mutation family (rename) | 0/12 (0.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "(?:^|[\\\\/ \\t\"])netsh(?:\\.exe)?\"?[ \\t]{1,8}firewall\\b" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 24. netsh portproxy show (gap, priority medium)

TDO `8ea62a9ff63b8da5`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18154): "netsh portproxy show v4tov4"

Simulated event:

```json
{
  "id": "69cacf4a394702b8",
  "UtcTime": "2026-11-30 07:08:53.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh portproxy show v4tov4",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "8ea62a9ff63b8da5"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `24f452ab-80b2-5aab-8967-92bcfa7c75af` (rules/24f452ab-80b2-5aab-8967-92bcfa7c75af.yml), certificate signed, certificates/24f452ab-80b2-5aab-8967-92bcfa7c75af.json.

```yaml
title: 'Foreign netsh.exe behaviour from incident 7182c4d5'
id: 24f452ab-80b2-5aab-8967-92bcfa7c75af
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 7182c4d564b5. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: 'p["^]{0,8}o["^]{0,8}r["^]{0,8}t["^]{0,8}p["^]{0,8}r["^]{0,8}o["^]{0,8}x["^]{0,8}y'
  selection_alt1:
    - OriginalFileName: 'netsh.exe'
    - CommandLine|contains: 'netsh'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 48/48 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 12/48 (25.0%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "p[\"^]{0,8}o[\"^]{0,8}r[\"^]{0,8}t[\"^]{0,8}p[\"^]{0,8}r[\"^]{0..." (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 25. netstat (gap, priority medium)

TDO `fd47e8ef1affc4d3`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18182): "netstat -ano"

Simulated event:

```json
{
  "id": "9f13b6a35fe8ee05",
  "UtcTime": "2026-11-30 07:08:54.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\NETSTAT.EXE",
  "OriginalFileName": "netstat.exe",
  "Company": "Microsoft Corporation",
  "Description": "TCP/IP Netstat Command",
  "CommandLine": "netstat -ano",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\WindowsAzure\\GuestAgent_2.7.41491.1057_2022-09-18_091613\\WaAppAgent.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "fd47e8ef1affc4d3"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** Not deployed: mutant count 28, needs >= 30. Too few variants to trust yet. Dose it again.

Rule `496e5218-f1d4-5813-ba21-77fbae1b1c81` (rules/496e5218-f1d4-5813-ba21-77fbae1b1c81.yml), certificate not signed (certificates/496e5218-f1d4-5813-ba21-77fbae1b1c81.json holds the unsigned body; only rules released to shadow are signed).

```yaml
title: 'Foreign NETSTAT.EXE behaviour from incident 84faa3f5'
id: 496e5218-f1d4-5813-ba21-77fbae1b1c81
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 84faa3f5366d. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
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
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 28/28 (100.0%) |
| Held-out mutation family (pathalias) | 4/4 (100.0%) |
| All SigmaHQ rules on the same variants | 3/28 (10.7%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains "*-ano*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 26. tasklist (gap, priority medium)

TDO `431b170523001d75`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18231): "tasklist /v"

Simulated event:

```json
{
  "id": "7889192297eff084",
  "UtcTime": "2026-11-30 07:08:55.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\tasklist.exe",
  "OriginalFileName": "tasklist.exe",
  "Company": "Microsoft Corporation",
  "Description": "Lists the current running tasks",
  "CommandLine": "tasklist /v",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "431b170523001d75"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 27. wmic volume list brief (covered, priority medium)

TDO `da0a403f7e8f0287`. Techniques: T1016 (same-section), T1047 (mention), T1059.003 (mention), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18250): "wmic volume list brief"

Simulated event:

```json
{
  "id": "3bc1d46377c5fe4c",
  "UtcTime": "2026-11-30 07:08:56.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic volume list brief",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "da0a403f7e8f0287"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- System Disk And Volume Reconnaissance Via Wmic.EXE (medium, `c79da740-5030-45ec-a2e0-479e824a562c`): catches 1 original event, 43/44 (97.7%) of variants

Robustness: the covering rules together catch 43/44 (97.7%) of 44 behaviour-preserving variants; the whole ruleset catches 43/44 (97.7%).

Nothing bred: the existing coverage survives variants.

## 28. wmic service brief (covered, priority medium)

TDO `0f92a71afe56c18a`. Techniques: T1016 (same-section), T1047 (mention), T1059.003 (mention), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18273): "wmic service brief"

Simulated event:

```json
{
  "id": "4792d8d73def546e",
  "UtcTime": "2026-11-30 07:08:57.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic service brief",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "0f92a71afe56c18a"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Service Reconnaissance Via Wmic.EXE (medium, `76f55eaa-d27f-4213-9d45-7b0e4b60bbae`): catches 1 original event, 43/43 (100.0%) of variants

Robustness: the covering rules together catch 43/43 (100.0%) of 43 behaviour-preserving variants; the whole ruleset catches 43/43 (100.0%).

Nothing bred: the existing coverage survives variants.

## 29. wmic product list brief (covered, priority medium)

TDO `d71d314b47133133`. Techniques: T1016 (same-section), T1047 (mention), T1059.003 (mention), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18292): "wmic product list brief"

Simulated event:

```json
{
  "id": "8f1dec721f57dd7d",
  "UtcTime": "2026-11-30 07:08:58.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic product list brief",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "d71d314b47133133"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Potential Product Reconnaissance Via Wmic.EXE (medium, `15434e33-5027-4914-88d5-3d4145ec25a9`): catches 1 original event, 43/43 (100.0%) of variants

Robustness: the covering rules together catch 43/43 (100.0%) of 43 behaviour-preserving variants; the whole ruleset catches 43/43 (100.0%).

Nothing bred: the existing coverage survives variants.

## 30. wmic baseboard list full (gap, priority medium)

TDO `bdaa087c6fbe416c`. Techniques: T1016 (same-section), T1047 (mention), T1059.003 (mention), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18316): "wmic baseboard list full"

Simulated event:

```json
{
  "id": "5a44883f52b4e877",
  "UtcTime": "2026-11-30 07:08:59.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic baseboard list full",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "bdaa087c6fbe416c"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `897b4f23-b9f7-57aa-ab17-0292c8caea58` (rules/897b4f23-b9f7-57aa-ab17-0292c8caea58.yml), certificate signed, certificates/897b4f23-b9f7-57aa-ab17-0292c8caea58.json.

```yaml
title: 'Foreign WMIC.exe behaviour from incident 0879d65d'
id: 897b4f23-b9f7-57aa-ab17-0292c8caea58
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 0879d65d4c00. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
tags:
  - attack.t1016
  - attack.t1047
  - attack.t1059.003
  - attack.t1069.001
  - attack.t1069.002
  - attack.t1082
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'baseboard'
  selection_alt1:
    - OriginalFileName: 'wmic.exe'
    - CommandLine|contains: 'wmic'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 32/32 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 14/32 (43.8%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains "*baseboard*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

Real-recording cross-check (events recorded from real lab runs of the same technique; not synthetic, reported apart):

- T1047__otrf-wmic-xsl.jsonl: 0 of 1 events hit
- T1047__wmic-atomics.jsonl: 0 of 16 events hit

## 31. wevtutil qe security and (covered, priority medium)

TDO `d088a942b2b020d0`. Techniques: T1016 (same-section), T1069.001 (same-section), T1069.002 (same-section), T1082 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 18341): "wevtutil qe security /rd:true /f:text /q:*[System[(EventID=4624) and TimeCreated[@SystemTime>='{REDACTED}']] and EventData[Data='{REDACTED}']]"

Simulated event:

```json
{
  "id": "7c1161540c9750d3",
  "UtcTime": "2026-11-30 07:09:00.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wevtutil.exe",
  "OriginalFileName": "wevtutil.exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Event Log Utility",
  "CommandLine": "wevtutil qe security /rd:true /f:text /q:*[System[(EventID=4624) and TimeCreated[@SystemTime>='{REDACTED}']] and EventData[Data='{REDACTED}']]",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\Windows Defender\\MsMpEng.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1016",
  "_synthetic": true,
  "_tdo": "d088a942b2b020d0"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Potentially Suspicious EventLog Recon Activity Using Log Query Utilities (medium, `beaa66d6-aa1b-4e3c-80f5-e0145369bfaf`): catches 1 original event, 44/52 (84.6%) of variants

Robustness: the covering rules together catch 44/52 (84.6%) of 52 behaviour-preserving variants; the whole ruleset catches 44/52 (84.6%).

Nothing bred: the existing coverage survives variants.

## 32. reg save ss.dat (covered, priority medium)

TDO `d82777aec43021c9`. Techniques: T1003 (same-section), T1555 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19059): "reg save hklm\sam ss.dat"

Simulated event:

```json
{
  "id": "95c2c374fe39803e",
  "UtcTime": "2026-11-30 07:09:01.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\reg.exe",
  "OriginalFileName": "reg.exe",
  "Company": "Microsoft Corporation",
  "Description": "Registry Console Tool",
  "CommandLine": "reg save hklm\\sam ss.dat",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\Microsoft VS Code\\Code.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003",
  "_synthetic": true,
  "_tdo": "d82777aec43021c9"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Dumping of Sensitive Hives Via Reg.EXE (high, `fd877b94-9bb5-4191-bb25-d79cbd93c167`): catches 1 original event, 39/52 (75.0%) of variants

Robustness: the covering rules together catch 39/52 (75.0%) of 52 behaviour-preserving variants; the whole ruleset catches 39/52 (75.0%).

Nothing bred: the existing coverage survives variants.

## 33. reg save sy.dat (covered, priority medium)

TDO `3b7f72d15619b918`. Techniques: T1003 (same-section), T1555 (same-section). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19084): "reg save hklm\system sy.dat"

Simulated event:

```json
{
  "id": "9f5e896cc60ad871",
  "UtcTime": "2026-11-30 07:09:02.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\reg.exe",
  "OriginalFileName": "reg.exe",
  "Company": "Microsoft Corporation",
  "Description": "Registry Console Tool",
  "CommandLine": "reg save hklm\\system sy.dat",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\Microsoft VS Code\\Code.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1003",
  "_synthetic": true,
  "_tdo": "3b7f72d15619b918"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Dumping of Sensitive Hives Via Reg.EXE (high, `fd877b94-9bb5-4191-bb25-d79cbd93c167`): catches 1 original event, 40/52 (76.9%) of variants

Robustness: the covering rules together catch 40/52 (76.9%) of 52 behaviour-preserving variants; the whole ruleset catches 40/52 (76.9%).

Nothing bred: the existing coverage survives variants.

## 34. 7z a (covered, priority medium)

TDO `42669a16e520cb53`. Techniques: none printed in the report. 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19186): "7z.exe a -p {REDACTED} c:\windows\temp\{REDACTED}.7z"

Simulated event:

```json
{
  "id": "742e7eae41b439f1",
  "UtcTime": "2026-11-30 07:09:03.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Program Files\\PeaZip\\res\\bin\\7z\\7z.exe",
  "OriginalFileName": "7z.exe",
  "Company": "Igor Pavlov",
  "Description": "7-Zip Console",
  "CommandLine": "7z.exe a -p {REDACTED} c:\\windows\\temp\\{REDACTED}.7z",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files\\PeaZip\\peazip.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "42669a16e520cb53"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 1 existing SigmaHQ rule.
- Compress Data and Lock With Password for Exfiltration With 7-ZIP (medium, `9fbf5927-5261-4284-a71d-f681029ea574`): catches 2 original events, 36/38 (94.7%) of variants

Robustness: the covering rules together catch 36/38 (94.7%) of 38 behaviour-preserving variants; the whole ruleset catches 36/38 (94.7%).

Nothing bred: the existing coverage survives variants.

## 35. cmd cd (covered, priority medium)

TDO `68f7a299be929691`. Techniques: none printed in the report. 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19622): "cmd.exe /Q /c cd 1> \\127.0.0.1\ADMIN$\__<timestamp value> 2>&1"

Simulated event:

```json
{
  "id": "66f0a5e358c83d27",
  "UtcTime": "2026-11-30 07:09:05.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /Q /c cd 1> \\\\127.0.0.1\\ADMIN$\\__<timestamp value> 2>&1",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "68f7a299be929691"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 4 existing SigmaHQ rules.
- HackTool - CrackMapExec Execution Patterns (high, `058f4380-962d-40a5-afce-50207d36d7e2`): catches 2 original events, 40/68 (58.8%) of variants
- HackTool - Potential Impacket Lateral Movement Activity (high, `10c14723-61c7-4c75-92ca-9af245723ad2`): catches 2 original events, 39/68 (57.4%) of variants
- Suspicious Redirection to Local Admin Share (high, `ab9e3b40-0c85-4ba1-aede-455d226fd124`): catches 2 original events, 62/68 (91.2%) of variants
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 35/68 (51.5%) of variants

Robustness: the covering rules together catch 68/68 (100.0%) of 68 behaviour-preserving variants; the whole ruleset catches 68/68 (100.0%).

Nothing bred: the existing coverage survives variants.

## 36. rar a (covered, priority medium)

TDO `764e0b40c24d9e2f`. Techniques: none printed in the report. 2 observables.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19803): "rar.exe a –{REDACTED} c:\Windows\temp\{REDACTED} D:\{REDACTED}\"

Simulated event:

```json
{
  "id": "df0f3e4d68883781",
  "UtcTime": "2026-11-30 07:09:07.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\rar.exe",
  "OriginalFileName": "rar.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "rar.exe a –{REDACTED} c:\\Windows\\temp\\{REDACTED} D:\\{REDACTED}\\",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "764e0b40c24d9e2f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 2 of 2 simulated events caught by 2 existing SigmaHQ rules.
- WinRAR Execution in Non-Standard Folder (medium, `4ede543c-e098-43d9-a28f-dd784a13132f`): catches 2 original events, 40/52 (76.9%) of variants
- Files Added To An Archive Using Rar.EXE (low, `6f3e2987-db24-4c78-a860-b4f4095a7095`): catches 2 original events, 38/52 (73.1%) of variants

Robustness: the covering rules together catch 40/52 (76.9%) of 52 behaviour-preserving variants; the whole ruleset catches 43/52 (82.7%).

Nothing bred: the existing coverage survives variants.

## 37. wmic cmd whoami (covered, priority medium)

TDO `361cc5699cbbf777`. Techniques: T1047 (mention), T1059.003 (mention). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19867): "wmic /node:{REDACTED} /user:{REDACTED} /password:{REDACTED} cmd /c whoami"

Simulated event:

```json
{
  "id": "e4f69fcdb0e588c5",
  "UtcTime": "2026-11-30 07:09:09.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic /node:{REDACTED} /user:{REDACTED} /password:{REDACTED} cmd /c whoami",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1047",
  "_synthetic": true,
  "_tdo": "361cc5699cbbf777"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- WMIC Remote Command Execution (medium, `7773b877-5abb-4a3e-b9c9-fd0369b59b00`): catches 1 original event, 44/44 (100.0%) of variants

Robustness: the covering rules together catch 44/44 (100.0%) of 44 behaviour-preserving variants; the whole ruleset catches 44/44 (100.0%).

Nothing bred: the existing coverage survives variants.

## 38. wmic process call create (covered, priority medium)

TDO `78c564ecccb75633`. Techniques: T1047 (mention), T1059.003 (mention). 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 28073): "wmic process call create "cmd.exe /c mkdir C:\users\public\Appfile & ntdsutil \"ac i ntds\" ifm \"create full C:\users\public\Appfile\" q q"

Simulated event:

```json
{
  "id": "d7bfc7717393b861",
  "UtcTime": "2026-11-30 07:09:10.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\wbem\\WMIC.exe",
  "OriginalFileName": "wmic.exe",
  "Company": "Microsoft Corporation",
  "Description": "WMI Commandline Utility",
  "CommandLine": "wmic process call create \"cmd.exe /c mkdir C:\\users\\public\\Appfile & ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\users\\public\\Appfile\\\" q q",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\System32\\cmd.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": "T1047",
  "_synthetic": true,
  "_tdo": "78c564ecccb75633"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 3 existing SigmaHQ rules.
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 1 original event, 40/40 (100.0%) of variants
- Process Creation Attempt via Wmic.EXE (medium, `526be59f-a573-4eea-b5f7-f0973207634d`): catches 1 original event, 40/40 (100.0%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 1 original event, 40/40 (100.0%) of variants

Robustness: the covering rules together catch 40/40 (100.0%) of 40 behaviour-preserving variants; the whole ruleset catches 40/40 (100.0%).

Nothing bred: the existing coverage survives variants.

## 39. cmd dir (gap, priority low)

TDO `c86daf41c62e3b79`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19415): ""cmd.exe" /c dir \\127.0.0.1\C$ /od"

Simulated event:

```json
{
  "id": "bcfe05df6162b77f",
  "UtcTime": "2026-11-30 07:09:11.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "\"cmd.exe\" /c dir \\\\127.0.0.1\\C$ /od",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "c86daf41c62e3b79"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** Not deployed: holdout false positives 6 of 6,313, needs <= 0. 6 hits on 6,313 unique benign holdout events; 18.75 per 10k (95% upper, clopper-pearson).

Rule `04007053-cc95-55ed-92e4-0aa2b212e11c` (rules/04007053-cc95-55ed-92e4-0aa2b212e11c.yml), certificate not signed (certificates/04007053-cc95-55ed-92e4-0aa2b212e11c.json holds the unsigned body; only rules released to shadow are signed).

```yaml
title: 'Foreign cmd.exe behaviour from incident dac88c42'
id: 04007053-cc95-55ed-92e4-0aa2b212e11c
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident dac88c422545. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|re|i: '\/c\s{1,8}dir'
    OriginalFileName: 'Cmd.Exe'
  condition: selection
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 51/55 (92.7%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 13/55 (23.6%) |
| False positives on real benign held-out events | 6 of 6313 (95% upper bound 18.75 per 10k, clopper-pearson) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|re|i "\\/c\\s{1,8}dir" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 18.75 at 10,000 events per day; 188 at 100,000 events per day; 1,875 at 1,000,000 events per day |

## 40. cmd ping –a –n (covered, priority low)

TDO `890ba300940c433f`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19451): ""cmd.exe" /c ping –a –n 1 <IP address>"

Simulated event:

```json
{
  "id": "f143c982749493c5",
  "UtcTime": "2026-11-30 07:09:12.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "\"cmd.exe\" /c ping –a –n 1 <IP address>",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "890ba300940c433f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 63/63 (100.0%) of variants

Robustness: the covering rules together catch 63/63 (100.0%) of 63 behaviour-preserving variants; the whole ruleset catches 63/63 (100.0%).

Nothing bred: the existing coverage survives variants.

## 41. cmd wmic process call (covered, priority low)

TDO `d3e2dcd63dc94f29`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19490): ""cmd.exe" /c wmic /user:<username> /password:<password> process call create "net stop \"<service name>\" > C:\Windows\Temp\tmp.log""

Simulated event:

```json
{
  "id": "db99b1df24e89345",
  "UtcTime": "2026-11-30 07:09:13.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "\"cmd.exe\" /c wmic /user:<username> /password:<password> process call create \"net stop \\\"<service name>\\\" > C:\\Windows\\Temp\\tmp.log\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "d3e2dcd63dc94f29"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 3 existing SigmaHQ rules.
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 64/64 (100.0%) of variants
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 1 original event, 58/64 (90.6%) of variants
- Potentially Suspicious CMD Shell Output Redirect (medium, `8e0bb260-d4b2-4fff-bb8d-3f82118e6892`): catches 1 original event, 64/64 (100.0%) of variants

Robustness: the covering rules together catch 64/64 (100.0%) of 64 behaviour-preserving variants; the whole ruleset catches 64/64 (100.0%).

Nothing bred: the existing coverage survives variants.

## 42. net use (covered, priority low)

TDO `dad86dd9199cf463`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19686): "net use \\127.0.0.1\IPC$ /y /d"

Simulated event:

```json
{
  "id": "d1ecd378315960c9",
  "UtcTime": "2026-11-30 07:09:14.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\net.exe",
  "OriginalFileName": "net.exe",
  "Company": "Microsoft Corporation",
  "Description": "Net Command",
  "CommandLine": "net use \\\\127.0.0.1\\IPC$ /y /d",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Users\\neo\\AppData\\Local\\Temp\\2\\c47cc410-3738-11ed-a241-000d3a4c4092\\Ninite.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "dad86dd9199cf463"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 3 existing SigmaHQ rules.
- System Network Connections Discovery Via Net.EXE (low, `1c67a717-32ba-409b-a45d-0fb704a73a81`): catches 1 original event, 43/51 (84.3%) of variants
- Windows Admin Share Mount Via Net.EXE (medium, `3abd6094-7027-475f-9630-8ab9be7b9725`): catches 1 original event, 42/51 (82.4%) of variants
- Windows Share Mount Via Net.EXE (low, `f117933c-980c-4f78-b384-e3d838111165`): catches 1 original event, 50/51 (98.0%) of variants

Robustness: the covering rules together catch 50/51 (98.0%) of 51 behaviour-preserving variants; the whole ruleset catches 50/51 (98.0%).

Nothing bred: the existing coverage survives variants.

## 43. xcopy (gap, priority low)

TDO `9e895cc38bafa6f9`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 19941): "xcopy C:\windows\temp\hp d:\{REDACTED}"

Simulated event:

```json
{
  "id": "63a0bae224e15cec",
  "UtcTime": "2026-11-30 07:09:15.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\xcopy.exe",
  "OriginalFileName": "xcopy.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "xcopy C:\\windows\\temp\\hp d:\\{REDACTED}",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "9e895cc38bafa6f9"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: shadow.** Passed all 8 checks. Released to shadow: recorded, alerting off.

Rule `42b537ec-b90f-539c-9958-1a24a357c8a1` (rules/42b537ec-b90f-539c-9958-1a24a357c8a1.yml), certificate signed, certificates/42b537ec-b90f-539c-9958-1a24a357c8a1.json.

```yaml
title: 'Foreign xcopy.exe behaviour from incident 2d8f5da9'
id: 42b537ec-b90f-539c-9958-1a24a357c8a1
status: experimental
description: 'Bred by Mithridate from 1 seed event of incident 2d8f5da9967c. Destroyed on any hit against benign training events, then dosed with behaviour-preserving variants.'
author: 'Mithridate engine 0.4.2 (response seed 1)'
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: 'REDACTED'
  selection_alt1:
    - OriginalFileName: 'xcopy.exe'
    - CommandLine|contains: 'xcopy'
  condition: selection and selection_alt1
falsepositives:
  - 'None in benign training events (negative selection). Holdout results are in the certificate.'
level: medium
```

Metrics (synthetic seed and its variants, then real benign data, never blended):

| Measure | Result |
|---|---|
| Synthetic seed events caught | 1/1 (100.0%) |
| Fresh held-out variants of the synthetic seeds (seed set B, all families) | 31/31 (100.0%) |
| Held-out mutation family (rename) | 12/12 (100.0%) |
| All SigmaHQ rules on the same variants | 2/31 (6.5%) |
| False positives on real benign held-out events | 0 of 6313 (95% upper bound 4.75 per 10k, rule-of-three) |
| Summiting the Pyramid robustness | Level 2 to 3, scored at 2 (Implementation / Attacker-Controlled), limited by CommandLine|contains "*REDACTED*" (1 easiest to evade, 5 hardest; method and sources in engine/src/stp.ts) |
| False alerts per day, 95% upper bound from lab data | 4.75 at 10,000 events per day; 47.52 at 100,000 events per day; 475 at 1,000,000 events per day |

## 44. psexec cmd cmd.exe netsh (covered, priority low)

TDO `14412d13448c840b`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 26444): ""C:\pstools\psexec.exe" \\{REDACTED} -s cmd /c "cmd.exe /c "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=9999"""

Simulated event:

```json
{
  "id": "0b830095c3b039d0",
  "UtcTime": "2026-11-30 07:09:16.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\pstools\\psexec.exe",
  "OriginalFileName": "psexec.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "\"C:\\pstools\\psexec.exe\" \\\\{REDACTED} -s cmd /c \"cmd.exe /c \"netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=9999\"\"",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "14412d13448c840b"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 3 existing SigmaHQ rules.
- Psexec Execution (medium, `730fc21b-eaff-474b-ad23-90fd265d4988`): catches 1 original event, 29/41 (70.7%) of variants
- Potential Binary Impersonating Sysinternals Tools (medium, `7cce6fc8-a07f-4d84-a53e-96e1879843c9`): catches 1 original event, 29/41 (70.7%) of variants
- PsExec/PAExec Escalation to LOCAL SYSTEM (high, `8834e2f7-6b4b-4f09-8906-d2276470ee23`): catches 1 original event, 29/41 (70.7%) of variants

Robustness: the covering rules together catch 29/41 (70.7%) of 41 behaviour-preserving variants; the whole ruleset catches 41/41 (100.0%).

Nothing bred: the existing coverage survives variants.

## 45. pcwrun (gap, priority low)

TDO `52ea2870e8879d14`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 26584): "C:\Windows\system32\pcwrun.exe C:\Users\Administrator\Desktop\Win.exe"

Simulated event:

```json
{
  "id": "8984becdea998006",
  "UtcTime": "2026-11-30 07:09:17.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\system32\\pcwrun.exe",
  "OriginalFileName": "pcwrun.exe",
  "Company": "-",
  "Description": "-",
  "CommandLine": "C:\\Windows\\system32\\pcwrun.exe C:\\Users\\Administrator\\Desktop\\Win.exe",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "52ea2870e8879d14"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 0 of 1 simulated events caught by 0 existing SigmaHQ rules.

Robustness: no applicable variants.

**Verdict: reject.** No behaviour to anchor a rule: the seed events' command lines carry no switch, verb, script call or registry target that is specific and silent on self. Program names, parent processes, generic syntax and this run's own strings cannot anchor a rule.

No rule was released for this group: nothing in it gave the breeder a command-line behaviour to anchor on.

## 46. cmd dir >> (covered, priority low)

TDO `ac0319192105b74f`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 26654): "cmd.exe /C dir /S \\{REDACTED}\c$\Users\{REDACTED} >> c:\windows\temp\{REDACTED}.tmp"

Simulated event:

```json
{
  "id": "acbde050d22bf7e4",
  "UtcTime": "2026-11-30 07:09:18.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /C dir /S \\\\{REDACTED}\\c$\\Users\\{REDACTED} >> c:\\windows\\temp\\{REDACTED}.tmp",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "ac0319192105b74f"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 3 existing SigmaHQ rules.
- Local Accounts Discovery (low, `502b42de-4306-40b4-9596-6f590c81f073`): catches 1 original event, 47/63 (74.6%) of variants
- File And SubFolder Enumeration Via Dir Command (low, `7c9340a9-e2ee-4e43-94c5-c54ebbea1006`): catches 1 original event, 62/63 (98.4%) of variants
- Potentially Suspicious CMD Shell Output Redirect (medium, `8e0bb260-d4b2-4fff-bb8d-3f82118e6892`): catches 1 original event, 58/63 (92.1%) of variants

Robustness: the covering rules together catch 63/63 (100.0%) of 63 behaviour-preserving variants; the whole ruleset catches 63/63 (100.0%).

Nothing bred: the existing coverage survives variants.

## 47. cmd net group domain (covered, priority low)

TDO `204617959f354d51`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 27026): "cmd.exe /Q /c net group "domain admins" /dom 1>\\127.0.0.1\ADMIN$\__<timestamp value> 2>&1 cmd.exe /Q /c wmic process call create "cmd.exe /c mkdir C:\Windows\Temp\tmp & ntdsutil \"ac"

Simulated event:

```json
{
  "id": "b21b84af8a9c52cf",
  "UtcTime": "2026-11-30 07:09:19.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /Q /c net group \"domain admins\" /dom 1>\\\\127.0.0.1\\ADMIN$\\__<timestamp value> 2>&1 cmd.exe /Q /c wmic process call create \"cmd.exe /c mkdir C:\\Windows\\Temp\\tmp & ntdsutil \\\"ac i ntds\\\" ifm \\\"create full C:\\Windows\\Temp\\tmp\\\" 1> \\\\127.0.0.1\\ADMIN$\\<timestamp value> 2>&1",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "204617959f354d51"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 6 existing SigmaHQ rules.
- HackTool - CrackMapExec Execution Patterns (high, `058f4380-962d-40a5-afce-50207d36d7e2`): catches 1 original event, 61/61 (100.0%) of variants
- HackTool - Potential Impacket Lateral Movement Activity (high, `10c14723-61c7-4c75-92ca-9af245723ad2`): catches 1 original event, 54/61 (88.5%) of variants
- Read Contents From Stdin Via Cmd.EXE (medium, `241e802a-b65e-484f-88cd-c2dc10f9206d`): catches 1 original event, 61/61 (100.0%) of variants
- Suspicious Process Created Via Wmic.EXE (high, `3c89a1e8-0fba-449e-8f1b-8409d6267ec8`): catches 1 original event, 58/61 (95.1%) of variants
- Suspicious Process Patterns NTDS.DIT Exfil (high, `8bc64091-6875-4881-aaf9-7bd25b5dda08`): catches 1 original event, 57/61 (93.4%) of variants
- Suspicious Redirection to Local Admin Share (high, `ab9e3b40-0c85-4ba1-aede-455d226fd124`): catches 1 original event, 61/61 (100.0%) of variants

Robustness: the covering rules together catch 61/61 (100.0%) of 61 behaviour-preserving variants; the whole ruleset catches 61/61 (100.0%).

Nothing bred: the existing coverage survives variants.

## 48. netsh interface portproxy add (covered, priority low)

TDO `8064290498a8d2f5`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 27605): "netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=9999 connectaddress={REDACTED} connectport=8443 protocol=tcp"

Simulated event:

```json
{
  "id": "fc978c87736cb2c7",
  "UtcTime": "2026-11-30 07:09:20.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh interface portproxy add v4tov4 listenaddress=0.0.0.0 listenport=9999 connectaddress={REDACTED} connectport=8443 protocol=tcp",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "8064290498a8d2f5"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- New Port Forwarding Rule Added Via Netsh.EXE (medium, `322ed9ec-fcab-4f67-9a34-e7c6aef43614`): catches 1 original event, 43/51 (84.3%) of variants

Robustness: the covering rules together catch 43/51 (84.3%) of 51 behaviour-preserving variants; the whole ruleset catches 43/51 (84.3%).

Nothing bred: the existing coverage survives variants.

## 49. netsh interface portproxy delete (covered, priority low)

TDO `899e513eedefb478`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 27736): "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=9999"

Simulated event:

```json
{
  "id": "633552b6654d22d2",
  "UtcTime": "2026-11-30 07:09:21.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\SysWOW64\\netsh.exe",
  "OriginalFileName": "netsh.exe",
  "Company": "Microsoft Corporation",
  "Description": "Network Command Shell",
  "CommandLine": "netsh interface portproxy delete v4tov4 listenaddress=0.0.0.0 listenport=9999",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Program Files (x86)\\Dropbox\\Client_141.4.3299\\Dropbox.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "899e513eedefb478"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- New Port Forwarding Rule Added Via Netsh.EXE (medium, `322ed9ec-fcab-4f67-9a34-e7c6aef43614`): catches 1 original event, 40/51 (78.4%) of variants

Robustness: the covering rules together catch 40/51 (78.4%) of 51 behaviour-preserving variants; the whole ruleset catches 40/51 (78.4%).

Nothing bred: the existing coverage survives variants.

## 50. cmd dir >> (covered, priority low)

TDO `e3e96147257d4776`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 28663): "cmd.exe /C dir /S \\* >> *"

Simulated event:

```json
{
  "id": "d15c85ddbc25d44b",
  "UtcTime": "2026-11-30 07:09:22.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /C dir /S \\\\* >> *",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "e3e96147257d4776"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 1 existing SigmaHQ rule.
- File And SubFolder Enumeration Via Dir Command (low, `7c9340a9-e2ee-4e43-94c5-c54ebbea1006`): catches 1 original event, 52/58 (89.7%) of variants

Robustness: the covering rules together catch 52/58 (89.7%) of 58 behaviour-preserving variants; the whole ruleset catches 52/58 (89.7%).

Nothing bred: the existing coverage survives variants.

## 51. cmd (covered, priority low)

TDO `26113e4350965ed2`. Techniques: none printed in the report. 1 observable.

Source (https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a, character 28690): "cmd.exe /Q /c * 1> \\127.0.0.1\ADMIN$\__*.*>&1"

Simulated event:

```json
{
  "id": "d7cfcfbbed621535",
  "UtcTime": "2026-11-30 07:09:23.000",
  "Computer": "INTEL-SIM-01",
  "Image": "C:\\Windows\\System32\\cmd.exe",
  "OriginalFileName": "Cmd.Exe",
  "Company": "Microsoft Corporation",
  "Description": "Windows Command Processor",
  "CommandLine": "cmd.exe /Q /c * 1> \\\\127.0.0.1\\ADMIN$\\__*.*>&1",
  "User": "INTEL-SIM-01\\sim-user",
  "ParentImage": "C:\\Windows\\explorer.exe",
  "_source": "synthetic:intel:https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a",
  "_label": "attack",
  "_technique": null,
  "_synthetic": true,
  "_tdo": "26113e4350965ed2"
}

Assumed fields (not stated by the report): Company, Computer, CurrentDirectory, Description, FileVersion, Hashes, Image, IntegrityLevel, LogonId, OriginalFileName, ParentCommandLine, ParentImage, ParentProcessGuid, ParentProcessId, ProcessGuid, ProcessId, Product, User, UtcTime.
```

Coverage: 1 of 1 simulated events caught by 2 existing SigmaHQ rules.
- HackTool - Potential Impacket Lateral Movement Activity (high, `10c14723-61c7-4c75-92ca-9af245723ad2`): catches 1 original event, 33/64 (51.6%) of variants
- Suspicious Redirection to Local Admin Share (high, `ab9e3b40-0c85-4ba1-aede-455d226fd124`): catches 1 original event, 53/64 (82.8%) of variants

Robustness: the covering rules together catch 58/64 (90.6%) of 64 behaviour-preserving variants; the whole ruleset catches 58/64 (90.6%).

Nothing bred: the existing coverage survives variants.
