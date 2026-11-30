# Mithridate rule algebra

From engine/out/bench.json and engine/out/rules, against data/rules/sigmahq.

## Rule algebra: bred rules against SigmaHQ, decided

Each rule below was related to all 1193 SigmaHQ rules (1193 modelled exactly) by the rule algebra (engine/src/algebra): subsumption both ways and overlap, decided over the event domain, not sampled. Every non-subsumption and every overlap comes with a witness event that the engine's compiled rules were run on; witnesses the engine contradicted: 0. Domain: sysmon-eid1 (CONTRACT section 3).

- Rules checked: 96 (65 bred, 1 variant, 1 dose, 10 memory, 17 intel, 2 shipped); rule pairs decided: 114528; undecided pairs: 0.
- Duplicates of a SigmaHQ rule (a SigmaHQ rule matches every event the bred rule matches): 2.
  - T1003.001__lsass-dump.jsonl group 0 (bench verdict known): inside ffa6861c-4461-4f59-8a41-578c39f3f23e (LSASS Dump Keyword In CommandLine)
  - T1003.001__lsass-dump.jsonl group 4 (bench verdict known): inside ffa6861c-4461-4f59-8a41-578c39f3f23e (LSASS Dump Keyword In CommandLine)
- Strict generalisations (the bred rule matches every event a SigmaHQ rule matches, and more): 4 rules.
  - T1053.005__otrf-empire-schtasks.jsonl group 0: 56c217c3-2de2-479b-990f-5c109ba8458f (HackTool - Default PowerSploit/Empire Scheduled Task Creation)
  - T1218.005__otrf-mshta-vbscript-hta.jsonl group 0: 921aa10f-2e74-4cca-9498-98f9ca4d6fdf (Registry Modification Attempt Via VBScript)
  - memory T1059.001 after exposure 2 (T1059.001__encoded-hidden-powershell.jsonl): e6c54d94-498c-4562-a37c-b469d8e9a275 (Suspicious PowerShell Download and Execute Pattern)
  - memory T1218.005 after exposure 3 (T1218.005__otrf-mshta-vbscript-hta.jsonl): ac20ae82-8758-4f38-958e-b44a3140ca88 (Invoke-Obfuscation Via Use MSHTA)
- Union coverage (is there an event the bred rule fires and no SigmaHQ rule fires?): new coverage 94, covered by a union of SigmaHQ rules 2, never fires 0, undecided 0.
- Relations over all pairs: subsumed by 2, equivalent 0, generalises 4, overlaps 113995, disjoint 527, undecided 0.
- Narrowing suggestions from SigmaHQ's own exclusions (applies only where the bred rule lies inside the SigmaHQ rule's selections or those selections fire on the incident): 559.
- Differential check: 533 subsumption and disjointness verdicts run on every corpus event (6833060 evaluations): 0 contradictions.
- Time: 55.3 s in all; one rule against all 1193 SigmaHQ rules (with union coverage and narrowing) median 459 ms, p95 1079 ms, max 1454 ms; 0.446 ms per rule pair.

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
| Foreign cmd.exe behaviour from incident dac88c42 | engine/out/intel/aa23-144a/rules/04007053-cc95-55ed-92e4-0aa2b212e11c.yml | n/a | 0 | 0 | 1170 | 23 | 0 | `CommandLine="/c dir"  Image="\7z.exe"  OriginalFileName="cmd.exe"  UtcTime=""` |
| Foreign netsh.exe behaviour from incident 73134bad | engine/out/intel/aa23-144a/rules/209dca9e-57d7-5b29-8a2b-396e727af206.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="interfacenetsh"  Image=""  UtcTime=""` |
| Foreign netsh.exe behaviour from incident 7182c4d5 | engine/out/intel/aa23-144a/rules/24f452ab-80b2-5aab-8967-92bcfa7c75af.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="netshportproxy"  Image=""  UtcTime=""` |
| Foreign netsh.exe behaviour from incident 84779d46 | engine/out/intel/aa23-144a/rules/2e9c1de8-8c22-560d-b453-d133f7df8970.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="netsh firewall"  Image=""  UtcTime=""` |
| Foreign xcopy.exe behaviour from incident 2d8f5da9 | engine/out/intel/aa23-144a/rules/42b537ec-b90f-539c-9958-1a24a357c8a1.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="redacted"  Image=""  OriginalFileName="xcopy.exe"  UtcTime=""` |
| Foreign NETSTAT.EXE behaviour from incident 84faa3f5 | engine/out/intel/aa23-144a/rules/496e5218-f1d4-5813-ba21-77fbae1b1c81.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="-ano"  Image=""  OriginalFileName="netstat.exe"  UtcTime=""` |
| Foreign cmd.exe behaviour from incident 20833b6a | engine/out/intel/aa23-144a/rules/52daeb3b-c364-5e1f-99a5-c2e1c5fb096e.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="captionfilesystem"  Image=""  UtcTime=""` |
| Foreign reg.exe behaviour from incident 46523765 | engine/out/intel/aa23-144a/rules/7a00145d-ec2b-5b3a-b1d3-ffa768cfd66d.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="openssh"  Image="\reg.exe"  OriginalFileName="reg.exe"  UtcTime=""` |
| Foreign reg.exe behaviour from incident 46523765 | engine/out/intel/aa23-144a/rules/83f151ca-9b5f-5534-a639-d42f666ab577.yml | n/a | 0 | 0 | 1168 | 25 | 0 | `CommandLine="realvnc"  Image="\reg.exe"  OriginalFileName="reg.exe"  UtcTime=""` |
| Foreign WMIC.exe behaviour from incident 0879d65d | engine/out/intel/aa23-144a/rules/897b4f23-b9f7-57aa-ab17-0292c8caea58.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="baseboard"  Image="\reg.exe"  OriginalFileName="wmic.exe"  UtcTime=""` |
| Foreign reg.exe behaviour from incident 46523765 | engine/out/intel/aa23-144a/rules/a3c12267-5c87-5c3c-9e71-4e5dfa2c9ce7.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="redacted"  Image="\reg.exe"  OriginalFileName="reg.exe"  UtcTime=""` |
| Foreign netsh.exe behaviour from incident 3ef34fe8 | engine/out/intel/aa23-144a/rules/ad771de8-e3f7-5482-a733-fde01beede02.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="interfacenetsh"  Image=""  UtcTime=""` |
| Foreign netsh.exe behaviour from incident b46eb5d6 | engine/out/intel/aa23-144a/rules/b00ff5ab-c425-5845-ac7d-85de5148f777.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="interfacenetsh"  Image=""  UtcTime=""` |
| Foreign NETSTAT.EXE behaviour from incident b104d10e | engine/out/intel/aa24-038a/rules/529c9099-9038-5bb3-86eb-1912213754df.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="-ano"  Image=""  OriginalFileName="netstat.exe"  UtcTime=""` |
| Foreign ping.exe behaviour from incident aac0360c | engine/out/intel/aa24-038a/rules/78d8657e-1373-5be4-a09b-3e242f099d0b.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="addressredacted"  Image=""  UtcTime=""` |
| Foreign ping.exe behaviour from incident 400b7ba4 | engine/out/intel/aa24-038a/rules/aebb4682-f65c-58e2-9d7d-e8ab0498f559.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="addressredacted"  Image=""  UtcTime=""` |
| Foreign taskkill.exe behaviour from incident de6849f9 | engine/out/intel/aa24-038a/rules/dcdb4989-b791-5e08-9fd1-165f46e05a4a.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="rdpservice.exe"  Image=""  OriginalFileName="taskkill.exe"  UtcTime=""` |
| Foreign cmd.exe behaviour from incident d49f1183 | engine/out/rules/29bed88a-c53a-5e29-82c5-a48a1ec1cc34.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="certutilurlcache"  Image=""  UtcTime=""` |
| Foreign cmd.exe behaviour from incident ac73142b | engine/out/rules/7b657de5-8168-531d-9de5-d678001e2ae3.yml | n/a | 0 | 0 | 1190 | 3 | 0 | `CommandLine="bcdeditbootstatuspolicy"  Image=""  UtcTime=""` |

Exact verdicts over the event domain (Sysmon EID 1 per CONTRACT section 3: Image, CommandLine and UtcTime present, any field outside the schema absent). Each non-subsumption and overlap carries a witness event that the engine's compiled rules were run on; faults counts witnesses the engine contradicted. Inside SigmaHQ (a duplicate) means a SigmaHQ rule matches every event the bred rule matches, so it should not ship. New coverage means an event exists that the bred rule fires and no SigmaHQ rule fires (engine-checked on all of them). Overlap is common between unrelated rules: any two rules whose conditions can hold at once overlap.
