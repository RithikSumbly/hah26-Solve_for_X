# Round-trip parity matrix

Rules: 1195. Corpus events: 14104. Reference: the engine's own `match` on the same events. The exported query is parsed back into an AST and evaluated offline on the corpus mapped to the target's field names. No vendor product was run.

Statuses: `identical` = same event ids as the engine, at least one hit; `identical_zero` = same ids, none (weak evidence: the query at least does not over-match); `identical_if_normalised` = differs under the documented vendor semantics (case, LIKE escapes, anchored regex) but equals the engine when read with Sigma's intended semantics, so correct only if the index normalises as the pipeline assumes; `differs` = different ids even under the intended reading; `not_expressible` = the pySigma backend refused the rule; `not_checked` = outside the emulated subset (reason in parity.json).

| target | identical | identical_zero | identical_if_normalised | differs | not_expressible | not_checked |
|---|---|---|---|---|---|---|
| splunk_spl (SPL) | 153 | 1029 | 0 | 2 | 1 | 10 |
| kql_xdr (KQL) | 145 | 1009 | 0 | 4 | 37 | 0 |
| kql_sentinel_asim (KQL) | 70 | 535 | 0 | 0 | 590 | 0 |
| es_lucene (Lucene) | 149 | 1039 | 4 | 2 | 1 | 0 |
| es_esql (ES/QL) | 79 | 999 | 100 | 3 | 0 | 14 |
| es_eql (EQL) | 149 | 1011 | 2 | 2 | 1 | 30 |

## Negative control (does the checker notice a wrong query?)

For every rule/target cell that was `identical` with at least one hit, every literal and regex in the parsed query was prefixed with `QQ`; the checker must then report different hits.

| target | mutated | detected | hits unchanged |
|---|---|---|---|
| splunk_spl | 153 | 153 | 0 |
| kql_xdr | 145 | 145 | 0 |
| kql_sentinel_asim | 70 | 70 | 0 |
| es_lucene | 149 | 149 | 0 |
| es_esql | 79 | 79 | 0 |
| es_eql | 149 | 149 | 0 |

## Versions

| package | version |
|---|---|
| pysigma | 1.5.1 |
| pysigma-backend-splunk | 2.1.0 |
| pysigma-backend-kusto | 1.0.1 |
| pysigma-backend-elasticsearch | 2.1.1 |
| pysigma-pipeline-sysmon | 2.0.0 |
| pysigma-pipeline-windows | 2.0.1 |

## Why cells are not_expressible or not_checked

| target | status | reason | rules |
|---|---|---|---|
| es_eql | not_checked | outside the emulated query subset: EQL string literal has escape backslash+'/', outside the documented escape set (backslash, quote, n, r, t): th | 10 |
| es_eql | not_checked | outside the emulated query subset: EQL string literal has escape backslash+'*', outside the documented escape set (backslash, quote, n, r, t): th | 8 |
| es_eql | not_checked | outside the emulated query subset: EQL string literal has escape backslash+'?', outside the documented escape set (backslash, quote, n, r, t): th | 5 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at '"' | 2 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at '\\\\s[a-zA-Z]{3,6}.*(?:\\\\{\\\\d\\\\}' | 1 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at '\\\\\']?\\\\s+[^\\\\"]{0,64}werfaults' | 1 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at '?:\\\\{\\\\d\\\\})+"\\\\s*-f" or proce' | 1 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at '?\\\\\\\\[sˢ](y[sˢ]tem/am/ecurity)' | 1 |
| es_eql | not_checked | outside the emulated query subset: cannot tokenize at ']?C:\\\\\\\\Windows\\\\\\\\(?:System32' | 1 |
| es_eql | not_expressible | SigmaFeatureNotSupportedByBackendError: ES Lucene backend can't handle field references. | 1 |
| es_esql | not_checked | outside the emulated query subset: ES/QL string literal has escape backslash+'*', outside the documented escape set (backslash, quote, n, r, t):  | 8 |
| es_esql | not_checked | outside the emulated query subset: ES/QL string literal has escape backslash+'?', outside the documented escape set (backslash, quote, n, r, t):  | 5 |
| es_esql | not_checked | outside the emulated query subset: field-to-field comparison (ParentUser) is not emulated | 1 |
| es_lucene | not_expressible | SigmaFeatureNotSupportedByBackendError: ES Lucene backend can't handle field references. | 1 |
| kql_sentinel_asim | not_expressible | SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: TargetProcessFilename. Please use valid fields for the imPr | 588 |
| kql_sentinel_asim | not_expressible | SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: Provider_Name. Please use valid fields for the imProcessCre | 1 |
| kql_sentinel_asim | not_expressible | NotImplementedError: Field reference expression is not supported by backend. (while converting rule None) | 1 |
| kql_xdr | not_expressible | InvalidHashAlgorithmError: No valid hash algo found in Hashes field. Please use one of the following: MD5, SHA1, SHA256 (while applying p | 27 |
| kql_xdr | not_expressible | SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: CurrentDirectory. Please use valid fields for the DevicePro | 8 |
| kql_xdr | not_expressible | SigmaTransformationError: Invalid SigmaDetectionItem field name encountered: Provider_Name. Please use valid fields for the DeviceProces | 1 |
| kql_xdr | not_expressible | SigmaValueError: Sigma type 'SigmaFieldReference' can't be converted into a plain representation. | 1 |
| splunk_spl | not_checked | outside the emulated query subset: SPL dangling OR at the start of a search stage: pySigma-backend-splunk output that Splunk would reject or read | 10 |
| splunk_spl | not_expressible | SigmaFeatureNotSupportedByBackendError: ORing FieldRef matching is not yet supported by Splunk backend | 1 |

## Differing cells (13)

- `8e0bb260-d4b2-4fff-bb8d-3f82118e6892` Potentially Suspicious CMD Shell Output Redirect on kql_xdr: engine 0 hits, query strict 4, intended 4; extra 4, missing 0; examples extra ['37626bc13c97b9b4', 'a3ea4922ccaa0859', 'd891efc3d04a0ca7'] missing []
- `73bba97f-a82d-42ce-b315-9182e76c57b1` Imports Registry Key From a File on splunk_spl: engine 3 hits, query strict 0, intended 0; extra 0, missing 3; examples extra [] missing ['1a37616dcd8901f1', '71eba97844c6f246', '7fa5a5144cd2d259']
- `b236190c-1c61-41e9-84b3-3fe03f6d76b0` Potential Regsvr32 Commandline Flag Anomaly on splunk_spl: engine 5 hits, query strict 15, intended 15; extra 10, missing 0; examples extra ['0aa67ceb88cb9b7e', '28043cafb2493391', '2c992ddf91b6477e'] missing []
- `b236190c-1c61-41e9-84b3-3fe03f6d76b0` Potential Regsvr32 Commandline Flag Anomaly on es_esql: engine 5 hits, query strict 15, intended 15; extra 10, missing 0; examples extra ['0aa67ceb88cb9b7e', '28043cafb2493391', '2c992ddf91b6477e'] missing []
- `92626ddd-662c-49e3-ac59-f6535f12d189` Scheduled Task Creation Via Schtasks.EXE on kql_xdr: engine 10 hits, query strict 34, intended 34; extra 24, missing 0; examples extra ['14a24a7ac26f294d', '2f94ac301e4b2e84', '39beb0a8d90e8e8a'] missing []
- `92626ddd-662c-49e3-ac59-f6535f12d189` Scheduled Task Creation Via Schtasks.EXE on es_lucene: engine 10 hits, query strict 34, intended 34; extra 24, missing 0; examples extra ['14a24a7ac26f294d', '2f94ac301e4b2e84', '39beb0a8d90e8e8a'] missing []
- `92626ddd-662c-49e3-ac59-f6535f12d189` Scheduled Task Creation Via Schtasks.EXE on es_esql: engine 10 hits, query strict 2, intended 34; extra 24, missing 0; examples extra ['14a24a7ac26f294d', '2f94ac301e4b2e84', '39beb0a8d90e8e8a'] missing []
- `92626ddd-662c-49e3-ac59-f6535f12d189` Scheduled Task Creation Via Schtasks.EXE on es_eql: engine 10 hits, query strict 34, intended 34; extra 24, missing 0; examples extra ['14a24a7ac26f294d', '2f94ac301e4b2e84', '39beb0a8d90e8e8a'] missing []
- `855bc8b5-2ae8-402e-a9ed-b889e6df1900` Copy From Or To Admin Share Or Sysvol Folder on kql_xdr: engine 1 hits, query strict 8, intended 8; extra 7, missing 0; examples extra ['04dcf5044eb68256', '225a7a4aa65bd3c8', '26544d92911d377e'] missing []
- `178e615d-e666-498b-9630-9ed363038101` Elevated System Shell Spawned From Uncommon Parent Location on es_lucene: engine 11 hits, query strict 0, intended 0; extra 0, missing 11; examples extra [] missing ['0fb07f78e5cb50d6', '17686fc0a566d86d', '23b0f45ab5e4bb7e']
- `178e615d-e666-498b-9630-9ed363038101` Elevated System Shell Spawned From Uncommon Parent Location on es_esql: engine 11 hits, query strict 0, intended 0; extra 0, missing 11; examples extra [] missing ['0fb07f78e5cb50d6', '17686fc0a566d86d', '23b0f45ab5e4bb7e']
- `178e615d-e666-498b-9630-9ed363038101` Elevated System Shell Spawned From Uncommon Parent Location on es_eql: engine 11 hits, query strict 0, intended 0; extra 0, missing 11; examples extra [] missing ['0fb07f78e5cb50d6', '17686fc0a566d86d', '23b0f45ab5e4bb7e']
- `d21374ff-f574-44a7-9998-4a8c8bf33d7d` WmiPrvSE Spawned A Process on kql_xdr: engine 99 hits, query strict 110, intended 110; extra 11, missing 0; examples extra ['07a898cbccf50467', '28a16aca37a217d4', '49e90aab01c40456'] missing []
