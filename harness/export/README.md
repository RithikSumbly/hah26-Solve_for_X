# harness/export: deploy-anywhere rule export with round-trip parity

Exports Sigma rules (bred rules and any SigmaHQ rule) to Splunk SPL, Microsoft Defender XDR KQL, Microsoft Sentinel ASIM KQL, and
Elastic Lucene, ES|QL and EQL with the real pySigma backends, then checks offline that each exported query means what the rule means.

Python 3.12 via uv, versions pinned in `uv.lock` (PyPI only). Run from this folder.

## Backends and pipelines (installed versions in `out/targets.json`)

| target | backend (package) | pipeline | upstream status |
|---|---|---|---|
| `splunk_spl` | `SplunkBackend` (pysigma-backend-splunk 2.1.0) | `sysmon_pipeline` + `splunk_windows_pipeline` (pysigma-pipeline-sysmon 2.0.0, pysigma-backend-splunk) | maintained by SigmaHQ |
| `kql_xdr` | `KustoBackend` (pysigma-backend-kusto 1.0.1, the AttackIQ-maintained successor to the Microsoft 365 Defender backend) | `microsoft_xdr_pipeline`, table `DeviceProcessEvents` | upstream: production-ready |
| `kql_sentinel_asim` | `KustoBackend` (same package) | `sentinel_asim_pipeline`, table `imProcessCreate` | upstream: Beta |
| `es_lucene` | `LuceneBackend` (pysigma-backend-elasticsearch 2.1.1) | `ecs_windows` | upstream seeks maintainers |
| `es_esql` | `ESQLBackend` (same) | `ecs_windows` | same |
| `es_eql` | `EqlBackend` (same) | `ecs_windows` | same |

pySigma 1.5.1 core. `pysigma-backend-microsoft365defender` is the older name of the Kusto backend and was not used.
A rule a backend cannot express is returned with `status: not_expressible` and the backend's own error, never dropped.

## CLI for the service (JSON on stdout or `--out`, summary on stderr)

```
uv run export.py export RULES... [--targets splunk_spl,kql_xdr,...] [--sample N --seed S] [--out file.json]
uv run export.py parity RULES... [--engine-dir ../../engine] [--corpus ../../data/corpus] [--out-dir out] [--targets ...]
uv run export.py targets      # backends, pipelines, versions as JSON
uv run export.py selftest     # exit 0 when the field table below equals what the pipelines emit, 3 otherwise
```

`export` output (`schema: "mithridate.export/1"`):
`{ versions, targets: {name: {language, note}}, counts: {target: {exported, not_expressible}}, rules: [ { rule_id, title, file, targets: { target: { status: "exported", query, sha256 } | { status: "not_expressible", reason } } } ] }`.
`RULES` is a file or directory of Sigma YAML. Exit 0 even when some rules are not expressible (they are in the JSON), 2 for usage or load errors.
For one rule on demand, pass its YAML file: `uv run export.py export engine/out/rules/<id>.yml --targets kql_xdr`.

`parity` runs the engine's own `node src/cli/main.ts match` for each RULES path (only a transient file is written under `engine/out/`, then removed),
evaluates every exported query on the corpus, and writes `out/parity.json` and `out/parity.md`. About 2.5 minutes for all 1,195 rules x 6 targets.

## Round-trip parity: how it works

1. pySigma converts the rule to the target language.
2. A parser written for that language (`mithexport/parsers.py`) reads the generated query back into an AST. Anything outside the subset pySigma emits is `not_checked`, with the reason, never guessed.
3. Every corpus event (14,104 distinct ids from `data/corpus`: attacks, benign train and holdout, unknown background) is mapped to the target's own field names and values (`mithexport/schemas.py`), and the AST is evaluated on that table (`mithexport/qast.py`, bitmask per predicate).
4. The matching event ids are compared with the engine's `match` ids for the same rule.

Two readings of each query are evaluated:
- **strict**: the documented behaviour of the product as modelled here (KQL `contains`, `startswith`, `endswith`, `=~`, `in~` are case-insensitive and `==`, `in` are case-sensitive; SPL text compare is case-insensitive and `OR` binds tighter than the implicit `AND`; Elastic keyword fields are case-sensitive except `.caseless` fields, which are lowercase-normalised; ES|QL `LIKE` treats backslash as its escape character; Lucene-family regex must match the whole value).
- **intended**: Sigma's meaning (text matches case-insensitive, regex unanchored and case-sensitive, backslash literal in ES|QL `LIKE`).

Statuses: `identical` (strict equals engine, at least one hit), `identical_zero` (equal, no hits: weak evidence, it shows only that the query does not over-match the corpus), `identical_if_normalised` (strict differs, intended equals: correct only if the index or escaping behaves as the pipeline assumes), `differs` (not equal even when read as intended; counts and example ids recorded), `not_expressible`, `not_checked`.

**No vendor product ran.** There is no Splunk, Defender, Sentinel, Elasticsearch or Kusto emulator offline here, so every result comes from this folder's own evaluators. Python `re` stands in for PCRE (SPL), RE2 (KQL) and Lucene regex; cells that use it carry `regex_standin`. The strict reading of ES|QL `LIKE` escapes, EQL string escapes, the `.caseless` normaliser and the Winlogbeat `User` split are modelled from vendor documentation and not confirmed against a live cluster.

A negative control is part of the run: for every `identical` cell with hits, all literals in the parsed query are altered and the checker must report different hits (see `out/parity.md`).

## Sysmon EID 1 field mapping (what each pipeline emits, enforced by `selftest`)

| Sysmon (engine, corpus) | Splunk | Defender XDR `DeviceProcessEvents` | Sentinel ASIM `imProcessCreate` | Elastic ECS (Winlogbeat shape) | OCSF 1.x Process Activity (class_uid 1007, Launch activity_id 1, type_uid 100701) |
|---|---|---|---|---|---|
| `Image` | `Image` | `FolderPath` | `TargetProcessName` | `process.executable.caseless` | process.file.path (name: process.file.name) |
| `OriginalFileName` | `OriginalFileName` | `ProcessVersionInfoOriginalFileName` | not expressible by the pipeline | `process.pe.original_file_name` | no stable attribute (carry in unmapped) |
| `Product` | `Product` | `ProcessVersionInfoProductName` | `TargetProcessFileProduct` | `process.pe.product` | process.file.product.name |
| `Company` | `Company` | `ProcessVersionInfoCompanyName` | `TargetProcessFileCompany` | `process.pe.company` | process.file.company_name |
| `Description` | `Description` | `ProcessVersionInfoFileDescription` | `TargetProcessFileDescription` | `process.pe.description` | process.file.desc |
| `FileVersion` | `FileVersion` | `ProcessVersionInfoProductVersion` | `TargetProcessFileVersion` | `process.pe.file_version` | process.file.version |
| `CommandLine` | `CommandLine` | `ProcessCommandLine` | `TargetProcessCommandLine` | `process.command_line` | process.cmd_line |
| `CurrentDirectory` | `CurrentDirectory` | not expressible by the pipeline | `TargetProcessCurrentDirectory` | `process.working_directory` | process.cwd |
| `User` | `User` | `AccountName` | `TargetUsername` | `user.name` | actor.user.name + actor.user.domain |
| `IntegrityLevel` | `IntegrityLevel` | `ProcessIntegrityLevel` | `TargetProcessIntegrityLevel` | `winlog.event_data.IntegrityLevel` | process.integrity (enum) / integrity_id |
| `Hashes` | `Hashes` | `MD5`, `SHA1`, `SHA256` | `TargetProcessMD5`, `TargetProcessSHA1`, `TargetProcessSHA256`, `TargetProcessIMPHASH` | `winlog.event_data.Hashes` | process.file.hashes[] (algorithm_id, value) |
| `LogonId` | `LogonId` | `LogonId` | `TargetUserSessionId` | `winlog.event_data.LogonId` | actor.session.uid |
| `ParentImage` | `ParentImage` | `InitiatingProcessFolderPath` | `ParentProcessName`, `ActingProcessName` | `process.parent.executable.caseless` | process.parent_process.file.path |
| `ParentCommandLine` | `ParentCommandLine` | `InitiatingProcessCommandLine` | `ActingProcessCommandLine` | `process.parent.command_line` | process.parent_process.cmd_line |
| `ParentUser` | `ParentUser` | `InitiatingProcessAccountName` | `ActorUsername` | `winlog.event_data.ParentUser` | process.parent_process.user.name |
| `ProcessId` | `ProcessId` | `ProcessId` | `TargetProcessId` | `process.pid` | process.pid |
| `ParentProcessId` | `ParentProcessId` | `InitiatingProcessId` | `ParentProcessId`, `ActingProcessId` | `process.parent.pid` | process.parent_process.pid |
| `ProcessGuid` | `ProcessGuid` | not expressible by the pipeline | `TargetProcessGuid` | `process.entity_id` | process.uid |
| `ParentProcessGuid` | `ParentProcessGuid` | not expressible by the pipeline | `ParentProcessGuid`, `ActingProcessGuid` | `process.parent.entity_id` | process.parent_process.uid |
| `Computer` | `Computer` | not expressible by the pipeline | not expressible by the pipeline | `winlog.event_data.Computer` | device.hostname |
| `UtcTime` | `UtcTime` | not expressible by the pipeline | not expressible by the pipeline | `winlog.event_data.UtcTime` | time (epoch ms) / process.created_time |

Value transforms used when the corpus is mapped to a target (all modelling decisions, stated so a reviewer can disagree):
- `User` `DOMAIN\name`: XDR splits into `AccountDomain` and `AccountName`; Elastic follows the Winlogbeat Sysmon module (`user.domain`, `user.name`). The pySigma pipelines map `User` to the name part only, so a rule that filters on `AUTHORITY` (domain text) cannot fire there. This is the largest source of `differs` cells below.
- `Hashes` `SHA1=..,MD5=..,SHA256=..,IMPHASH=..`: XDR gets `MD5`, `SHA1`, `SHA256` (no IMPHASH, so rules on it are not expressible); ASIM also gets `IMPHASH`; Splunk and Elastic keep the raw string. pySigma turns `Hashes|contains: SHA256=ab12` into `SHA256 startswith "ab12"` for KQL.
- `LogonId` hex to decimal for XDR. `ParentImage` and `ParentProcessId` are written to both ASIM fields the pipeline queries (`ParentProcessName` and `ActingProcessName`, and the id pair). Empty or absent values are omitted in every target (null), as in the engine.
- OCSF is documented, not exported: the engine ingests Sysmon names (Sigma's own taxonomy); OCSF would be an ingest or lake-side mapping. The OCSF column is the attribute path to use, written from the OCSF schema as remembered and not checked against schema.ocsf.io (no network access in this build); `OriginalFileName` has no stable OCSF attribute (carry as `unmapped`).
- ECS in the Elastic columns is the `ecs_windows` pipeline's output; `process.executable.caseless` is the Elastic Defend lowercase-normalised sub-field, and the generated queries carry no event-category filter, so scope the index or add `event.category:process and event.type:start` when deploying.

## Layout

- `export.py` CLI. `mithexport/targets.py` backends and pipelines. `mithexport/parsers.py` query parsers. `mithexport/qast.py` AST and evaluator. `mithexport/schemas.py` field tables, event mapping, selftest. `mithexport/parity.py` matrix.
- `tests/test_export.py`: `uv run python -m unittest discover -s tests`.
- `out/`: `parity.md`, `parity.json` (every cell with reason or counts), `export-bred.json` (the bred rules in all six targets), `export-sigmahq-sample50.json` (50 random SigmaHQ rules, seed 7), `targets.json`, `selftest.json`.
