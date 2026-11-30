# Test fixtures

`sysmon-sample.evtx` is the file header and the first 64 KiB chunk of a Sysmon event log from
NextronSystems/evtx-baseline v0.8.5 (https://github.com/NextronSystems/evtx-baseline), licensed under the
Apache License 2.0. It is used only by `server/test/onboarding.test.ts` to check EVTX parsing. See
`data/README.md` for the corpus sources and `data/corpus/LICENSES/` for the licence texts.

`ocsf-1007-paths.json` lists the OCSF Process Activity (1007) attribute paths that `map.ts` (in the parent folder) uses, as read from the OCSF
schema 1.10.0 on 2026-11-30 (https://schema.ocsf.io; source at https://github.com/ocsf/ocsf-schema). The OCSF schema is licensed
under the Apache License 2.0. `server/test/onboarding.test.ts` checks that every path in the table is listed here as existing.
The service does not emit OCSF and makes no claim of OCSF conformance.
