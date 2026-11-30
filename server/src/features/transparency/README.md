# transparency (server feature)

Every rule certificate the service issues (`rule.created`) and every `retrohunt.complete` ledger entry becomes a leaf in an RFC 6962 Merkle log (the `transparency/` package). The service signs checkpoints; a witness holding a different key cosigns them. The service publishes nothing the witness will not cosign.

## What it does

- **Append.** A job (`MITHRIDATE_F_TRANSPARENCY_SYNC_SECONDS`, default 30) and `response.completed` read the ledger from a cursor in `transparency_state`. Certificate issue: sign an in-toto Statement v1 / SLSA Provenance v1 in a DSSE envelope, store the bundle, append its digest. Retrohunt: append `{kind:"retrohunt-complete", ruleId, retrohuntId, resultSha256, ledgerSeq}`. A ledger entry is never appended twice (unique on its sequence). Tables: `transparency_entries`, `_state`, `_checkpoints` (migration 001).
- **Endpoints** (viewer): `GET /v1/log/checkpoint` (signed C2SP note, cosigned), `GET /v1/log/checkpoints` (history), `GET /v1/log/consistency?from=&to=`, `GET /v1/log/proof/:ruleId` (inclusion proof, DSSE bundle, certificate, checkpoint). All are in OpenAPI. Every read syncs and re-checks with the witness first.
- **Ledger kinds:** `transparency.checkpoint`, `transparency.refused` (security).

## Keys

| Key | Where | Who holds it |
| --- | --- | --- |
| Log (checkpoint signing) and attestation (DSSE) | `<key dir>/log.key`, `attestation.key` (0600; default `<dir of the signing key>/transparency`, or `..._KEY_DIR`) | the service |
| Witness | `<witness dir>/witness.key` (0600) plus `witness.json`, `witness-state.json` | the witness process (`witness serve`), its own directory and its own user |

They are different keys in different files; the service never opens the witness directory and never holds the witness key (security pass 7, F3): the witness runs only as its own process, and the service talks to it over HTTP. A key file readable by group or other holds the feature (`chmod 600`). With an in-memory database (tests) the service's keys are in memory. Secrets are never printed, logged or returned.

## Why a truncated or rewritten log is caught (security pass 5, F1)

A database writer can delete or rewrite rows, but cannot make the witness forget. Each publish rebuilds the tree from the stored leaf data and asks the witness to cosign it with a consistency proof from the witness's last checkpoint. The witness refuses with `rollback` (smaller tree), `split-view` (same size, other root) or `inconsistent` (not an extension); a row removed from inside the log is refused locally (`truncated`). The service then answers 409 `log_inconsistent`, publishes nothing, and writes `transparency.refused` to the ledger. The check runs on every read, so it does not depend on the service having stayed up. The limit: a writer who can also read the key directory can sign a different history, but the witness still refuses it, which is why the witness runs elsewhere. A witness that is down gives 503 `witness_unreachable` (nothing is published).

## Running the witness separately (operator)

From `server/`, with `C="node --disable-warning=ExperimentalWarning src/features/transparency/cli.ts"`:

1. On the service host, create the service's keys and read the public values: `$C info --key-dir <dir> --create`. It prints the origin, the log verifier key and the attestation public key.
2. On the witness host: `$C witness init --dir /srv/witness --name example.org/witness-1` (prints the witness verifier key, never the secret), then `$C witness add-log --dir /srv/witness --origin <origin> --vkey <log verifier key>`.
3. Run it: `$C witness serve --dir /srv/witness --host 127.0.0.1 --port 8902`. Put TLS and access control in front of it if it is not on loopback; it cosigns only checkpoints signed by the log key it was given.
4. Point the service at it: `MITHRIDATE_F_TRANSPARENCY_WITNESS_URL=http://witness:8902` and `..._WITNESS_KEY=<witness verifier key>` (pinned, never learned from the witness). `..._REQUIRE_WITNESS=1` holds the feature when none is configured.
5. There is no in-process witness any more. `MITHRIDATE_F_TRANSPARENCY_WITNESS_DIR` is refused (the feature is held with that reason). On one host, run `witness serve` as its own process, under another user, with a 0700 directory: it is then a separate process but not an independent one, and this README says so rather than pretending.
6. The service accepts the witness URL only as https, or http to loopback (127.0.0.1, ::1, localhost). Every cosigned note the witness returns is verified against the pinned `..._WITNESS_KEY` (a valid cosignature, the log's own signature, and exactly the checkpoint that was sent); anything else is `503 witness_unreachable` and nothing is recorded as cosigned.

**Without a witness** `GET /v1/status` (features, `transparency.detail`) and `GET /v1/log/checkpoint` (`warning`) say "no witness: truncation is not detected", and so does the console's Log checkpoints page. Without one, nothing remembers what was published, so entries cut off the end of the log are not noticed. The tree is kept in memory and re-read from the stored rows at most every `..._VERIFY_TTL_MS` (default 5000): a leaf rewritten without changing the count is found at the next re-read, and every append re-checks at once.

Back up `witness-state.json` with the witness key: it is the witness's memory. Pin the log, witness and attestation keys in every verifier (the console's Log checkpoints page stores them in the browser).

## Notes for the lead

- The transparency package is a dependency of the server and the console (`"mithridate-transparency": "file:../transparency"`) and is imported by name; no link remains in this folder.
- Console dev server needs `server.fs.allow: [".."]` in `vite.config.ts` to serve files from `transparency/`; `vite build` and `preview` work as is.
- Only `rule.created` is a certificate issue here. A re-signed legacy certificate (`rule.recertify`) keeps its body hash, so its attestation stands.
