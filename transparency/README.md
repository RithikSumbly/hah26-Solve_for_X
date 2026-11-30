# mithridate-transparency

A transparency log for Mithridate's rule certificates, with proofs a stranger can check. Core (`src/*.ts` except `cli.ts`) is browser-safe: only `@noble/curves` and `@noble/hashes`, no Node imports.

## What is in it

| Module | What |
| --- | --- |
| `merkle.ts` | RFC 6962 tree (0x00 leaf / 0x01 node hashing), audit and consistency proofs, RFC 9162 verification |
| `note.ts`, `checkpoint.ts` | C2SP signed-note and tlog-checkpoint (`origin`, size, base64 root); vkey strings |
| `log.ts` | `TransparencyLog`: append, signed checkpoint, inclusion and consistency proofs, `restore(entries)` |
| `witness.ts` | `Witness`: cosigns (tlog-cosignature `cosignature/v1`, key type 0x04) only after verifying consistency with its last cosigned checkpoint; `state()` to persist |
| `tiles.ts` | C2SP tlog-tiles: tile paths, hash tiles, entry bundles, `rootFromTiles` |
| `dsse.ts`, `attest.ts` | DSSE v1; in-toto Statement v1 with SLSA Provenance v1 per rule (engine version, seeds, corpus hashes, model id or "none", metrics digest, approvals) |
| `verify.ts` | Client-side verifier: `verifyProofPackage`, `verifyCheckpointConsistency`. Never throws. |
| `package.ts` | Operator helpers `publishRule` and `buildProofPackage` |
| `cli.ts` | `node src/cli.ts verify|consistency ...` |

## Server wiring (the integration step)

```ts
import { TransparencyLog, Witness, publishRule, buildProofPackage } from "mithridate-transparency";
const log = TransparencyLog.restore({ origin, secretKey }, storedEntries);   // entries persisted by the server (bytes)
const { bundle, index } = publishRule(log, certificate, { secretKey: attestationKey, approvals });
persist(log.entry(index)); persist(bundle);                                  // leaf data and bundle, by index
const note = witness.cosign({ checkpoint: log.signedCheckpoint(), oldSize: witness.latestSize(origin),
                              proof: log.consistencyProof(witness.latestSize(origin)).hashes }).note;
persist(witness.state());                                                    // after every cosign
```
Suggested endpoints: `GET /v1/log/checkpoint` (latest cosigned note, text/plain), `GET /v1/log/consistency?from=&to=`, `GET /v1/log/proof/:ruleId` (a `ProofPackage` JSON), optionally `GET /v1/log/tile/...` from `tilePath`/`hashTile`/`entryBundle`. Append when a rule's certificate is issued.

## Console verifier

```ts
import { verifyProofPackage } from "mithridate-transparency/verify";
const report = verifyProofPackage(pkg, { log: LOG_VKEY, witnesses: [W_VKEY], witnessQuorum: 1, attestation: ATT_HEX, certificate: CERT_HEX, origin });
// report.ok and report.checks[{name, ok, detail}] -> render as a checklist
```
Keys are pinned in the console build or typed by the user, never read from the package.

## Formats

- Leaf data: canonical JSON `{schema:"mithridate.log-entry/1", kind:"rule-attestation", ruleId, ruleSha256, envelopeSha256}`; `envelopeSha256` = sha256 of the canonical JSON of the DSSE envelope.
- Bundle: `{schema:"mithridate.attestation-bundle/1", envelope, certificate?}`; DSSE `payloadType` `application/vnd.in-toto+json`; subjects `sigma-rule/<id>` (sha256 of the rule YAML) and `mithridate-certificate/<id>` (the certificate's `bodySha256`).
- Checkpoint note: `<origin>\n<size>\n<base64 root>\n\n— <name> <base64(keyhash4 || sig)>\n`, plus cosignature lines (`keyhash4 || timestamp8 || sig64`).

## Cross-check

`go/` is a Go program on `golang.org/x/mod/sumdb/tlog` and `sumdb/note`. `npm run vectors` regenerates `vectors/go-vectors.json`; `npm test` compares roots, proofs, tiles and signed notes byte for byte, and feeds our output to Go's `CheckRecord`, `CheckTree` and `note.Open`. Run `npm run demo` for the end-to-end demonstration.
