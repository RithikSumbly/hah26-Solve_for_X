# Crash proof: 100 SIGKILLs of the real server

**Result: PASS.** 100 kills, 101 boots, 0 violations.

Run 2026-11-30T16:37:56.493Z, 262 s, seed 20261130, darwin arm64, Node v25.2.0. Command: `npm run crash-proof -- --kills 100 --seed 20261130` in `server/`.

What ran: the real server process (`src/main.ts serve`, real engine, real baseline from `data/corpus`, the real 1,193-rule SigmaHQ ruleset, real signing key and keys created for the run), on one SQLite file. Input: real files from `data/corpus` only: 28 attack files (first 25 events each) and the benign training file, 3453 events in 213 batches, each sent with an Idempotency-Key and sent again after a kill until acknowledged. After every kill the server restarted on the same database and the invariants below were checked before any further work; the last restart drained every queue.

## Kills

| Kill point | Kills | Found work in flight | How the kill was aimed |
|---|---|---|---|
| ingest | 20 | 9 | request sent, killed 3 to 160 ms later (in-flight = a batch was still unacknowledged) |
| response | 20 | 10 | after an attack batch or an analyst report, once a response was running, plus 0 to 1,800 ms (in-flight = a response was `running` in the database) |
| promotion | 20 | 0 | promote sent, killed 0 to 300 ms later (in-flight = the promotion committed before the kill, the answer lost) |
| retrohunt | 20 | 10 | retrohunt requested, killed 0 to 90 ms later (in-flight = a retrohunt job was `running` in the database) |
| ledger | 20 | 6 | 8 concurrent small ingests (each appends a ledger entry in its own transaction), killed 8 to 160 ms later (in-flight = a batch unacknowledged) |

Every kill tested restart recovery and every invariant; the in-flight column says how many also interrupted live work. Restart to ready: median 1684 ms, max 2750 ms.

## Final proof (after the last kill, queues drained)

| Invariant | Result | Detail |
|---|---|---|
| no acknowledged event lost | holds | 3453 acknowledged, 0 missing |
| no event stored twice | holds | 0 ids stored more than once |
| one answer per Idempotency-Key | holds | 0 keys with two stored answers |
| stored events equal the input | holds | 3453 stored, 3453 sent in 213 batches, 213 acknowledged |
| stored content equals the input content | holds | 3453 stored events compared with 3453 input events by content hash |
| no duplicate rules | holds | 0 rule texts stored twice; 13 rules |
| no duplicate ledger entries | holds | 582 entries; 0 (kind, target) pairs written twice |
| every rule has exactly one rule.created entry | holds | 0 rules without one |
| no duplicate responses for one incident (response.open written once per response too) | holds | 0 incidents with more than the one by-design re-queue; 77 responses |
| promotion is atomic: ring, history and ledger agree | holds | 5 rules beyond shadow, all consistent |
| every completed retrohunt has its ledger entry | holds | 80 completed jobs, 0 without a ledger entry |
| every queued response completed | holds | 77 responses: 0 still open, 0 failed |
| every rule has a completed retrohunt, none open or failed | holds | 80 jobs complete, 0 open or failed, 0 rules without a completed one |
| no event left deferred | holds | 0 deferred |
| ledger chain verifies, every entry signed | holds | 582 entries, 582 signed |
| signed ledger head accepted at boot (service ready) | holds | readyz 200 |

## State at the end

- Events stored: 3453. Idempotency records: 213.
- Responses: 77 (77 complete). Interrupted by a kill and run again: 40 requeue entries in the ledger, 40 interruptions in total, at most 4 for one response (the service gives up at 10).
- Rules: 13 (5 canary, 8 shadow). Completed retrohunts: 80. Ledger entries: 582.

## Checked after every one of the 100 restarts

No acknowledged event lost; no event stored twice; one answer per Idempotency-Key; no duplicate rules; no duplicate ledger entries; every rule has one `rule.created`; no duplicate responses for one incident; ring, history and ledger agree for every rule (promotion atomic); every completed retrohunt has its ledger entry; `GET /v1/ledger/verify` ok with every entry signed; the signed head accepted (service ready).
