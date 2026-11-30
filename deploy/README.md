# Run Mithridate locally in five minutes

Mithridate is an immune system for detections. This service ingests Sysmon process-creation telemetry, opens an immune response for behaviour that is new and missed by the existing rules, and releases the resulting rule through rings: shadow (recorded, never alerted), canary (alerts for a configured host group, shadow everywhere else), and enforce (only with a signed, single-use approval from a second person). Every state change is written to a hash-chained, signed ledger.

Nothing here deploys anywhere. Compose binds to `127.0.0.1` only.

## What you need
Docker, and these files from the rest of the repo: `data/corpus/benign.train.jsonl` and `benign.holdout.jsonl` (normal activity), `data/rules/sigmahq/` (the existing ruleset), and `engine/` (the detection engine). Without the baseline, the engine or a signing key the service starts, answers `/healthz` (alive) and `/readyz` with 503, and answers ingest with `503 Not ready`. It never scores events it cannot score.

## Run it
```sh
cd deploy
# One time: create the deployment's signing key on its own volume (it is never printed).
docker compose run --rm --no-deps mithridate node --disable-warning=ExperimentalWarning src/main.ts keys init-signing
# For this walkthrough only: no canary dwell, no shadow-evidence gate, and the incident's host in the canary group.
MITHRIDATE_SHADOW_MIN_EVENTS=0 MITHRIDATE_CANARY_DWELL_S=0 MITHRIDATE_CANARY_HOSTS=win-dc-877 docker compose up --build -d
curl -s http://127.0.0.1:8787/readyz
```
Since the trust fixes, canary also needs at least 20 analysed events from at least 2 sensors bound to the canary hosts (`keys bind`). The Compose file does not pass `MITHRIDATE_CANARY_MIN_EVENTS`, `MITHRIDATE_CANARY_MIN_SENSORS` or `MITHRIDATE_SHADOW_MIN_SOURCES` through; add the ones you need to its `environment` block (the settings are listed under Configuration). Its image has not been built or run by the project's reviewers.

The canary dwell defaults to one hour: an approval for enforce cannot be issued until the rule has spent that long in canary. Production refuses to start without an existing signing key; it never invents a new root of trust.

Create the first keys. They are printed once and stored only as keyed hashes.
```sh
docker compose run --rm --no-deps mithridate node --disable-warning=ExperimentalWarning src/main.ts seed
```
That prints two keys: a `sensor` key for forwarders and an `admin` key for you. It never prints keys for two roles of one person: enforce needs a second person, and every person gets their own named key, `keys create --role approver --label bob@example.com [--person <identity>] [--expires-days 90]`, plus `keys list` and `keys revoke <ref or label>`. Each key except a sensor key belongs to a person (`--person`, default the label, compared without regard to case), and one person holds one active key: a second key for the same person is refused until the first is revoked. Separation of duties compares people, not labels. A revoked or expired key is refused from the next request.

Replay a recorded attack file with the sensor key (a replay of recorded data, not a live sensor). The key comes from the environment or a file, never the command line, and clear text goes only to loopback:
```sh
cd ../server && npm ci
export MITHRIDATE_KEY="$SENSOR_KEY"
node bin/mithridate-sensor.mjs replay --file ../data/corpus/attacks/T1197__bitsadmin.jsonl --to http://127.0.0.1:8787 --rate 50
```
The summary names any response the innate layer opened. Events the existing rules miss but the innate layer scores as normal stay as data; an analyst can hand them in as an incident:
```sh
curl -s -X POST -H "Authorization: Bearer $ANALYST_KEY" -H 'content-type: application/json' \
  -d '{"event_ids":["<id>","<id>"],"reason":"Analyst report: BITS jobs on the domain controller."}' \
  http://127.0.0.1:8787/v1/responses
```
Watch a response live:
```sh
curl -N -H "Authorization: Bearer $VIEWER_KEY" http://127.0.0.1:8787/v1/responses/<response id>/stream
```
Then read the rule, its certificate and the audit trail:
```sh
curl -s -H "Authorization: Bearer $VIEWER_KEY" http://127.0.0.1:8787/v1/rules
curl -s -H "Authorization: Bearer $VIEWER_KEY" http://127.0.0.1:8787/v1/ledger/verify
```
Promote. An analyst moves shadow to canary. An approver who did not promote it issues a signed approval with a reason and a change ticket; the token works once, expires after 15 minutes, and is withdrawn by any rollback, pause or pin. Whoever holds release rights then presents it.
```sh
curl -s -X POST -H "Authorization: Bearer $ANALYST_KEY" -H 'content-type: application/json' \
  -d '{"reason":"Shadow clean on the replayed incident."}' http://127.0.0.1:8787/v1/rules/<rule id>/promote
APPROVAL=$(curl -s -X POST -H "Authorization: Bearer $APPROVER_KEY" -H 'content-type: application/json' \
  -d '{"reason":"Canary on the DC group bound the replay; no benign hits.","ticket":"CHG-1234"}' \
  http://127.0.0.1:8787/v1/rules/<rule id>/approvals | jq -c .approval)
curl -s -X POST -H "Authorization: Bearer $ANALYST_KEY" -H 'content-type: application/json' \
  -d "{\"approval\":$APPROVAL}" http://127.0.0.1:8787/v1/rules/<rule id>/promote
```
curl places `-H` values on its own command line; on a shared host, read the header from a file with `-H @file`.

## Without Docker
```sh
cd server && npm ci
npm run seed        # prints a sensor key and one admin key, once
npm start           # http://127.0.0.1:8787, creates a signing key on first run outside production
npm test            # fixture-engine suite, a kill-and-restart test of the real process, and the real-engine contract test
npm run openapi     # rewrites server/openapi.json
```
`npm start` runs on Node's built-in TypeScript type stripping (Node 24 or later); no transpiler runs at start.

## Publishing the public sandbox and the story site
Two Hugging Face Docker Spaces, each a repository of only a `README.md` and a `Dockerfile`. The Dockerfile fetches the code at build time from the private GitHub repository at one pinned commit, using a read-only token kept as the Space secret `GITHUB_TOKEN`; the token is mounted for that one build step and never lands in an image layer or a log.

```sh
node deploy/space/build-space.mjs --commit "$(git rev-parse HEAD)" --space <owner>/<space>   # ../mithridate-space.nosync
node deploy/space/build-site.mjs  --commit "$(git rev-parse HEAD)"                           # ../mithridate-site.nosync
```

Your two steps: create a fine-grained GitHub token with read-only Contents on that one repository, and add it as a secret named `GITHUB_TOKEN` in each Space's settings. Then push each directory to its Space. Details are in `deploy/space/README.md`. Nothing here pushes or creates anything for you.

## Who can do what
| Action | Needs |
|---|---|
| `POST /v1/events` | sensor (or analyst and above). The sensor key can do nothing else. |
| Read anything under `/v1` | viewer |
| Report an incident, promote shadow to canary, pin, unpin, resume | analyst |
| Pause or roll back a canary rule | analyst, with a reason |
| Retire a shadow rule (rollback from shadow) | analyst, with a reason; reversible |
| Issue an enforce approval | approver who is not the person who put the rule in canary, after the canary dwell (restarted by any rollback into canary), with a reason and a ticket |
| Present an approval (canary to enforce) | analyst, with a valid, unused, unexpired approval |
| Pause or roll back an enforce rule, restore a retired rule | approver, with a reason |
| Force a signed ledger checkpoint, read raw failure reasons | admin |

Once any person exists, issuing an approval, presenting it to enforce, and restoring a rule need a signed-in person with a fresh passkey confirmation bound to the rule id and sha256 (`MITHRIDATE_STEPUP_TTL_S`); API keys are refused for those actions. Approver and admin keys must be sealed (`keys seal`), and sensors registered to hosts (`keys bind`) for canary evidence.

Every state change is written in one transaction with its history row, its ledger entry (actor, action, reason) and its webhook. Two concurrent changes to one rule cannot both win.

## People, and the first-run bootstrap
With the identity feature on, people sign in with passkeys and **every change to people** (add, change role, invite, recovery, sign out) needs a signed-in admin with a fresh passkey confirmation bound to the person concerned. An admin API key can read the list and sign-ins and can do nothing else to people, so one leaked key cannot mint approvers. Recovering an approver or an admin takes a second admin or approver, recorded in the ledger as a request, a confirmation and the ticket, naming both people.

**First-run bootstrap (the only way in without a signed-in admin).** Before any person exists, either set `MITHRIDATE_F_IDENTITY_BOOTSTRAP=you@example.com:admin` (with `..._BOOTSTRAP_TICKET_FILE`, a 0600 file that receives the invite), or use an admin key once: `POST /v1/admin/people {"person":"you@example.com","role":"admin"}` makes one admin and nothing else; the answer is an invite to open in the console. From the first person on, both ways are closed. If the identity feature is not running while people exist, approval, enforce and restore answer 503 `identity_required`; they are never allowed by default.

The transparency log's witness runs as its own process (`server/src/features/transparency/README.md`); the service never opens its key directory.

## Endpoints
`GET /healthz` (alive) · `GET /readyz` (ready) · `GET /v1/status` · `POST /v1/events` · `GET /v1/events` · `GET /v1/events/:id` · `GET /v1/findings` · `POST /v1/responses` · `GET /v1/responses` · `GET /v1/responses/:id` · `GET /v1/responses/:id/stream` (SSE) · `GET /v1/rules` · `GET /v1/rules/:id` · `GET /v1/rules/:id/sigma` · `GET /v1/rules/:id/ads` · `POST /v1/rules/:id/{promote,pin,pause,rollback,restore}` · `POST /v1/rules/:id/approvals` · `GET /v1/rules/:id/approvals` · `GET /v1/approvals` · `GET /v1/ledger` · `GET /v1/ledger/verify` · `GET /v1/ledger/checkpoints` · `POST /v1/ledger/checkpoints` · `GET /v1/certificates/:id` · `GET /v1/certificates/:id/verify` · `GET /v1/keys/public` · `GET /v1/openapi.json`

## How hostile input is handled
- Every event is analysed in a worker thread, never on the thread that serves HTTP, under a per-event time budget (2 s by default). A worker that overruns is stopped and restarted while the other worker keeps serving (or a warm spare takes over at once with `MITHRIDATE_ANALYSIS_SPARE=1`); the event is stored with disposition `quarantined` and a finding (`analysis-budget-exceeded`), and an `analysis.held` webhook goes out. An evasion attempt is a detection, never "normal".
- Fields longer than 32,768 characters (Windows caps a command line at 32,767) are cut, and the cut is a finding. Broken UTF-16 is repaired to U+FFFD, and the repair is a finding. Neither rejects the batch, so one hostile event cannot drop its neighbours.
- Text addressed to a language model is an injection finding: the event opens a case (disposition `injection`) even if it is otherwise normal, `GET /v1/findings?kind=injection` lists it, and `injection.found` is sent.
- Backpressure and isolation: when more than 20,000 events wait for analysis, ingest answers `503` with `Retry-After` and stores nothing from that request. Each key is admitted only within its own bounds, checked before any work and charged at admission: 4 requests in analysis at once, 4,000 events waiting, an event budget, a byte budget, and an analysis-time budget reserved per event and settled afterwards (`429` with `Retry-After`). The analysis queue is fair: one chunk per key in turn, so one key's flood waits behind itself. Responses are fair too: the key that least recently started a response goes next, and one key holds at most 50 places in the response queue. The sensor waits as told.
- The control plane has its own lane: the reason and ticket scan of a pause, rollback, approval, restore or report jumps the analysis queue, and if no worker answers within 1.5 s it runs on the main thread (at most 500 characters from an authenticated person, through the engine's linear matcher).
- Events held because their request reached its deadline are analysed again in the background when the queue is quiet (up to 3 times), and an analyst can hand any held event in. Each component (existing rules, novelty, injection scan) runs on its own, existing rules first, so a novelty failure never skips SigmaHQ.
- Immune responses run in their own worker under a 5-minute budget. The queue is in SQLite: a crash or kill leaves nothing behind; on start, interrupted responses are queued again and their streams say so. Novel events beyond a response's size or the queue's bound are stored as `novel_deferred` and picked up when there is room. Nothing is dropped. A response owns only what it bred: novel events of different programs get separate responses, one rule is created for each antigen group the gate releases, a behaviour is deduplicated only when a released rule binds it, and events no group bred or a rejected group left unbound are queued again for a response of their own (once).
- Keys are 192 random bits stored as HMAC-SHA256 under a per-key salt, so a presented token is checked in full in microseconds before any failure budget is consulted: a valid key is admitted from any address, whatever garbage that address sent, and a malformed token costs nothing. Failures are counted per address and per key id and only failures are refused with 429. Keys created before this hash keep their scrypt hash until first use (bounded, off the event loop) and are then rehashed. Unknown key ids cost the same as known ones. Key ids never appear in events, the ledger or webhooks: those name the caller as `role:label` and an opaque key ref.
- Behind a TLS proxy, set `MITHRIDATE_TRUST_PROXY` (`1`, or the proxy's address), or every client shares the proxy's address in the failure counters and the public rate limit. With `1`, `X-Forwarded-For` is read only when the connection comes from a trusted proxy (`MITHRIDATE_TRUSTED_PROXIES`, below), so reaching the port directly gains nothing.
- Storage: each key has a byte budget per minute; ingest stops with `507` and a `storage.full` alert at `MITHRIDATE_MAX_DB_BYTES` (16 GiB by default; `storage.warning` at 80%); events and response streams older than `MITHRIDATE_RETENTION_DAYS` (30) are removed hourly, except a rule's evidence, and the sweep is recorded in the ledger.

## Integrity
- A rule runs, promotes and exports only while its stored text matches the sha256 its certificate signs, its id is the one its text derives, the certificate on record belongs to it, and its state (ring, paused, pinned, retired, canary record, version) carries the ledger key's signature made at every change. Checked at creation, on load, every five minutes, before matching, at promotion and at export. Swapping a rule's text and certificate with another certified rule, or flipping a flag in the database, is refused, recorded as an `integrity.mismatch` ledger entry and finding, and sent as a webhook.
- Trust is established once, at a recorded migration, and the record lives outside the database it protects. On the first boot the service writes a `service.migration` ledger entry and names it (sequence, hash, kind) in the signed head on the keys volume: entries written before per-entry signatures are countersigned (only those before the first signed entry, never past the signed head), rules stored before state signatures are sealed if their text and certificate bind, and every rule's state version and state sha256 are recorded. After that nothing is sealed or countersigned at boot. Every rule state change also writes a `rule.state` ledger entry, and each rule row must match the latest one: an unsigned row, an edited row, or an older signed row restored from a backup is a `state-mismatch` finding and does not run, promote or export. An unsigned ledger entry after the migration (a forged append) is never signed: verification fails at it, a `ledger-unsigned` finding and an `integrity.mismatch` webhook are raised, and `/v1/status` shows `ledger.unsigned_entries`. A held rule stays held; there is no API to re-seal it (rebuild from the ledger or restore a consistent database and keys).
- The migration never runs twice. If the signed head names a migration entry that is missing, different or unsigned (deleted row, stripped signature), or the database holds a migration entry without a valid signature, the service does not become ready: `/v1/status` and the log give the reason, an integrity finding `migration-missing` is filed, nothing is re-signed or sealed, and rule views read `integrity: unverified`. After investigating, start once with `MITHRIDATE_MIGRATION_OVERRIDE=1`: a signed `ledger.migration_override` entry records the problem, the signed head names it from then on, and rule states are taken only from authentic `rule.state` entries of the unbroken chain; rows that do not match stay held. Kinds written only by a signing service (`service.migration`, `rule.state`, the overrides) are never countersigned.
- The whole chain is verified at boot and every `MITHRIDATE_LEDGER_VERIFY_S` (600 s). Cost, measured on a laptop with the real engine: about 1.1 s per 10,000 entries (11 s at 100,000), linear, yielding every 200 entries (longest event-loop gap 41 ms). Raise the interval for very large ledgers. Rule rows are reconciled only from the unbroken part of the chain. A break (a deleted, inserted, changed or unsigned entry) files a `ledger-chain-broken` finding and an `integrity.mismatch` webhook, holds every rule's promotions and approvals (409 `ledger_broken`), and shows in `/v1/status` (`ledger.chain`). A rule named by an authentic entry after the break is held (its later state record may be the one removed). After investigating, accept the break once with `MITHRIDATE_LEDGER_BREAK_ACCEPT=<first_bad>` (from verify): a signed `ledger.break_accepted` entry and the signed head record it, and verification continues past that point.
- The ledger is verified from the database, streamed in chunks. Each entry is also signed with the deployment's ledger key (derived from the signing seed), so a rewritten chain fails verification without that key. A signed checkpoint is exported by webhook at once for every security-relevant entry (approvals, promotions, rollbacks, pauses, integrity), every 100 entries and every five minutes; keep those outside this host. A signed head (sequence and hash) is written after every append to `ledger-head.json` next to the signing key, on the keys volume: a database whose ledger ends before that head, or holds a different chain (entries cut after the last checkpoint, or an older copy restored), does not become ready. After a deliberate restore, start once with `MITHRIDATE_LEDGER_HEAD_RESET=1`; the reset is recorded in the ledger.
- `GET /v1/keys/public` lists the certificate, approval and ledger public keys with key ids (the engine's definition: first 16 hex characters of sha256 of the key bytes), plus any keys listed in `MITHRIDATE_TRUSTED_KEYS_FILE` for rotation overlap. Certificates from this deployment verify with its own key, not with the demo site's key.

## Deferred work and sensor keys
Novel events beyond the response queue are deferred, never dropped. Within one key, events with a feature the sender has to pay for go first: a hit by a bred rule (bound to an incident this deployment answered) or by a SigmaHQ rule. File names, invisible characters, injection-shaped text and cut fields cost nothing to add to junk, so they buy no priority. Then fresh novelty, then events a response already rejected. Every re-queue counts against `MITHRIDATE_MAX_REQUEUED_PER_KEY`, whatever its first priority. Across keys the queue is fair. Give each forwarder its own sensor key (`npm run keys -- create --role sensor --label <host>`): with one shared key, an endpoint that floods junk delays other novel events from the same key in proportion to the junk; with a key per forwarder it does not.

## Shadow evidence before canary
A certificate's gate runs against the corpus in `MITHRIDATE_CORPUS_DIR` (the public lab corpus unless replaced), not against this organisation. Before a rule may move from shadow to canary it must have run in shadow, since it last entered shadow, over:
- at least `MITHRIDATE_SHADOW_MIN_EVENTS` (5,000) distinct analysed events: distinct behaviour signatures, with duplicate, deferred and held events not counted, and every event from the seed incident's sensor key or hosts left out;
- spanning at least `MITHRIDATE_SHADOW_MIN_SPAN_S` (86,400 s), from at least `MITHRIDATE_SHADOW_MIN_SOURCES` (2) distinct sensor keys (shadow evidence is counted by key, not by the host name a sender reports), and, if `MITHRIDATE_SHADOW_MIN_HOSTS` is set (0 by default; the Compose file sets 5), from that many distinct hosts;
- with at most `MITHRIDATE_SHADOW_MAX_HITS` (0) false-positive hits. Each hit is classified first. An event of the seed incident, one with a seed event's behaviour signature, or one the engine's relatedness calls the incident's attack is attack traffic and is not counted; the rest are false positives.

Otherwise promotion answers 409 `shadow_evidence` with the numbers. Everything is recorded in the signed `rule.promote` ledger entry (`shadow_evidence`): the counts, span, hosts and keys, what was excluded, and the classification of each hit (up to 20 of each class). `MITHRIDATE_SHADOW_MIN_EVENTS=0` turns the gate off, span and hosts included (walkthroughs and demos). Limits: host names are as the sensor reports them, so a key that forges `Computer` values can still fake host diversity, but it must keep sending distinct events for the whole span; periods when the rule was paused before its last resume are not subtracted.

## Canary host group
`MITHRIDATE_CANARY_HOSTS` names hosts (full or short Computer names, case-insensitive); `MITHRIDATE_CANARY_PERCENT` adds a share of hosts chosen by a keyed hash of the short host name (the key is derived from the signing seed, so membership is stable and cannot be predicted from outside). A canary rule alerts only for events from that group and runs as shadow for every other host; host names are compared after NFKC with invisible and format characters removed, and an event with no Computer field or a name that is not a host name counts as inside the group (it alerts), so sensor text cannot silence a canary rule. A short name in the list matches that short name in any domain. The definition is recorded on the rule and in the ledger at promotion, and shown in `GET /v1/rules/:id` (host names to analysts and above, a count to viewers).

## Configuration (environment)
| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_PORT`, `MITHRIDATE_HOST` | 8787, 127.0.0.1 | listen address (the image sets host to 0.0.0.0) |
| `MITHRIDATE_TLS_CERT_FILE`, `MITHRIDATE_TLS_KEY_FILE` | off | serve HTTPS directly |
| `MITHRIDATE_ALLOW_PLAINTEXT` | 0 | allow plain HTTP on a non-loopback address (a TLS proxy or loopback-only port mapping is in front); otherwise the service refuses to start |
| `MITHRIDATE_TRUST_PROXY` | none | comma list of proxy addresses whose X-Forwarded-For is trusted; or `1`: a proxy is in front, and `X-Forwarded-For` is used only when the immediate peer (the socket) is in `MITHRIDATE_TRUSTED_PROXIES`. The client is then the right-most entry that is not itself a trusted proxy, so a chain of two proxies still names the visitor and entries a client wrote on the left are never used. A peer outside the list is the client, whatever the header says |
| `MITHRIDATE_TRUSTED_PROXIES` | private, loopback and link-local ranges | with `MITHRIDATE_TRUST_PROXY=1`: addresses or CIDR ranges (`10.0.0.0/8,fd00::/8`) that may speak for a client. The default is where a hosting proxy sits (127/8, 10/8, 172.16/12, 192.168/16, 169.254/16, 100.64/10, ::1, fc00::/7, fe80::/10). Narrow it to your proxy's address if you know it |
| `MITHRIDATE_HEADERS_TIMEOUT_MS`, `MITHRIDATE_REQUEST_TIMEOUT_MS` | 20000, 600000 | the whole header block, and the whole request with its body, must arrive within these. The request limit lets an 8 MiB upload chunk through on a link of about 112 kbit/s |
| `MITHRIDATE_BODY_STALL_MS`, `MITHRIDATE_BODY_TIMEOUT_MS` | 30000, 60000 | a body that sends nothing for the first time, or an ordinary (non-upload) body that is not complete within the second, is answered 408 and the connection closed. Raw upload chunks use the request limit above |
| `MITHRIDATE_KEEPALIVE_TIMEOUT_MS`, `MITHRIDATE_CONNECTION_TIMEOUT_MS` | 72000, 900000 | idle keep-alive connections, and the backstop for a socket silent both ways |
| `MITHRIDATE_SANDBOX` | off | `1`: the public sandbox (see `deploy/space/README.md`). Needs `MITHRIDATE_F_IDENTITY_DEMO=1` and `MITHRIDATE_RP_ORIGIN`; allows demo mode off loopback and in production; no webhook, no outbound network, platform mode refused; tighter limits (body 512 KiB, 500 events a request, 120 requests a minute per person, 60 a minute per address on public routes, 300 a minute per address overall, 5 MiB uploads, 20,000 imported events, 256 MiB database); writes `service.sandbox_started` to the ledger |
| `MITHRIDATE_SANDBOX_RESET_HOURS` | 2 | hours between resets; shown in the sandbox banner |
| `MITHRIDATE_DB` | `server/var/mithridate.db` | SQLite file (created 0600 in a 0700 directory) |
| `MITHRIDATE_SIGNING_KEY_FILE` | `server/var/signing.key` | Ed25519 seed (64 hex, or JSON with `secretKey`), never printed |
| `MITHRIDATE_REQUIRE_SIGNING_KEY` | on when `NODE_ENV=production` | refuse to start without an existing key |
| `MITHRIDATE_TRUSTED_KEYS_FILE` | none | JSON list of extra public keys accepted for verification |
| `MITHRIDATE_BODY_LIMIT` | 1048576 | max request bytes |
| `MITHRIDATE_MAX_EVENTS` | 2000 | max events per request |
| `MITHRIDATE_MAX_FIELD_CHARS` | 32768 | longest kept field; longer values are cut and recorded |
| `MITHRIDATE_ANALYSIS_WORKERS`, `MITHRIDATE_ANALYSIS_SPARE` | 2, 0 | analysis worker threads; 1 adds a warm spare (about 80 MB more) |
| `MITHRIDATE_MAX_RESPONSES` | 1 | immune responses running at once (one worker each) |
| `MITHRIDATE_EVENT_BUDGET_MS`, `MITHRIDATE_REQUEST_BUDGET_MS`, `MITHRIDATE_RESPONSE_BUDGET_MS` | 2000, 60000, 300000 | time budgets |
| `MITHRIDATE_MAX_PENDING_EVENTS` | 20000 | events waiting for analysis before ingest answers 503 |
| `MITHRIDATE_MAX_QUEUED_RESPONSES` | 200 | queued plus running responses before novel events are deferred |
| `MITHRIDATE_MAX_INCIDENT_EVENTS` | 25 | events per response |
| `MITHRIDATE_RATE_LIMIT` | 600 | requests per minute per key, 0 disables |
| `MITHRIDATE_EVENTS_PER_MINUTE`, `MITHRIDATE_ANALYSIS_MS_PER_MINUTE` | 120000, 60000 | per-key cost budgets |
| `MITHRIDATE_PUBLIC_RATE_LIMIT` | 120 | requests per minute per address on public routes |
| `MITHRIDATE_AUTH_FAILS_PER_IP`, `MITHRIDATE_AUTH_FAILS_PER_KEY` | 30, 10 | failed key checks per minute before further failures get 429 (valid keys are never refused) |
| `MITHRIDATE_MAX_INFLIGHT_PER_KEY`, `MITHRIDATE_MAX_PENDING_EVENTS_PER_KEY` | 4, 4000 | per-key requests in analysis and events waiting |
| `MITHRIDATE_ANALYSIS_RESERVE_MS_PER_EVENT` | 5 | analysis time reserved per event at admission |
| `MITHRIDATE_MAX_QUEUED_RESPONSES_PER_KEY` | 50 | places one key's events may hold in the response queue |
| `MITHRIDATE_MAX_REQUEUED_PER_KEY` | 200 | events a response already rejected that one key may hold deferred for a response of their own; beyond it they stay with their response, flagged `requeue-over-bound` |
| `MITHRIDATE_DEFERRED_ALARM_S` | 300 | oldest deferred event age that raises `events.backlog` |
| `MITHRIDATE_SHADOW_MIN_EVENTS`, `MITHRIDATE_SHADOW_MAX_HITS` | 5000, 0 | shadow evidence before canary: distinct analysed events outside the seed incident the rule must have run over in shadow, and the most false-positive hits allowed (0 events turns the gate off) |
| `MITHRIDATE_SHADOW_MIN_SPAN_S`, `MITHRIDATE_SHADOW_MIN_HOSTS` | 86400, 0 (the Compose file sets 5) | shadow evidence: time span of the counted events and distinct hosts outside the seed incident (apply when the minimum events is above 0) |
| `MITHRIDATE_LEDGER_VERIFY_S` | 600 | full ledger chain verification interval (also at boot; 0 disables the timer only) |
| `MITHRIDATE_MIGRATION_OVERRIDE`, `MITHRIDATE_LEDGER_BREAK_ACCEPT` | 0, unset | operator overrides, each recorded in the ledger and the signed head: accept a database whose migration record is missing or unsigned; accept a chain break at the given entry. Set once, then remove |
| `MITHRIDATE_BYTES_PER_MINUTE` | 67108864 | request bytes per minute per key |
| `MITHRIDATE_MAX_DB_BYTES`, `MITHRIDATE_RETENTION_DAYS` | 17179869184, 30 | storage quota (0 disables) and retention (0 keeps everything) |
| `MITHRIDATE_HELD_RETRIES` | 3 | background re-analysis attempts for deadline-held events |
| `MITHRIDATE_LEDGER_HEAD_FILE`, `MITHRIDATE_LEDGER_HEAD_RESET` | `ledger-head.json` beside the signing key, 0 | signed ledger head (`off` disables); accept the database once after a deliberate restore |
| `MITHRIDATE_SELF_PROVENANCE` | none | an operator's note appended to the certificate's statement about self, marked "not verified by the service"; the corpus file, event count and sha256 are always stated |
| `MITHRIDATE_CANARY_HOSTS`, `MITHRIDATE_CANARY_PERCENT` | none, 10 | canary host group |
| `MITHRIDATE_CANARY_DWELL_S` | 3600 | minimum time in canary before an enforce approval |
| `MITHRIDATE_APPROVAL_TTL_S` | 900 | approval lifetime |
| `MITHRIDATE_TICKET_PATTERN` | `CHG-1234`, `INC0012345` style | change ticket format |
| `MITHRIDATE_MIN_REASON_CHARS` | 10 | visible characters a reason needs |
| `MITHRIDATE_MAX_STREAMS_PER_KEY`, `MITHRIDATE_MAX_STREAMS`, `MITHRIDATE_STREAM_MAX_S` | 8, 256, 900 | SSE bounds |
| `MITHRIDATE_DEDUP_WINDOW_S`, `MITHRIDATE_DEDUP_REJECT_WINDOW_S` | 86400, 3600 | same behaviour does not reopen within these windows |
| `MITHRIDATE_CHECKPOINT_EVERY` | 100 | ledger entries between exported checkpoints |
| `MITHRIDATE_CORPUS_DIR`, `MITHRIDATE_RULES_DIR` | `data/corpus`, `data/rules/sigmahq` | baseline and existing ruleset |
| `MITHRIDATE_WEBHOOK_URL`, `MITHRIDATE_WEBHOOK_SECRET` | off | signed outbound webhook; both or neither |
| `MITHRIDATE_WEBHOOK_CONCURRENCY`, `MITHRIDATE_WEBHOOK_MAX_ATTEMPTS`, `MITHRIDATE_WEBHOOK_BACKOFF_MS`, `MITHRIDATE_WEBHOOK_MAX_PENDING` | 2, 5, 1000, 10000 | outbox bounds |
| `MITHRIDATE_ENGINE_ENTRY` | `engine/src/index.ts` | engine module to load |

### More settings, by feature

Defaults come from the code. Settings of the form `MITHRIDATE_F_<FEATURE>_<KEY>` belong to one server feature; the name is built from the feature's folder name and the camelCase setting name, so a plain search of the source will not find it.

**Release evidence and trust (core)**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_CANARY_MIN_EVENTS` | 20 | analysed events a canary needs from bound sensors before an enforce approval (0 lifts it, for demos) |
| `MITHRIDATE_CANARY_MIN_SENSORS` | 2 | bound sensors that must supply that evidence |
| `MITHRIDATE_CANARY_SENSOR_SILENCE_S` | 300 | a sensor silent longer than this does not count as healthy |
| `MITHRIDATE_SHADOW_MIN_SOURCES` | 2 | distinct sensor keys that shadow evidence must come from |
| `MITHRIDATE_LEGACY_CERT_KEY_DAYS` | 365 | how long rules certified before the trust fixes keep running before they are held |
| `MITHRIDATE_RETROHUNT` | on | run a rule over stored history at birth and at the shadow gate |
| `MITHRIDATE_RETROHUNT_MAX_SELF_HITS` | 0 | hits on the seed's own benign self that a retrohunt tolerates |
| `MITHRIDATE_STEPUP_TTL_S` | 120 (max 3600) | life of a passkey step-up confirmation |
| `MITHRIDATE_KDF_CONCURRENCY`, `MITHRIDATE_KDF_QUEUE` | 2, 64 | key-check hashing jobs at once, and how many may wait |
| `MITHRIDATE_RESPONSE_ATTEMPTS` | 3 (max 20) | tries for an interrupted response |
| `MITHRIDATE_SEED` | 1 | seed for the engine's random choices |
| `MITHRIDATE_LOG_LEVEL` | info | log verbosity |

**Console, sessions and passkeys**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_CONSOLE_DIR` | unset | folder of the built console; unset means the service does not serve it |
| `MITHRIDATE_RP_ID`, `MITHRIDATE_RP_ORIGIN` | unset | passkey relying party id and origin; unset, passkey routes answer 503 `passkeys_not_configured` |
| `MITHRIDATE_SESSION_IDLE_S`, `MITHRIDATE_SESSION_ABSOLUTE_S` | 1800, 43200 | idle and absolute session lifetime |
| `MITHRIDATE_F_IDENTITY_DEMO` | false | demo mode: switch seeded people (loopback and non-production only) |
| `MITHRIDATE_F_IDENTITY_DEMO_PEOPLE` | none | people demo mode may switch between |
| `MITHRIDATE_F_IDENTITY_DEMO_SENSOR_KEY_FILE` | none | sensor key file the demo's replay route uses |
| `MITHRIDATE_F_IDENTITY_BOOTSTRAP_TICKET_FILE` | none | 0600 file that receives the first admin's invite |
| `MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS` | false | require a session for every person-facing route |
| `MITHRIDATE_F_IDENTITY_EXTRA_ORIGINS` | none | further origins allowed for passkeys |

**Server features (loader)**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_FEATURES` | unset | comma list of features to load; unset loads every folder under `server/src/features` that does not start with an underscore |
| `MITHRIDATE_FEATURES_OFF` | none | features to leave out |
| `MITHRIDATE_FEATURES_EXAMPLE` | off | loads the template feature; keep it off in production |
| `MITHRIDATE_FEATURES_HEAVY_MAX` | 1 (max 8) | heavy feature jobs at once |
| `MITHRIDATE_FEATURES_STRICT` | off | stop at boot if a feature fails to load |

**Transparency log and witness**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_TRANSPARENCY_KEY_DIR` | none | folder for the log's keys |
| `MITHRIDATE_F_TRANSPARENCY_ORIGIN` | `mithridate.local/log/v1` | log origin line in signed checkpoints |
| `MITHRIDATE_F_TRANSPARENCY_WITNESS_DIR` | none | the witness's own key folder (the service never opens it) |
| `MITHRIDATE_F_TRANSPARENCY_WITNESS_URL` | none | where the service reaches the witness (http only on loopback) |
| `MITHRIDATE_F_TRANSPARENCY_WITNESS_KEY` | none | the witness's public key, pinned |
| `MITHRIDATE_F_TRANSPARENCY_REQUIRE_WITNESS` | true on a non-loopback bind, false on loopback | refuse checkpoints without a witness cosignature; `0` waives it on a non-loopback bind and is recorded as `transparency.witness_waived` |
| `MITHRIDATE_F_TRANSPARENCY_SYNC_SECONDS` | 30 | how often the log catches up with the ledger |
| `MITHRIDATE_F_TRANSPARENCY_VERIFY_TTL_MS` | 5000 | how long a verified tree is cached |

**Correlation**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_CORRELATION_MAX_YAML_BYTES` | 8192 | longest rule text |
| `MITHRIDATE_F_CORRELATION_MAX_HITS_PER_GROUP`, `..._MAX_GROUPS` | 500, 5000 | per-group and total bounds; drops are counted and shown |
| `MITHRIDATE_F_CORRELATION_MAX_TIMESPAN_S` | 604800 | longest window (7 days) |
| `MITHRIDATE_F_CORRELATION_MIN_SHADOW_SECONDS` | 3600 | shadow dwell before activation |
| `MITHRIDATE_F_CORRELATION_APPROVAL_TTL_SECONDS` | 86400 | life of an activation approval |
| `MITHRIDATE_F_CORRELATION_MAX_ACTIVE` | 50 | active correlation rules |
| `MITHRIDATE_F_CORRELATION_BATCH` | 500 | hits read per cursor step |

**Entities, alerts, health, hunts**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_ENTITIES_HALF_LIFE_DAYS` | 7 | recency half-life in the risk score |
| `MITHRIDATE_F_ENTITIES_RARE_FLEET_PCT`, `..._RARE_MIN_FLEET`, `..._RARE_MAX_HERE` | 1, 3, 5 | what counts as a rare process: share of the fleet, smallest fleet, most runs on this host |
| `MITHRIDATE_F_ALERTS_WINDOW_MINUTES` | 15 | dedupe window for alerts |
| `MITHRIDATE_F_ALERTS_SHADOW_AS_SIGNALS` | false | show shadow hits as signals |
| `MITHRIDATE_F_HEALTH_INTERVAL_S` | 60 | health job interval |
| `MITHRIDATE_F_HUNTS_MAX_SCAN_ROWS` | 500000 | most rows one hunt reads |
| `MITHRIDATE_F_HUNTS_DEADLINE_MS` | 5000 | time limit of one search |
| `MITHRIDATE_F_HUNTS_MAX_RANGE_DAYS` | 30 | longest search range |
| `MITHRIDATE_F_HUNTS_MIN_EVERY_S` | 300 | shortest hunt schedule |
| `MITHRIDATE_F_HUNTS_MAX_HUNTS`, `..._MAX_SAVED` | 100, 200 | scheduled hunts and saved searches allowed |

**Rule library, exports, algebra, intel import**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_LIBRARY_MAX_YAML_BYTES` | 65536 | longest rule text |
| `MITHRIDATE_F_LIBRARY_MAX_IMPORT_RULES` | 25 | rules in one Sigma import |
| `MITHRIDATE_F_LIBRARY_MAX_QUEUE` | 50 | proposals waiting for the gate |
| `MITHRIDATE_F_LIBRARY_GATE_TIMEOUT_MS` | 240000 | time limit of one gate run |
| `MITHRIDATE_F_LIBRARY_PREVIEW_TTL_SECONDS` | 3600 | life of an exception preview |
| `MITHRIDATE_F_LIBRARY_GIT_ROOTS` | none | folders detections as code may write to |
| `MITHRIDATE_F_EXPORTS_EXPORT_TIMEOUT_MS`, `..._PARITY_TIMEOUT_MS` | 60000, 180000 | time limits of an export and of its parity check |
| `MITHRIDATE_F_EXPORTS_PARITY_MAX_EVENTS` | 20000 | events a parity check reads |
| `MITHRIDATE_F_ALGEBRA_TIMEOUT_MS`, `..._FINGERPRINT_TTL_MS` | 120000, 30000 | algebra time limit and cache life |
| `MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS` | none | public keys whose certificates an intel import accepts |
| `MITHRIDATE_F_INTELIMPORT_RUN_TIMEOUT_MS` | 300000 | time limit of one intel run |

**Data onboarding**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_ONBOARDING_MAX_UPLOAD_BYTES` | 104857600 | largest import (100 MiB) |
| `MITHRIDATE_F_ONBOARDING_MAX_EVENTS` | 250000 | most events in one import |
| `MITHRIDATE_F_ONBOARDING_CHUNK_MAX_BYTES` | 8388608 | largest raw upload chunk (8 MiB) |
| `MITHRIDATE_F_ONBOARDING_MAX_LINE_BYTES` | 262144 | longest line |
| `MITHRIDATE_F_ONBOARDING_EVTX_TIMEOUT_MS` | 300000 | time limit of the EVTX parser |
| `MITHRIDATE_F_ONBOARDING_OPEN_UPLOADS_PER_PERSON` | 3 | imports one person may have open |

**Guarded automation (playbooks)**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_F_PLAYBOOKS_EDR_URL` | none | address of the EDR a containment step calls; the demo points it at the labelled Mock EDR |
| `MITHRIDATE_F_PLAYBOOKS_APPROVAL_TTL_S` | 900 (30 to 86400) | how long the two approvals for a run stay valid |
| `MITHRIDATE_F_PLAYBOOKS_EDR_TIMEOUT_MS` | 5000 (200 to 60000) | time limit of one EDR call |

**Model proposer (engine)**

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_PROPOSER` | unset | `off`, `anthropic` or `ollama`; unset picks a provider from `ANTHROPIC_API_KEY` or `OLLAMA_HOST`, and `off` forces none |
| `MITHRIDATE_ANTHROPIC_MODEL` | `claude-opus-5-5` | model id when the Anthropic proposer is on |

**MCP server** (read by `mcp/`, not by the service; see `mcp/README.md`)

| Variable | Default | Meaning |
|---|---|---|
| `MITHRIDATE_URL` | `http://127.0.0.1:8797` | the service the MCP server calls; set it to the address you started (8787 for `npm start`, 8931 for the demo) |
| `MITHRIDATE_MCP_KEY_FILE` | none, required | 0600 file you own holding one analyst key |
| `MITHRIDATE_MCP_UV` | `uv` | the `uv` command used for exports |
| `MITHRIDATE_MCP_KEY`, `MITHRIDATE_KEY`, `MITHRIDATE_API_KEY` | none | read only to refuse: startup stops if any is set |

## Webhook
Generic JSON `{id, kind, ts, data}`. Kinds: `rule.created`, `rule.promoted`, `rule.paused`, `rule.resumed`, `rule.pinned`, `rule.unpinned`, `rule.rolled_back`, `rule.retired`, `rule.restored`, `rule.hit` (canary and enforce only, one digest per rule and ring per ingest request), `approval.issued`, `injection.found`, `analysis.held`, `ingest.repaired`, `events.deferred`, `response.reported`, `response.failed`, `integrity.mismatch`, `integrity.restored`, `ledger.checkpoint`, `events.requeued`, `events.backlog`, `storage.warning`, `storage.full`. Headers: `X-Mithridate-Timestamp`, `X-Mithridate-Delivery`, and `X-Mithridate-Signature: v1=<hex>` where hex is HMAC-SHA256 of `<timestamp>.<raw body>` with your secret.

Notifications are written to an outbox in the same transaction as the change they report, so they survive a restart. Nothing is dropped. Three lanes: alerts and the notices the controls rely on (`rule.hit`, rule state changes, approvals, integrity, checkpoints, storage) go first and are retried until the receiver takes them; informational kinds anyone can trigger from telemetry (`injection.found`, `analysis.held`, `ingest.repaired`, `events.deferred`, `events.requeued`) go last and are coalesced into one pending digest per kind (counts add up, samples are capped, `coalesced` says how many), and rule hits coalesce per rule and ring while undelivered. Repeatable service notices (`storage.full`, `storage.warning`, `response.failed`, `integrity.mismatch` per rule, `events.backlog`) also coalesce into one pending digest per key with `count`, up to 20 `samples` and the `last` occurrence; while storage is full, at most one `storage.full` is written a minute, with the number of refused ingests. Above `MITHRIDATE_WEBHOOK_MAX_PENDING` the backlog is an alarm in the log and in `/v1/status` (`over_bound`). Delivery: two at a time, retried with jittered exponential backoff only on 5xx, 408, 429, timeouts and network errors (never on other 4xx); non-alert kinds stop after five attempts and are marked failed; a receiver that keeps failing pauses deliveries for a minute. Redirects are not followed.

A receiver should: compute the HMAC over the raw body and compare in constant time; reject timestamps more than five minutes from its clock; and drop repeated delivery ids (a retry carries the same id; a digest that grew after a failed attempt gets a new id).

## Platform mode: several tenants in one process
Off unless `MITHRIDATE_TENANTS_DIR` is set. Without it nothing changes. With it, `serve` runs a front server that gives each tenant its own complete service (own database, signing key, ledger and workers) and picks the tenant from the credential. `MITHRIDATE_TENANTS_MAX` (default 20) caps the tenants; each one runs its own engine and workers, so see the memory note in `server/src/platform/README.md`.

```
export MITHRIDATE_TENANTS_DIR=/var/lib/mithridate/platform
npm run --silent platform -- keys create --label operator     # a platform admin key, shown once
npm start                                                       # serves the platform plane and every tenant
curl -X POST -H "authorization: Bearer $PLATFORM_KEY" -H 'content-type: application/json' -d '{"id":"acme","name":"Acme"}' http://localhost:8787/v1/platform/tenants
curl -X POST -H "authorization: Bearer $PLATFORM_KEY" -H 'content-type: application/json' -d '{"person":"first.admin@acme.example"}' http://localhost:8787/v1/platform/tenants/acme/people/invite
```

- The platform plane (`/v1/platform/*`) takes a platform admin key only. The platform operator is trusted to bootstrap a tenant, and only that. It lists, creates, suspends and resumes tenants at any time. While a tenant has no person yet it can make sensor, viewer and analyst keys (a viewer or analyst key reads or changes what that role does in the tenant) and issue the first admin's invite, and it receives that invite ticket, which it must hand to the first admin. Once the tenant has a person, the plane refuses keys and invites (409 `bootstrap_over`); the tenant's own admins make keys, and the host operator can use `platform tenant-key <id> --role admin --label <name>` on the host. A platform key sent to a tenant route is refused. Every key the plane makes is recorded in the tenant's own ledger with the platform actor named, and every platform action is in a signed platform ledger in `platform.db`.
- A bearer key or a session picks its tenant by itself. Sign-in, invite redemption and a per-tenant `/healthz` name the tenant with the `X-Mithridate-Tenant` header; the console asks for it on its sign-in page.
- A suspended tenant's keys and sessions answer `403 tenant_suspended`, and its service is stopped until resume.
- Back up `platform.db`, `platform/keys/` and each `tenants/<id>/` (with its `keys/`) together.

## Security notes
Event fields are untrusted data: schema-validated, size-capped, stored with parameterised SQL, scanned for injection, never concatenated into anything, and never evaluated on the request thread. Sender labels and ids are discarded. Bodies with unknown keys are rejected. Errors carry a request id and no stack; public endpoints carry no paths. Keys go in the `Authorization` header, never the URL. The container runs as uid 10001 with a read-only root filesystem, no capabilities, separate state and key volumes, and a readiness healthcheck. With the default three worker threads the service used about 410 to 470 MB on this Mac with the full corpus and ruleset, under the 1 GB compose limit. Not held: SOC 2, ISO 27001, SSO/SAML, KMS or HSM key custody. Person identity is what the operator registers with `--person`; without SSO, one human registered under two identities still defeats the two-person rule.
