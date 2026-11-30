# The demo: the service and its operator console, in one command

```sh
deploy/demo/run.sh            # demo mode: pick a person to work as them
deploy/demo/run.sh --passkeys # real sign-in: one invite link per person, a passkey each
```

Then open **http://localhost:8931/** (not 127.0.0.1: WebAuthn refuses an IP address as the relying-party id). Ctrl-C stops everything.

## The identity model

People sign in; machines keep API keys. The service serves the console on its own origin (`MITHRIDATE_CONSOLE_DIR`), because cookies, CSRF and WebAuthn need one. The browser holds an HttpOnly, SameSite=Strict session cookie it cannot read, plus a CSRF token in memory; no key ever reaches the page, and the old loopback key-swapping proxy (`/console/call`, `/console/people`, the `/v1` proxy, `console/.env.local`) is gone. The demo no longer writes `console/.env.local` at all, with or without `--no-console`.

An approval needs a **fresh passkey confirmation** (step-up), bound to the rule's id and sha256 and good for two minutes, once. The service refuses an approval, an enforce or a restore without it, and refuses an API key outright once any person exists (or `MITHRIDATE_F_IDENTITY_REQUIRE_SESSIONS=1`). The two-person rule compares the people, so two sessions of one person are one person.

### Demo mode (the default): why

The pitch has to work on one laptop, in one browser, in front of people. A platform authenticator (Touch ID, iCloud Keychain) belongs to one human: three seeded "people" would be three passkeys behind one fingerprint, the chooser would pick between them on stage, and a sync prompt can appear at any moment. So the demo keeps the named-person switch, but as an explicit, loud mode, not as a loophole:

- Off by default. `deploy/demo` turns it on with `MITHRIDATE_F_IDENTITY_DEMO=1`; nothing else does.
- The service refuses to start the identity feature in demo mode unless it listens on loopback and `NODE_ENV` is not `production`; production mode answers `POST /v1/auth/demo` with 403 `demo_off`.
- Every page shows "Demo mode: pick a person to work as them", and so does the sign-in page.
- Switching is a real session for a seeded person (`identity_people.demo = 1`), ledgered as `identity.demo_switch`. The approval still goes through the service's two-person rule, and still needs a step-up: in demo mode the confirmation is the hold-to-confirm plus a service-bound token (no browser prompt), recorded with `method: demo`.
- `--passkeys` runs the real thing (the same service, demo off): the script prints `http://localhost:8931/#/invite?ticket=...` for each person (the ticket is in the fragment, so no log holds it), each registers a passkey, and sign-in is usernameless. `console/test/e2e.ts` drives exactly this with Chrome's virtual authenticator.

## What it does, in order

1. Creates a scratch directory (mode 0700) under the system temp dir: the database, the signing key, the ledger head, logs, invites.
2. Creates **machine** keys with the service's own `keys create`: two sensors (`demo-sensor`, `demo-sensor-branch`, each registered for the canary host `win-dc-877`), plus a reader and an analyst key the script itself uses to read events and hand in the incident. No key is printed. People have none.
3. Starts the real service on 127.0.0.1:8931 with the walkthrough overrides (`MITHRIDATE_SHADOW_MIN_EVENTS=0`, `MITHRIDATE_CANARY_DWELL_S=0`, `MITHRIDATE_CANARY_MIN_EVENTS=0`, `MITHRIDATE_CANARY_HOSTS=win-dc-877`: shortened for a demo that lasts minutes; a deployment keeps the defaults), the relying party (`MITHRIDATE_RP_ID=localhost`, `MITHRIDATE_RP_ORIGIN=http://localhost:8931`) and four people: `viewer@`, `alice@` (analyst), `bob@` and `carol@` (approvers) `soc.example`.
4. Builds the console and has the service serve it (`--dev` runs the Vite dev server on 5231 as a plain /v1 proxy and adds its origin to `MITHRIDATE_F_IDENTITY_EXTRA_ORIGINS`; open it at http://localhost:5231).
5. Replays 400 benign events, then `data/corpus/attacks/T1197__bitsadmin.jsonl`, through the real sensor CLI. SigmaHQ catches 3 of the 9 attack events; the other 6 are handed in as an incident by the script's analyst key.
6. Once the response finishes, 600 more benign events come from the second sensor, so the new shadow rules are measured outside the seed incident.

**Intel import trusts the engine's lab key (demo only).** The script reads the public key in `engine/keys/public.json` and gives it to the service twice: `MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS` (the feature's list) and a `trusted-keys.json` in the scratch directory named by `MITHRIDATE_TRUSTED_KEYS_FILE` (the core verifies every certificate with its own key ring, so it must trust the key too). With that, the walkthrough can import a CISA-bred rule: `#/intel`, open a run, "Import to shadow" (or `POST /v1/intel/import {"run":"aa23-144a","rule_id":"<id>"}`). The rule enters shadow only, with its provenance in the ledger. A deployment trusts a key only when an admin adds it; nothing here changes that.

Then, in the console: open the rule, move it to canary as alice; switch to (or sign in as) bob, open Approvals, hold to approve. Bob confirms (a passkey prompt, or the demo's confirmation) and the rule is in enforce. As alice the control is disabled and says why; a direct call as her is refused 403 by the service. Ledger: verify the whole chain.

**Replay an attack** (Response view) is the service route `POST /v1/demo/replay` (analyst, only in demo mode, one at a time, ledgered as `identity.demo_replay`): it runs the real sensor CLI with the sensor key file the demo wrote to the scratch directory, then hands in what no rule caught under the *caller's* authority. The key never reaches the browser. `--no-replay-control` leaves it off.

**A Mock EDR runs beside the service.** The script starts `server/tools/mock-edr/mock-edr.mjs` on a free port, gives its address to the service as `MITHRIDATE_F_PLAYBOOKS_EDR_URL`, and stops it on exit; it protects nothing and only records the isolate and release calls a playbook sends. After the service is up it runs `seed`, which adds the playbook "Contain a host (Mock EDR)" if it is missing. Start it from an alert as alice, then bob and carol each confirm and approve, and the service reads the host back from the Mock EDR.

**The witness is its own process.** Before the service starts, the script creates a witness (its own key directory under the scratch directory, mode 0700, never opened by the service), starts `cli.ts witness serve` for it on loopback, and gives the service only its address and its public verifier key (`MITHRIDATE_F_TRANSPARENCY_WITNESS_URL`, `_WITNESS_KEY`). The Log checkpoints page then shows checkpoints "cosigned by the witness". `--no-witness` starts none; the console then says "no witness: truncation is not detected". `--witness-port <n>` picks the port (default: the operating system chooses).

People are managed by a signed-in admin with a passkey confirmation (the demo seeds `dana@soc.example` as the admin); an admin API key cannot add or recover people once anyone exists.

Options: `--passkeys`, `--no-witness`, `--witness-port`, `--attack <file>`, `--benign <n>`, `--shadow <n>`, `--delay <s>`, `--report-delay <s>`, `--port`, `--console-port`, `--dev`, `--no-console`, `--no-replay`, `--no-shadow-traffic`, `--no-replay-control`, `--keep`, `--exit-after-replay`.

The sensor keys are in 0600 files in the scratch directory and are passed with `--key-file`, never on a command line. Only the scratch directory is removed on stop.

## The public sandbox variant

`demo.mjs --sandbox --host 0.0.0.0 --origin https://<public address>` runs the same demo for `deploy/space` (see `deploy/space/README.md`): production mode, a public bind, the sandbox guardrails. Without `--sandbox` the demo is on loopback in development, and `--host` and `--origin` are refused. `--prebuilt-console` skips the console build when `console/dist` exists.

## The sandbox shift: a company mid-shift (`deploy/demo/shift.mjs`)

`--sandbox` (or `--shift` on a laptop) does not replay one attack. It plays a shift of a fictional organisation, Example Corp (`corp.example`; the people are the `soc.example` team), so that every console page has varied data when someone opens it. `--classic` keeps the single-attack walkthrough described above. The setup takes about 35 seconds on a laptop and runs nothing outside the product's own doors:

- **Telemetry** is the repository's recorded corpora, replayed by the real sensor CLI through six collectors (`demo-sensor`, `demo-sensor-branch`, `sensor-finance-floor`, `sensor-people-and-sales`, `sensor-datacenter`, `sensor-engineering`), each for its own site's hosts. About 1,200 events of `data/corpus/benign.train.jsonl` (every n-th line, so all four corpus hosts appear) and 34 replays of recordings from `data/corpus/attacks/`: 15 techniques across execution, persistence, privilege escalation, defense evasion, credential access, impact and ingress tool transfer, on about 30 hosts, with normal traffic around them.
- **People** act through real sessions (demo mode switch) and the same HTTP calls the console makes, including the service's own demo step-up for approvals: dana sets host criticality; alice hands in four incidents, moves their bred rules to canary, triages alerts, opens cases, hunts, saves searches and starts retrohunts; bob and carol issue approvals and move rules to enforce (one rule is approved by bob and enforced by carol, one the other way round; the person who put a rule in canary never approves it), set severity overrides, activate a correlation rule (alice puts it in shadow, bob approves, carol activates) and triage hunt findings.
- **Left for a judge**: four canary rules wait for an approver (Approvals), most alerts stay new, one correlation rule stays in shadow and one in draft, and six rules stay in shadow.
- **Nothing is invented.** No row is written to the database. Alerts exist because rules (bred, then enforced), hunts and a correlation rule fired on replayed events.

What is changed in a recording, and only this (everything else, every command line and user, is as recorded):

1. `Computer` is replaced by a fictional host of `corp.example`. The mapping is a table in `shift.mjs` (`ATTACKS`, `BENIGN_HOSTS`), applied the same way on every run. A recording with two lab hosts (two joined runs) gets two fictional hosts, in order of first appearance. Benign events keep their corpus host's grouping: each corpus host's events, in blocks of 150, go to two hosts of one department.
2. `UtcTime` is moved into the last six hours. Each recording keeps its recorded gaps (a block shift to its own start time); a part that spans more than 25 minutes in the recording (two lab runs days apart) is compressed to 25 minutes. Benign events are spread evenly over the shift in file order. The service stamps `received_at`, alert and ledger times with the real clock, so alerts, approvals and audit entries are all from the last minutes; only the event times of the telemetry cover the shift.

Host mapping (recording to hosts): `T1197__bitsadmin` SRV-DC-01; `T1218.010__regsvr32-scrobj` MKT-LT-011, MKT-LT-012; `T1548.002__uac-bypass-fodhelper-eventvwr` HR-LT-022; `T1053.005__schtasks-create` ENG-WS-031; `T1059.001__encoded-hidden-powershell` FIN-WS-014; `T1003.001__lsass-dump` SRV-DB-02, SRV-DB-03; `T1562.001__defender-disable-atomics` FIN-WS-009, SRV-APP-03; `T1218.005__mshta` SALES-LT-040, SALES-LT-041; `T1218.011__rundll32-mshtml-and-dll` ENG-WS-044, -045, -046; `T1047__wmic-atomics` SRV-APP-01; `T1490__shadow-copy-delete` SRV-FILE-01; `T1105__certutil-urlcache` FIN-WS-021, SRV-WEB-01; `T1070.001__wevtutil-clear` SRV-DB-02; `T1140__certutil-decode` FIN-WS-021; `T1036.003__renamed-system-binary` HR-LT-030. The second wave (after the first rules are live) replays `T1197`, `T1548.002`, `T1218.010` and `T1053.005` recordings on further hosts so the enforced rules produce alerts on several machines.

Host criticality (set by dana, so urgency differs from severity): `srv-dc-*` and `srv-db-*` level 4, `srv-file-*`, `srv-app-*`, `srv-web-*`, `fin-ws-*`, `hr-lt-*`, `acc-ws-*` level 3, `sales-lt-*` and `mkt-lt-*` level 1, other hosts the default 2. The canary group is `srv-dc-01`, `mkt-lt-011` and `hr-lt-022`. Walkthrough overrides on top of the existing ones: `MITHRIDATE_F_CORRELATION_MIN_SHADOW_SECONDS=0` (so the correlation rule can go active within the setup; a deployment keeps the hour).

The product has no setting for an organisation name, so "Example Corp" appears in these docs and in the host names only.
