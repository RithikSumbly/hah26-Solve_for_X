<p align="center">
  <img src="docs/assets/hero.jpg" width="100%" alt="The opening of the Mithridate site, in warm plum plasma among pearl cells of normal activity, a gold antibody has just bound a cold cyan foreign body at its right arm tip and a ripple travels out. The line reads: Detections bred from the attacks your rules missed. Below it: {{manifest.rules}} SigmaHQ rules. None fires on this variant of a real attack. Mithridate bred one that does, with proof.">
</p>

<p align="center">
When an attack gets past your rules, Mithridate breeds a Sigma rule from it, tests the rule against normal activity and variants of the attack, and keeps it only if it passes, with a signed certificate of the test.
</p>

<p align="center">
Live demo: <a href="https://mithridate.vercel.app">mithridate.vercel.app</a> · <a href="#try-it-in-five-minutes">Run it locally</a> · <a href="#solution-and-architecture">Architecture</a> · <a href="#ai-and-data-component">AI and data</a> · <a href="#proof">Proof</a>
</p>

<!-- README.md is generated: edit docs/README.template.md, then run node docs/fill_numbers.mjs. -->

## In 60 seconds

When an attack gets past a security team's rules, someone writes a new rule by hand, tests it on whatever logs they have, and hopes a one-character change will not walk past it. The rules that exist cover little and break easily. SIEMs cover about 21% of MITRE ATT&CK techniques, although the data they already collect could support over 90% ([CardinalOps, 2025](https://www.helpnetsecurity.com/2025/06/09/siem-detection-coverage/), a vendor report). In a study of widespread SIEM rules, attackers could easily evade almost half of them ([Uetz et al., USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/uetz)).

Mithridate answers each miss the way an immune system answers an infection. It takes the attack that got through, finds what makes it foreign, breeds candidate Sigma rules (Sigma is the open, vendor-neutral text format detection teams share rules in), and destroys every candidate that fires on normal activity. It doses the survivors with variants of the attack that Windows runs the same way, keeps the winner, measures it on activity it never saw, signs a certificate, and releases it in shadow, where it records what it would catch with alerting off. Enforcing it takes a person.

In practice an analyst, an EDR alert or an incident report names the events (a CISA advisory can start the loop too: its techniques become simulated events, bred rules and verdicts, see [Intel pipeline](#intel-pipeline)); Mithridate writes the rule that would have caught them and proves it. The service can also open a response on its own novelty score, which flags {{innate.v3_missed_1}} of the {{innate.missed_total}} attack events SigmaHQ misses, at a 1% benign alert rate, and rules bred from one recording catch {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique.

Normal activity, in this build, is a public baseline: {{manifest.benign_train}} Sysmon process events from {{manifest.train_hosts}} donated lab machines, with {{manifest.benign_holdout}} more from {{manifest.holdout_hosts}} other machines held back for measurement. The service reads its baseline files (`benign.train.jsonl` and `benign.holdout.jsonl`) from the directory named by `MITHRIDATE_CORPUS_DIR` (default `data/corpus`), so a team can point it at its own Sysmon history.

The proof is something you can do yourself. Open the demo, scroll to "Now try to get past it" and rewrite the attack's command line. Your variant is tested as you type. If it slips through, press Dose it: the engine names the trick you used, breeds against that whole class of variant on every event of the incident in front of you, and a new rule that passes the gate joins memory with a certificate signed in your browser, by a key the page makes for your visit; the project's release certificates are checked against the release key pinned in the page. A line that is no longer the same attack teaches nothing and is refused.

The finished service goes past the rule laboratory. It has an alert queue, cases, search and hunts, entity pages, sensor and rule health, a rule library, correlation rules, data onboarding and passkey sign-in, all built and committed; [The operator console](#the-operator-console) lists them one by one.

The name comes from Mithridates VI of Pontus, who is said to have taken small doses of poison every day until no poison could kill him.

## Problem and track

**The problem.** When an attack gets past a security team's rules, someone writes the next rule by hand, tests it on whatever logs they have, and hopes a one-character change will not walk past it. The people who struggle are SOC and detection teams, and the managed providers that run detections for others. The figures are in [In 60 seconds](#in-60-seconds).

**The track: Future of Work / Productivity**, which the guide describes as internal tools, workflow automation and collaboration technology. Writing, testing and measuring a detection rule is skilled, repetitive work. Machines do the slow part: they breed the rule, dose it with variants of the attack, and measure it on normal activity it never saw. People keep the decisions: an analyst hands in the incident, and nothing reaches enforce without two different people.

## Solution and architecture

Mithridate is one TypeScript engine, run two ways, plus a service, a console, an MCP server ([mcp/](mcp/README.md)), a transparency package with a separate witness process ([transparency/](transparency/README.md)), an intel pipeline, a rule algebra and a features seam in the service around it. An incident goes in. The engine breeds candidate Sigma rules from what makes it foreign, destroys every candidate that fires on normal activity, doses the survivors with variants of the attack, measures the winner on events it never saw, and signs a certificate. The rule is released in shadow, where it records what it would catch with alerting off. Moving it on is a person's decision: a rule reaches canary through one person and enforce through a second.

The diagrams below show the loop and the pieces. The stations in [How it decides](#how-it-decides) are the loop; [One engine, two runtimes](#one-engine-two-runtimes) is the architecture.

### The operator console

<p align="center">
  <img src="docs/assets/console-response.jpg" width="100%" alt="The console's Response view: the statement 'One incident. Six behaviours, one rule each.', nine stations from Detected to Ring, and the first behaviour open: the cyan cmd.exe command line, a grid of candidates, and a gold Y reading 'Bound. In shadow.' with the rule's two conditions and 0 of 6,313 benign holdout events fired.">
</p>

`console/` is the operator's view of the real service, in the same world as the site: plasma, pearl for normal activity, cyan only for the attack, gold only for a defence. The service serves it on its own origin. Its main stage is the response, and around it sit the pages a security team works in every day.

- **Response** is the main stage, streamed live over the service's event stream. A statement in the engine's own terms, nine stations from detected to ring, and one row per behaviour the engine bred: the specimen's command line, candidates budding and dissolving, the gold Y on bind with the rule's conditions and the gate's line. The sensor feed sits on the right, with totals per disposition.
- **Rings** draws the rule on three rings, with the canary group, the shadow evidence recorded in the signed promotion, and each person in its history. Enforce takes a hold-to-approve by a second person, by pointer, Enter or Space, or a screen reader's single activate. Approval needs a fresh passkey confirmation first.
- **Ledger** shows the chain as linked hash chips, verifies it on request, and opens any entry's JSON. **Integrity** shows held rules, quarantined events and findings.

Each certificate opens as a lab report (specimen, dose per mutation family, survival, signature, rule text) with the service's own verify result. The API reference is served beside it, over `/v1/openapi.json`.

What a person can do in the console, one line each. Every item is built and committed; each has its own tests in `server/` or `console/`.

- **Identity.** Sign in with a passkey, see and end your sessions, and (as an admin) invite, recover and remove people with a passkey confirmation. A recovery sends the webhook identity.recovery_issued (the ticket is not in it) and shows the person a one-time notice at their next sign-in. Demo mode switches between seeded people instead, with a banner on every page.
- **Alerts.** Work a queue of deduplicated alerts: set a status, assign it to a person, act on many at once, and suppress with an approver and a preview.
- **Cases.** Open a case from an alert, a response, a hunt finding or events; keep tasks and comments; hand off to a person who accepts; close with an outcome, lessons and a rule to improve.
- **Search and hunts.** Search stored events with filters and counts, save searches, and schedule Sigma hunts whose findings can become incidents.
- **Entities.** Open a host or user: timeline, process tree, rare processes and a risk score whose factors add up to the score.
- **Rule library.** Propose, version, review, tag and group rules. Every version goes through the real gate; rejected versions stay with their reasons. Add exceptions with a preview, import Sigma rules, and export detections as code to a separate git repository.
- **Health.** See each sensor's state and each rule's evaluation counts and gaps, and re-run a gap.
- **Correlation.** Author Sigma correlation rules (event count, value count, temporal, ordered temporal) that must pass a history test and a shadow dwell, with two different approvers.
- **Data onboarding.** Import EVTX and JSONL files, review the field mapping with unmapped fields and rejects, mark a baseline with two people, and turn STIX 2.1 or MISP into an intel run.
- **Intel.** List intel runs, start one for an advisory, and import a proven rule into shadow.
- **Exports.** Export one rule to six SIEM targets with its parity result; rules whose certificate fails are refused.
- **Transparency.** Open the log, and use "Verify proof" on any rule to check its inclusion in the browser.
- **Algebra.** Open "Overlap" on a rule to see whether it is covered by, new against or undecided against the SigmaHQ rules, with a witness event.
- **Reports.** Pick a period of up to 366 days and read response and alert KPIs, with not-yet-enforced incidents counted apart; save an immutable report with its sha256, and download one CSV per table or a printable page.
- **Playbooks.** Run a playbook of enrich, notify, contain and release steps against a Mock EDR, with two approvers, a read-back after every step, cancel and an admin kill switch; see Guarded automation below.
- **Audit and coverage.** Filter the ledger, review searches that were run, and see coverage by ATT&CK technique and each rule's last hit.

**How an alert is ranked.** Severity is the rule's own Sigma level (informational counts as low, and a rule with no level counts as medium). An approver can override it per rule; the override is kept outside the rule text, so the certificate stays valid. Urgency is severity moved one band up on a critical asset and one band down on a minor one. Evidence is its own column: it is the certificate-based confidence, and it caps urgency at medium when a rule's certificate fails. The priority score is a sum of terms. SLA timers follow urgency, and reports count open high alerts by urgency. `GET /v1/alerts/model` documents the table and says the weights are this product's own choice.

<p align="center">
  <img src="docs/assets/console-rings.jpg" width="100%" alt="The console's Rings view acting as bob: a rule bound at the centre of the enforce ring, 'In enforce. Approved by bob@soc.example, presented by alice@soc.example.', the shadow evidence recorded at promotion, and a history of carol's promotion to canary and alice's promotion to enforce with bob's approval.">
</p>

The page never holds a key. People sign in with a passkey on `localhost`. The browser gets an HttpOnly, SameSite=Strict session cookie that page scripts cannot read, plus a CSRF token held in memory, and the service sends a strict content security policy. An approval needs a fresh passkey confirmation bound to the rule's id and sha256, good for two minutes and for one use. Machines keep API keys; people have none once any person exists. The two-person rule is the service's, so the console cannot get around it.

Demo mode (`MITHRIDATE_F_IDENTITY_DEMO=1`) lets you pick a seeded person and work as them. Each person has a real session, the service enforces the two-person rule between them, and a banner on every page says it is demo mode. Outside the public sandbox the service allows demo mode when it listens on loopback and `NODE_ENV` is not `production`. `deploy/demo/run.sh --passkeys` runs the real sign-in instead. Details are in [deploy/demo/README.md](deploy/demo/README.md).

### How it decides

<p align="center">
  <img src="docs/assets/loop.svg" width="100%" alt="The immune loop: a gold dose travels a vessel through nine stations, detect, antigen, breed, self, doses, winner, certificate, rings and memory.">
</p>

The loop has nine stations. Detect: an event that no existing rule catches. Antigen: the fields and values that make it foreign, ranked by novelty against normal activity. Breed: candidate rules built from those values. Self: every candidate that fires on a benign training event is destroyed. Doses: the survivors are tested on variants of the attack. Winner: the best survivor is measured on held-out events it never saw. Certificate: the measurements are signed. Rings: shadow, then canary, then enforce. Memory: released rules watch every new event, and the engine can start the next incident of the same technique from them.

The command line and the browser take the events they are given as the incident and breed for each one that no existing rule catches. The events are grouped by program and shared behaviour, most novel first, and every group is bred, up to eight per incident, so a benign decoy sent beside the payload cannot take the response from it: the payload gets the rule it gets alone. The service opens a response by itself when the novelty score flags an event that no rule catches, and an analyst can report any other events as an incident. The loop ends in one of three verdicts: known (SigmaHQ already catches the incident, so nothing is deployed), reject, or shadow. Only a rule released to shadow gets a signed certificate; a rejected or known response keeps its measurements with the reason it was not signed.

A rule reaches shadow only if it passes all {{gate.checks}} checks set in [engine/gate.config.json](engine/gate.config.json). It must catch every seed event; catch at least {{gate.mutant_recall}} of at least {{gate.min_mutants}} fresh variants, with every mutation family reported; fire on none of the held-out benign events, of which there must be at least {{gate.holdout_min}}; catch something SigmaHQ does not; and add no more than {{gate.runtime_share}} to the ruleset's running time.

Six rules hold the core together.

A rule describes behaviour, never one run. An atom policy of {{policy.entries}} entries, each with its reason, is applied before selection: strings of the test harness (Atomic Red Team folders and names, technique ids, test words), values of one run (URLs, hosts, user and temporary paths, GUIDs, payload text, the sample's user and host) and launcher parents (shells, Explorer, WMI and service hosts) never become conditions, and generic syntax such as `REG_DWORD` or `-NoProfile` may join a rule but never anchor it. Every rule needs a clause of general command-line behaviour; a program name or a parent process alone never counts. The policy table, with the atoms it removed from this benchmark's seeds, is in [engine/out/bench.md](engine/out/bench.md).

The model proposes; code decides. Mithridate needs no language model: candidates come from an immune proposer written in code. A model can join as a second proposer (Anthropic or Ollama, set by environment variable), and every value it proposes must already appear in the incident, or the proposal is rejected and logged. Selection, every metric, the gate and the signature are deterministic code. Every number in this README was produced with the model proposer off.

Nothing is supported silently. The Sigma evaluator throws on any modifier or condition it does not implement, and it matches in linear time, so no command line can make it backtrack. Its regular expressions follow Python's `re`, the semantics pySigma uses, not JavaScript's. Its matches are checked against pySigma's SQLite backend on the real corpus: {{parity.rules_identical}} of {{parity.rules_compared}} SigmaHQ rules match exactly the same events. pySigma refuses one rule that names a field process-creation events do not carry; Mithridate flags it, and the harness reports the difference.

The holdout stays held out. The baseline and the novelty threshold are fitted on benign training events only. Breeding uses variants from one seed set with one mutation family held back. The certificate reports fresh variants from a second seed set across all {{fam.count}} families, the held-back family on its own line, and false positives on {{manifest.holdout_hosts}} benign hosts the rule never saw. Choices that needed attack data were made on half of the ATT&CK techniques and reported on the other half.

Every number is printed as measured. A zero is printed with its rule-of-three bound, 3/n at 95% confidence. Recall is shown for every family. Ties with SigmaHQ are reported as ties.

Engine follow-ups. A field-comparison gene lets a rule compare two fields, so a renamed system binary (Image against OriginalFileName) now gets a rule: T1036.003__renamed-system-binary, with a verdict of known. Certificates gain a scope section and recall per family. Bred rules carry ATT&CK tags. Each certificate and ADS document now states a Summiting the Pyramid robustness level and a base-rate projection. For all 65 rules bred in the benchmark run (the headline false-positive figures use 26 of them: the rules from each attack file's most novel antigen group, which every per-file comparison uses), the level is 2 at the lower end (2 rules score 1, limited by Image) and up to 3 where the published documents disagree (CommandLine, OriginalFileName and IntegrityLevel are scored as the interval 2 to 3). The 95 SigmaHQ rules that fire on the same files score 26 at level 1 and 69 at level 2. With 0 of 6,313 held-out hits, a rule would raise at most 4.75, 47.5 and 475 false alerts a day at 10,000, 100,000 and 1,000,000 events a day. That is an upper bound computed from lab data.

Containment is never automatic. A rule may recommend an action with its blast radius, measured on benign history. A person decides.

<details>
<summary>The {{fam.count}} mutation families, and why each variant still does the same thing</summary>

| Family | Why Windows runs the same thing |
|---|---|
| case | Windows resolves paths case-insensitively and these programs parse their switches case-insensitively. |
| caret | cmd.exe removes a caret that escapes an ordinary character outside double quotes while it parses the /c command. |
| psparam | powershell.exe accepts any prefix of a switch down to its shortest unambiguous form, and several dash characters as the switch character. |
| whitespace | CommandLineToArgvW and cmd.exe treat a run of blanks between arguments as one separator. |
| pathalias | The alias resolves to the same file on disk, so the same binary runs with the same arguments. |
| rename | A copied binary keeps its code and its version resource, so OriginalFileName is unchanged. |
| argorder | Named switches mean the same thing in any order. |
| encode | `-EncodedCommand` runs the Base64 of the script's UTF-16LE text, which is the same script as `-Command`. |
| backtick | PowerShell drops a backtick that precedes an ordinary character in a bareword. |
| quote | Programs that read their arguments with the C runtime or CommandLineToArgvW remove unescaped double quotes inside an argument, so `/tr"ansfer"` reaches bitsadmin as `/transfer`. Applied to the programs W. Beukema measured accepting it in 2021. |
| parent | CreateProcess runs the same image with the same command line whoever calls it, and the attacker picks the launcher. Applied when the recorded parent is itself a launcher. |

A family that cannot be applied to an event without changing what it does is skipped, with the reason recorded.

</details>

#### One engine, two runtimes

<p align="center">
  <img src="docs/assets/architecture.svg" width="100%" alt="Architecture: telemetry flows into two runtimes, the browser and the service, around one shared engine; the data sits below, with the parity harness on one side and the ledger on the other.">
</p>

The browser demo and the service run the same TypeScript engine (`engine/src`), so a judge reads one implementation, and the operator console reads the service through its public API. In the browser it runs in a Web Worker and certificates are checked in the page. In the service it runs in worker threads behind Fastify and SQLite, with role keys, passkey sign-in, a live event stream, and Sigma and ADS exports. Responses and certification run in sandboxed worker processes with an empty environment and Node permissions, and no access to the key files; a proposed rule is certified in those workers with a certificate-only key. Server features are discovered at boot with a guarded context and ledgered migrations, and a source scan over `.ts`, `.mjs`, `.cjs` and `.js` refuses computed loads. Below both sit the data, a parity harness that checks every match against pySigma, and a hash-chained ledger. The engine also runs as a command line; the benchmark below was produced that way.

### SIEM exports

A rule, bred or from SigmaHQ, can be exported to Splunk SPL, Microsoft Defender XDR KQL, Microsoft Sentinel ASIM KQL, and Elastic Lucene, ES|QL and EQL, through the real pySigma backends. The exporter is [harness/export](harness/export/README.md), a command line (`uv run export.py export RULES --targets splunk_spl,kql_xdr`). A rule a backend cannot express comes back as `not_expressible` with the backend's own error, and is never dropped.

Each exported query is checked offline. A parser written for each language reads the query back, every corpus event is mapped to that target's field names, and the matching events are compared with the engine's own matches for the same rule. The run covers {{export.rules}} rules ({{manifest.rules}} from SigmaHQ and {{export.bred_rules}} bred) and {{export.events}} corpus events, with pySigma {{export.pysigma}} under the backends.

{{block:export_matrix}}

`identical` means the same events as the engine, with at least one hit; `identical_zero` the same events with none (the query does not over-match the corpus); `identical_if_normalised` that the query matches the engine's events once the index treats case or escapes as the pipeline assumes. A negative control alters every literal in each `identical` cell with hits: the checker reported different hits in {{export.neg_detected}} of {{export.neg_cells}} cells.

Every result comes from this repository's own evaluators, offline, with Python `re` standing in for PCRE (SPL), RE2 (KQL) and Lucene regex. The ES|QL `LIKE` escapes, the EQL string escapes, the `.caseless` normaliser and the Winlogbeat `User` split are modelled from vendor documentation. The exports are built and tested, and the service offers them per rule, with parity read from the parity run or from stored events; it refuses a rule whose certificate fails. The MCP server has an export tool.

### Transparency log

[transparency/](transparency/README.md) is a library for publishing each rule's certificate in an append-only log that a stranger can check. It has an RFC 6962 Merkle tree with inclusion and consistency proofs, C2SP signed checkpoints and witness cosignatures, tlog tiles, a DSSE envelope with an in-toto statement and SLSA provenance per rule, and a client-side verifier that the console uses. Its roots, proofs, tiles and signed notes are compared byte for byte with Go's `sumdb/tlog` in its tests. The service is wired to it, as the section below describes.

### Retrohunt, crash proof, rule algebra and the live log

**Retrohunt.** A rule is run over stored history when it is born and again at the shadow gate. An FTS5 trigram index narrows the candidate events and the engine confirms each one exactly. Coverage fails closed, and each result is checked through the ledger. On replicated history, in a run on 30 November 2026, the prefiltered hit sets were identical to a full engine scan for all 30 rules at 100,000 events (median 80.1 ms, 11.8 times faster) and for all 6 rules at 1,000,000 events (median 20,183 ms, 2.7 times faster). The history was replicated, so this measures speed. Source: [docs/evidence/retrohunt-bench.md](docs/evidence/retrohunt-bench.md).

**Crash proof.** `npm run crash-proof -- --kills 100 --seed 20261130` in `server/` kills the service with SIGKILL at random points (ingest, response, promotion, retrohunt and ledger, 20 each) and restarts it. The run of 30 November 2026 passed: 100 kills, 101 boots, 0 violations, 262 s. After every restart these held: no acknowledged event lost (3,453 acknowledged), none stored twice, one answer per Idempotency-Key, no duplicate rules or ledger entries, ring, history and ledger agree, every completed retrohunt has a ledger entry, and the ledger chain verified with all 582 entries signed. Restart to ready took a median of 1,684 ms and at most 2,750 ms. Source: [docs/evidence/crash-proof.md](docs/evidence/crash-proof.md).

**Rule algebra.** The engine decides exact subsumption, overlap and disjointness between rules over the event domain, and gives an engine-checked witness event for every non-subsumption and overlap. All 711,028 SigmaHQ pairs are decided (671,546 overlap, 39,421 are disjoint, 41 subsume and 20 are subsumed; 61 rules lie inside another). Of the 96 rules checked (65 bred in the benchmark run, 1 variant, 1 dose, 10 memory, 17 intel and 2 shipped), 2 duplicate SigmaHQ rule ffa6861c, 4 generalise a SigmaHQ rule and 94 have a witness of new coverage; none is undecided. A differential check ran 533 verdicts and 6,833,060 evaluations with 0 contradictions. One rule against all 1,193 SigmaHQ rules takes a median of 459 ms (95th percentile 1,079 ms). The service caches each rule's verdict and the console shows it on the rule's "Overlap" page. Source: [engine/out/algebra.md](engine/out/algebra.md).

**Transparency log, live.** A ledger cursor in the service turns each `rule.created` entry into a signed DSSE envelope with an in-toto statement and SLSA provenance, and each `retrohunt.complete` entry into a leaf. The service answers `/v1/log/checkpoint`, `/checkpoints`, `/consistency` and `/proof/:ruleId`. A separate witness process, with its own key directory, cosigns checkpoints; the service verifies remote cosignatures against a pinned key and refuses plain http off loopback. Before it publishes a leaf the log checks the ledger entry's own signature; an entry that fails is skipped and recorded as transparency.refused (untrusted_entry). A truncation, rewrite, regrow or removed row gives 409 `log_inconsistent` and a `transparency.refused` ledger entry. The console has the log page and a "Verify proof" drawer, checked in a browser on the real engine. The demo starts the witness as its own process.

### Intel pipeline

`engine/src/intel`, `engine/src/cli/intel.ts` and `data/intel` turn a CISA advisory into detection opportunities, simulated Sysmon events, SigmaHQ coverage with variant robustness, and bred, measured rules. Only the CommandLine of a simulated event is the report's own words; the other fields are assumed and marked. The simulated events are synthetic and never count as benign evidence (the benign path refuses them). False positives are measured only on real held-out benign events, and a cross-check against real recordings is reported apart.

Two advisories were processed (outputs in `engine/out/intel`):

- **AA23-144A** (CISA, living off the land): 68 observables, 51 threat detection opportunities (36 covered, 2 covered but brittle, 13 gaps), 13 rules bred. Verdicts: 10 shadow, 3 reject. The released rules had 0 false positives and all bred rules including the rejected ones had 6, each measured on 6,313 events. The real-recording cross-check had 0 hits on 71 real events from 4 rules.
- **AA24-038A**: 14 observables, 7 opportunities (1 covered, 6 gaps), 4 rules bred. Verdicts: 3 shadow, 1 reject. 0 false positives from all bred rules.

The service lists runs, starts one (`POST /v1/intel/run`, about 7 s per advisory) and imports a proven rule (`POST /v1/intel/import`, six refusal cases). An imported rule enters shadow only, and the certificate must verify against a trusted key list (`MITHRIDATE_F_INTELIMPORT_TRUSTED_KEYS`). Run it yourself: `cd engine && npm run intel -- --report ../data/intel/raw/aa23-144a.html`; `--report` takes the raw or text file. The raw advisory pages stay local, because CISA states no licence for them (`data/intel/manifest.json`); the repository quotes short lines.

Prior art: Google's event simulation in SecOps is the closest commercial work to this step, and SIGMERGE, ARMS, FoRGe, CTI-REALM and Prime Architect are related ([docs/evidence/related-work.md](docs/evidence/related-work.md)). The new part is the combination, not report-to-rule generation alone.

### MCP server

[mcp/](mcp/README.md) is a stdio MCP server with 11 tools: `intel_opportunities`, `submit_incident`, `get_response`, `list_rules`, `get_rule`, `run_retrohunt`, `request_promotion`, `verify_certificate`, `export_rule`, `verify_ledger` and `coverage_summary`. Any MCP client can drive the loop. It can propose (hand in an incident, ask to move a rule from shadow to canary). It proposes, and approval and enforcement stay with people. It uses no model of its own. Each safety property is enforced in code and tested:

- A route allowlist keeps approve, enforce, rollback, restore, pin, pause, key, people and settings routes out of reach.
- At start it asks `GET /v1/whoami` and refuses approver, admin and role-less keys.
- Fields that come from events, rules or reports sit under an `untrusted` key, with hidden characters shown.
- Responses have size caps and timeouts, and child processes take argument arrays.
- The key is read only from a file with mode 0600 that you own. A key in the command line, or in `MITHRIDATE_MCP_KEY`, `MITHRIDATE_KEY` or `MITHRIDATE_API_KEY`, stops startup.

56 tests run against the real service (`cd mcp && npm test`). Settings are `MITHRIDATE_URL` (default `http://127.0.0.1:8797`, so set it to the service you started), `MITHRIDATE_MCP_KEY_FILE` and `MITHRIDATE_MCP_UV`.

### Enterprise controls

| Control | How it works | Where |
|---|---|---|
| Release rings | Shadow records what a rule would have caught, with alerting off. Canary alerts only for a configured host group, named hosts or a share of hosts picked by a keyed hash, and runs as shadow everywhere else; the group is recorded on the rule and in the ledger. Enforce needs a signed approval. Canary also needs at least `MITHRIDATE_CANARY_MIN_EVENTS` (20) analysed events from at least `MITHRIDATE_CANARY_MIN_SENSORS` (2) sensors bound to canary hosts, none silent for more than `MITHRIDATE_CANARY_SENSOR_SILENCE_S` (300 s), and a new hit voids an issued approval. | `server/src/service.ts`, `server/src/canary.ts`, `POST /v1/rules/:id/promote` |
| Signed approvals | An approver, a different person from the one who promoted the rule to canary (people are compared, not key labels), issues an approval after a minimum time in canary (one hour by default), with a reason and a change ticket. It is signed, bound to the rule's hash, its certificate and the target ring, works once and expires after 15 minutes. Before it, the approver confirms with a fresh passkey bound to the rule id and sha256 (two minutes, one use; `MITHRIDATE_STEPUP_TTL_S`); once any person exists, API keys are refused for approval, enforce and restore. The token is tied to the live approver key and withdrawn if that key is revoked. Any rollback, pause or pin withdraws it. | `POST /v1/rules/:id/approvals` |
| Pin, pause, roll back | Pin a rule so it cannot be promoted, pause it so it never matches, or roll it back one ring; from shadow, rollback retires it and an approver can restore it. Reducing an enforced rule needs an approver and a reason. | `POST /v1/rules/:id/{pin,pause,rollback,restore}` |
| Keys by role and person | Sensor, viewer, analyst, approver and admin keys, stored only as keyed hashes (HMAC-SHA256 under a per-key salt); named keys can carry an expiry and be revoked. Every key except a sensor key belongs to a person, and one person holds one active key. `seed` prints only a sensor key and one admin key; everyone else gets a named key from `keys create`. A sensor key can only send events. Approver and admin keys must be sealed (`keys seal`) and sensors registered to hosts (`keys bind`). People, invite and recovery need a signed-in session plus a passkey confirmation, and recovering an approver needs a second person. | `server/src/auth.ts`, `npm run keys` |
| Hash-chained audit | Every state change is written in one transaction with its ledger entry. Each entry carries the hash of the one before it and is signed with the deployment's ledger key, so an edited entry breaks the chain. A signed checkpoint of the head goes out by webhook every 100 entries and every five minutes, so a cut tail shows against a copy kept elsewhere. A signed head written after every append is checked at boot: a database behind it or holding a different chain does not become ready, and the operator override (`MITHRIDATE_LEDGER_HEAD_RESET=1`) is itself recorded. The head also names the one-time migration entry, so clearing that entry's signature or deleting it keeps the service not ready. The whole chain is verified at boot and every 600 seconds; a break holds every promotion. Every transition verifies its predecessor, with quarantine instead of re-signing; the service fails closed on a broken chain, and withdrawn approvals stay withdrawn. Ledger filters are indexed (72 to 144 ms down to 0.1 to 7 ms). | `GET /v1/ledger/verify` |
| Durable queue | Immune responses run from a queue in SQLite, each in its own worker under a five-minute budget. After a crash or restart, interrupted responses are queued again and their streams say so. The crash proof above killed the service 100 times with 0 violations. | `server/src/service.ts` |
| Signed certificates | Canonical JSON, SHA-256 and Ed25519. Each certificate states where its self came from; `MITHRIDATE_SELF_PROVENANCE` is appended to that statement as an operator's note, marked unverified, and never replaces the corpus file, event count and sha256. Certificates also carry a Summiting the Pyramid level and a base-rate projection (additive; older certificates verify unchanged). The certificate-only key signs inside the sandboxed worker, apart from the main signing key. A rule runs, promotes and exports only while its text matches the hash its certificate signs. The site checks the project's certificates in the page; `npm run verify` checks them from the command line. | `engine/src/cert/`, `GET /v1/certificates/:id/verify` |
| Prompt injection in logs | Log fields are data. Every field, and the fields joined, is scanned for text addressed to a model, chat-template tokens and hidden or look-alike characters, also after Base64, hex and percent-encoding are decoded; findings become evidence for a rule. The gate reads only measured numbers. | `engine/src/inject.ts` |
| Hostile input | Every event is analysed in a worker thread under a time budget. The existing-rule result is posted before the novelty score and the injection scan, so an event an existing rule catches stays known when the scan overruns, with a `known-partial` finding. Fields are capped at 32,768 characters, and a cut is a finding. Deferred events go first within a key only on a SigmaHQ or bred-rule hit, and every re-queue counts against a bound per key. | `server/src/pool.ts` |
| ADS documents | Each rule ships a Palantir Alerting and Detection Strategy document: goal, categorisation, strategy, technical context, blind spots, false positives, validation, priority, response, rollout and provenance, plus robustness, what the holdout result means at your volume, and when the certificate stops applying. | `GET /v1/rules/:id/ads` |
| Containment | Recommended with its blast radius, measured on benign history. A person decides. | `engine/src/cert/rings.ts` |
| Alert queue | Hits become alerts, deduplicated by rule, host and window (15 minutes by default). Shadow hits are skipped. Severity, urgency and evidence are separate columns (see the alert ranking above). Statuses, assignment, bulk actions and an SLA sweep. A suppression needs an approver and a same-scope preview of the last 10 minutes. | `server/src/features/alerts` |
| Cases | From alerts, responses, hunt findings or events: owner, five statuses, tasks, append-only comments, hand-off only when accepted, close needs an outcome, lessons and a rule to improve. | `server/src/features/cases` |
| Search and hunts | Filtered search with counts, caps and a deadline (the trigram index prefilters and SQL confirms); saved searches; scheduled hunts on leased jobs; a Sigma hunt that does not compile is refused at save. | `server/src/features/hunts` |
| Entities | Host and user pages, process tree, rare processes, and a risk score whose factors add up to it (alert priority, criticality, rare processes, recency). | `server/src/features/entities` |
| Health | Sensor states (healthy, degraded, silent, failed, new), rule evaluation counters and gaps with a re-run; each degradation opens one ledgered episode. | `server/src/features/health` |
| Rule library | Versions certified by the real gate inside the sandbox, rejected versions kept with reasons, exceptions with preview, reviews never on your own proposal, owners, tags, packs, Sigma import, detections as code to a separate git repository. | `server/src/features/library` |
| Correlation | Four Sigma correlation types with group-by and ranges; unsupported features refused by name; bounded at 500 hits per group and 5,000 groups, drops counted; a history test blocks shadow if incomplete; shadow dwell plus two different approvers, each with a passkey confirmation. | `server/src/features/correlation` |
| Data onboarding | Chunked EVTX (sandboxed uv parser) and JSONL import with caps, a mapping view with unmapped fields and rejects, events stored apart so they never count as sensor evidence, a two-person baseline mark, STIX 2.1 and MISP to an intel run. | `server/src/features/onboarding` |

### Guarded automation

Playbooks are lists of steps: enrich, notify, contain and release. Contain and release talk only to a clearly labelled local Mock EDR (`server/tools/mock-edr`). It is a mock: every answer it gives says so, and no real host is touched. Each containment step is guarded:

- Two approvers other than the requester must each confirm with a passkey bound to that run and that host.
- Every step is read back from the EDR before the run goes on.
- Rolling back needs the same two people.
- A run can be cancelled.
- An admin kill switch stops all containment at once. Switching it on is immediate; switching it off needs a passkey confirmation.

The demo starts the Mock EDR and seeds the playbook "Contain a host (Mock EDR)". The setting is `MITHRIDATE_F_PLAYBOOKS_EDR_URL` (see [deploy/README.md](deploy/README.md)). This is a controlled demonstration of the guard rails on a mock; the rule-level "Containment" row above only recommends.

### Platform mode (tenants)

Off unless `MITHRIDATE_TENANTS_DIR` is set; without it nothing changes. With it, each tenant gets one complete copy of the service (its own database, signing key, ledger, features and workers) behind a front server that picks the tenant from the credential only. A request that reaches for another tenant gets 404. Platform keys manage tenants (suspend and resume them). The platform operator is trusted to bootstrap a tenant (its first keys and the first admin's invite, while it has no people) and is refused after that; it cannot mint approver or admin keys. At most `MITHRIDATE_TENANTS_MAX` tenants run (default 20). Source: [server/src/platform/README.md](server/src/platform/README.md).

### Against the field

| Who | What they do | What Mithridate adds |
|---|---|---|
| [Darktrace](https://www.theregister.com/2022/02/22/darktrace_aiutonomous_response/) | Learns each customer's own normal activity and responds across network, cloud and email; it has used the immune-system idea in its marketing since the 2010s | A portable Sigma rule for each incident, with the experiment that admitted it. Darktrace's [product page](https://www.darktrace.com/products/respond) describes its responses and names no rules |
| [Panther](https://panther.com/product/detection-engine) | Its AI writes detections with test cases behind human approval, and [Data Replay](https://docs.panther.com/detections/testing/data-replay) runs a rule over the customer's own logs from the last 15 days, up to 20 GB, before it is enabled. | Doses each rule with behaviour-preserving variants of the attack before release, and signs the experiment |
| [CrowdStrike Correlation Rule Generation Agent](https://www.crowdstrike.com/en-us/blog/crowdstrike-delivers-seven-agents-to-build-agentic-security-workforce/) | "Generates, validates, and optimizes" correlation rules inside Falcon Next-Gen SIEM | A published method: each rule's validation is in its certificate, and anyone can re-run it outside the vendor |
| [Google SecOps Detection Engineering Agent](https://docs.cloud.google.com/chronicle/docs/secops/agentic-detection-engineering) (Pre-GA preview, read 30 November 2026) | Builds detection opportunities from threat-intel text, simulates events, checks whether the instance's existing rules fire, and drafts YARA-L rules only for the uncovered ones, with an analyst approving each draft. It reads ingested logs on a production platform with customers | Google's drafting, simulation and coverage checks are the common baseline now. Its docs do not describe false-positive testing on historical or benign data, testing on attack variants, staged rollout, two-person approval, signing or an audit trail. Mithridate measures each rule against real normal activity it never trained on and against variants it held back, signs that evidence, releases through shadow, canary and enforce, needs two people before anything blocks, and exports vendor-neutral Sigma to six SIEM targets, offline. It also has an agent interface: an MCP server any MCP client can use to drive the loop, which can propose and cannot approve |
| [Cotool](https://www.ycombinator.com/companies/cotool) (YC Spring 2025) | Investigates alerts and writes and tunes detections with human approvals, for teams such as Ramp and ClickHouse | Starts from the incident no rule caught, and admits each rule only on a measured experiment |
| [AMIDES](https://www.usenix.org/conference/usenixsecurity24/presentation/uetz) (Uetz et al., USENIX Security 2024) | Detects evasions of existing SIEM rules in general, with machine learning over the rules and known-benign events. On four weeks of events from a large enterprise network it caught a majority of more than 500 hand-crafted evasions with no false alerts, and it is open source | A readable rule per incident with its own variant test and certificate, where AMIDES adds a classifier beside the rules |
| AI SOC analysts such as [Dropzone](https://www.securityweek.com/dropzone-ai-raises-37-million-for-autonomous-soc-analyst/) and [Prophet](https://venturebeat.com/ai/ai-vs-ai-prophet-security-raises-30m-to-replace-human-analysts-with-autonomous-defenders) | Investigate the alerts that existing rules raise | Works one step earlier, on the rules those alerts come from |

In the docs read for this comparison, none of these products describes releasing a rule only after dosing it with behaviour-preserving variants and publishing that experiment as a signed record anyone can re-run. Drafting rules, simulating events and checking coverage are no longer what sets a product apart. The search was made on 30 November 2026. Each part (drafting, simulation, coverage checks, immune-style selection) has prior art, so the claim is the combination.

## AI and data component

Every project ships with an AI or data component. Mithridate has three, each with one job, and the numbers that test them are in [Proof](#proof) and in the matrix above.

### What it is

- **Innate novelty (statistical).** Rarity of each field value against the normal-activity baseline, plus an isolation forest, scores the events of an incident. It ranks them and explains each one. In the service it can open a response by itself. At a 1% benign alert rate it flags {{innate.v3_missed_1}} of the {{innate.missed_total}} attack events SigmaHQ misses, and rules bred from one recording catch {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique (`engine/src/baseline`).
- **Germinal-centre search (evolutionary).** From the incident's antigen (the values that make it foreign), a search breeds candidate Sigma rules. Negative selection on self destroys every candidate that fires on a normal-activity training event. Affinity maturation then doses survivors with behaviour-preserving variants of the attack, across {{fam.count}} mutation families with one family held back, and keeps the best (`engine/src/select`, `engine/src/dose.ts`).
- **An optional Claude proposer (language model).** Off by default. When it is enabled, Claude (default `claude-opus-5-5`, set with `MITHRIDATE_ANTHROPIC_MODEL`) can propose extra candidate rules; a local Ollama model can do the same. Every value it proposes must already appear in the incident, or the proposal is rejected and logged. The model proposes; code decides. Selection, every metric, the gate and the signature are deterministic code. Every number in this README was produced with it off. Set `MITHRIDATE_PROPOSER` to `off`, `anthropic` or `ollama`. The MCP server is a third place a model can touch the system, as an outside client; it can propose and cannot approve.
- **An insight layer.** The operator console turns telemetry into decisions a person can act on: the rules per ring, the shadow evidence behind each promotion, alert priority, entity risk with factors that sum to the score, sensor and rule health, coverage by technique, and the ledger that records who decided what.

### Why it is used

Writing a rule is slow because testing it is slow. A search that tests as it goes does the slow part, so a person decides instead of drafts. It is a search and not a classifier because the output has to be a readable Sigma rule that any SIEM can run and any reviewer can read, with the experiment that admitted it attached. Novelty is there to rank events, not to decide. The language model is optional because every judgment is code: a model can widen the search and cannot change a verdict, and a prompt injected through a log field cannot reach the gate, which reads only measured numbers. The data is public and real, so every figure can be re-run.

### How it was tested

Each check is re-runnable. The measured values are in [Proof](#proof); every number below is read from a committed output file.

- **Host-split train and holdout.** The baseline and the novelty threshold are fitted on {{manifest.benign_train}} normal events from {{manifest.train_hosts}} lab hosts. Rules are graded on {{manifest.benign_holdout}} events from {{manifest.holdout_hosts}} other hosts they never saw.
- **A held-out mutation family.** Each rule is dosed with every family but one. The released rules caught {{ho.released_caught}} of {{ho.released_tested}} variants from the family they never trained on, and the same rules caught {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique.
- **The rule-of-three false-positive bound.** The released rules fired {{holdout.released_hits}} times on the held-out events, so each rule's false-positive rate is below {{manifest.holdout_bound_10k}} per 10,000 events at 95% confidence. The gate allows no holdout hit, so the bound, not the zero, is the claim.
- **pySigma parity.** The Sigma evaluator that scores everything matches pySigma's SQLite backend on {{parity.rules_identical}} of {{parity.rules_compared}} SigmaHQ rules.
- **Python `re` parity.** Its regular expressions follow Python's `re`, the semantics pySigma uses, checked by the differential test in the 0.4.0 notes below.
- **Rule algebra and retrohunt.** The algebra's differential check ran 533 verdicts with 0 contradictions; prefiltered retrohunt hit sets equal a full engine scan in every rule run ([docs/evidence/retrohunt-bench.md](docs/evidence/retrohunt-bench.md)).
- **Crash proof and MCP safety.** 100 SIGKILLs with 0 violations ([docs/evidence/crash-proof.md](docs/evidence/crash-proof.md)); 56 MCP tests against the real service; `cd server && npm test` runs the service suite.
- **SIEM export parity.** {{export.rules}} rules exported to {{export.targets}} targets and evaluated on {{export.events}} events ([SIEM exports](#siem-exports)), evaluated offline by this repository's own evaluators.

### Proof

Every number in this section is read from a file the engine or the harness writes. `node docs/fill_numbers.mjs` copies them into this page and records the file and path of each in [docs/numbers.json](docs/numbers.json); it stops if a source or a path is missing. The benchmark is {{bench.engine}}, seed {{bench.seed}}, generated {{bench.generated}}. SigmaHQ is scored on exactly the same variants as Mithridate.

The {{bench.files}} attack files are split in two, so that each comparison is like for like. On files SigmaHQ already catches, both are scored on fresh variants and nothing is deployed. On files where SigmaHQ misses part of the attack, Mithridate's rules are the ones released.

In short: where SigmaHQ misses part of an attack, it catches {{tree.gap_sigmahq}} of the {{tree.gap_total}} process trees, and {{tree.gap_union}} with Mithridate's released rules added. Rules bred on one recording caught {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique. The instrument that scores both matches pySigma on {{parity.rules_identical}} of {{parity.rules_compared}} rules.

| What was measured | Result | Re-run |
|---|---|---|
| Like for like: the {{bench.known_files}} attack files SigmaHQ already catches in full | SigmaHQ caught {{bench.known_fresh_sigmahq_caught}} of {{bench.known_fresh_tested}} fresh variants ({{bench.known_fresh_sigmahq_pct}}), {{bench.known_fresh_sigmahq_med_caught}} with its medium-and-above rules alone. Mithridate's rules, bred for comparison only, caught {{bench.known_fresh_ours_caught}} ({{bench.known_fresh_ours_pct}}). Per file: {{bench.known_ties}} ties, {{bench.known_ours_better}} Mithridate better, and {{bench.known_norule}} with no rule bred. Nothing is deployed for these files. Across procedures, for the same rules: {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique ({{bench.second_sample_pct1}}). | `npm run bench` |
| Coverage gaps: the {{bench.gap_files}} files where SigmaHQ misses at least one original event | Mithridate caught {{bench.gap_fresh_ours_caught}} of {{bench.gap_fresh_tested}} fresh variants ({{bench.gap_fresh_ours_pct}}), SigmaHQ {{bench.gap_fresh_sigmahq_caught}} ({{bench.gap_fresh_sigmahq_pct}}). Per file: {{bench.gap_ours_better}} better, {{bench.gap_ties}} ties, and {{bench.gap_norule}} with no rule released. Counted as whole process trees, SigmaHQ catches {{tree.gap_sigmahq}} of the {{tree.gap_total}} trees in these files, and {{tree.gap_union}} with Mithridate's released rules added. Across procedures, for the same rules: {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique ({{bench.second_sample_pct1}}). | `npm run bench` |
| Rules bred on one file, tested on the events of other files of the same technique | Report half (techniques no tuning choice looked at): {{gen.b_caught}} of {{gen.b_total}} events ({{gen.b_pct}}). Tuning half: {{gen.a_caught}} of {{gen.a_total}}. Both halves together: {{bench.second_sample_caught}} of {{bench.second_sample_events}} ({{bench.second_sample_pct1}}), the figure the deck quotes. | `npm run bench` |
| The mutation family each rule never trained on, all files | Mithridate {{bench.heldout_ours_pct}}, SigmaHQ {{bench.heldout_sigmahq_pct}}, over {{bench.heldout_tested}} variants. Split by file: the {{holdout.released_rules}} released rules caught {{ho.released_caught}} of {{ho.released_tested}}; the {{holdout.comparison_rules}} comparison rules, on files SigmaHQ already catches, {{ho.known_caught}} of {{ho.known_tested}}, against SigmaHQ's {{ho.known_sigmahq}}. Across procedures, for the same rules: {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique ({{bench.second_sample_pct1}}). | `npm run bench` |
| False positives on {{bench.holdout_events}} benign events from {{manifest.holdout_hosts}} lab hosts no rule trained on | The {{holdout.released_rules}} rules released to shadow: {{holdout.released_hits}} hits, which by the rule of three bounds each rule's rate below {{manifest.holdout_bound_10k}} per 10,000 events at 95% confidence. The gate allows no holdout hit, so this zero is partly by construction and the bound is the claim. The holdout is read once, by code, after the winner is chosen, and in this benchmark no rule was rejected for a holdout hit. All {{holdout.bred_rules}} rules bred for the attack files, the {{holdout.released_rules}} released and the {{holdout.comparison_rules}} bred only for comparison: {{holdout.bred_hits}}. SigmaHQ's {{sigmahq.medium_plus_rules}} rules at medium level or higher hit {{bench.holdout_sigmahq_medium_plus}} of these events. For context, adding its {{sigmahq.low_rules}} informational and low rules, which are often hunting rules, makes {{bench.holdout_sigmahq_any}}. | `npm run bench` |
| Gate verdicts for the {{bench.files}} attack files | {{bench.verdict_known}} known and left alone, {{bench.verdict_shadow}} released to shadow, {{bench.verdict_reject}} rejected. In this benchmark the gate's measured checks (variants, holdout, runtime) rejected no bred rule; candidates die earlier, in selection, when they touch a benign training event. | `npm run bench` |
| A real attack that none of the {{manifest.rules}} SigmaHQ process-creation rules catch: Defender switched off with `reg.exe` (T1562.001, event `57078923e927435a`) | Bred in {{key.bred_ms}} ms. The experiment and the signature took it to {{key.response_ms}} ms, of which about {{key.ruleset_pass_ms}} ms is one timed pass of the whole SigmaHQ ruleset over the held-out events for the runtime check. That pass is made once per process: this run answered one incident, so it paid it, while the benchmark pays it once for all its responses. Loading the baseline and ruleset for this run took {{key.context_ms}} ms before that. Caught {{key.fresh_caught}} of {{key.fresh_tested}} fresh variants: {{key.train_caught}} of {{key.train_tested}} in the families it trained on, {{key.heldout_caught}} of {{key.heldout_tested}} in the {{key.heldout_family}} family it never saw. SigmaHQ caught {{key.sigmahq_fresh_caught}}. {{key.holdout_hits}} hits on {{key.holdout_events}} held-out events. Verdict: {{key.verdict}}. The rule is {{key.rule_cell}}. | [docs/key-moment](docs/key-moment) |
| On the like-for-like files, {{cmp.slipped}} fresh variants slipped past every SigmaHQ rule. One of them, a tab before `/transfer` in a bitsadmin download, was answered as a new incident; the demo opens on it | Its rule is {{variant.rule_cell}}: SigmaHQ's own logic without the surrounding spaces, so it repairs the rule the evasion broke. It caught {{bench.variant_ours_caught}} of {{bench.variant_tested}} further variants; SigmaHQ caught {{bench.variant_sigmahq_caught}} | `npm run bench` |
| Incidents with more than one antigen group (engine 0.4.0) | {{grp.multi}} files have more than one group. Beyond each file's first group, {{grp.later}} groups were bred: {{grp.later_shadow}} released to shadow, {{grp.later_reject}} rejected with no rule, {{grp.later_known}} already caught by SigmaHQ. The later groups' released rules hit {{grp.later_released_holdout}} held-out events. Every other row uses each file's first group, as earlier versions did. A test sends a recorded payload with a benign decoy, in either order: the payload gets the rule it gets alone (`engine/test/round4.test.ts`) | `npm run bench`, `npm test` |
| Quote insertion, the evasion a product review used on the demo's incident: `/tr"ansfer"` runs the same as `/transfer` | Rule v1 caught {{ra.single_v1}} of {{ra.single}} placements of one quote pair in any argument, and slipped on `/tr"ansfer"`. One dose with that line named the class and trained on {{ra.train}} variants of it on every seed. Rule v2 caught {{ra.single_v2}} of {{ra.single}}, and {{ra.family_v2}} of {{ra.family}} fresh quote-family variants, against {{ra.family_v1}} for v1. SigmaHQ caught {{ra.single_sigmahq}} and {{ra.family_sigmahq}}. A dose with an unrelated command line was refused and taught nothing. | `npm run bench` |
| The Sigma evaluator against pySigma | {{parity.rules_identical}} of {{parity.rules_compared}} rules match the same events, on {{parity.events}} real events. Since engine 0.4.0 its regular expressions follow Python's `re`; the differential test is in the 0.4.0 notes below | parity harness |
| The visitor's dose: {{dose.variants}} fresh command-line variants replayed through `evaluateVariant`, the engine call the demo's dose uses | Agreed with the full rule test {{dose.agreement}} of {{dose.variants}} times. Median {{dose.warm_median}} ms per variant, 95th percentile {{dose.warm_p95}} ms; the first call per rule, which compiles it, {{dose.cold_median}} ms. Measured in Node. | `npm run bench` |
| Time on one laptop | Setup, once per benchmark run (fit the baseline, compile the ruleset): {{bench.context_ms}} ms. Then {{bench.median_response_ms}} ms median per file's response, every antigen group included; the runtime check's timed SigmaHQ pass is paid once per run, not per response. {{bench.total_s}} s for the whole benchmark | `npm run bench` |

```sh
(cd engine && npm run bench)    # engine/out/bench.json, bench.md and a certificate per released rule
(cd harness && uv run parity.py ../data/rules/sigmahq ../data/corpus/attacks ../data/corpus/benign.holdout.jsonl --out out/sigmahq_matches.json)
(cd engine && npm run match -- --rules ../data/rules/sigmahq --events ../data/corpus/attacks,../data/corpus/benign.holdout.jsonl --out out/match-sigmahq.json)
python3 harness/compare.py harness/out/sigmahq_matches.json engine/out/match-sigmahq.json
git checkout -- engine/out harness/out    # puts the shipped results back
```

The benchmark rewrites `engine/out/bench.json` and `bench.md` with your machine's timings, so `node docs/fill_numbers.mjs --check` reports the README as stale until you restore them. It also needs the project's signing key to sign, which a clone does not have: without it the benchmark signs nothing new, records the certificate paths in bench.json as empty, and keeps the project's signed certificates in `engine/out/bench/certificates` as they are, so `npm run verify` on them still prints VALID. compare.py exits with status 1 while pySigma refuses the one rule the engine compiles. The per-file table, with every family including those at 0, is [engine/out/bench.md](engine/out/bench.md).

Novelty was measured against the benign alert rate. Its threshold is set so that a chosen share of benign training events would be flagged. At 1% the score flags {{innate.v3_all_1}} of {{bench.attack_events}} attack events, {{innate.v3_b_1}} of {{innate.events_b}} on the report half, and {{innate.v3_missed_1}} of the {{innate.missed_total}} that no SigmaHQ rule catches; at 5% it flags {{innate.v3_missed_5}} of those. On the held-out hosts it flags {{innate.v3_holdout_1}} of benign events at 1%. Rules bred on one recording caught {{bench.second_sample_caught}} of {{bench.second_sample_events}} events of other recordings of the same technique, the cross-procedure figure to read beside it. So novelty ranks the events of an incident and explains each one, and in the command line and the browser the miss by existing rules is the trigger.

<details>
<summary>The whole curve</summary>

{{block:innate_curve}}

The measured rate is the out-of-fold share of benign training events above the threshold. The report half is the {{innate.events_b}} attack events of the techniques no tuning choice looked at.

</details>

The secondary response was measured against a primary control. When another file of a technique arrives, the engine can start selection from the rule it already remembers. A control gets the same seeds, variants and budget and starts from scratch. Over {{sec.steps}} such steps, both found a rule that binds every seed in {{sec.both}}, only the response started from memory in {{sec.secondary_only}}, and only the control in {{sec.naive_only}}. Where both did, they needed the same number of generations in {{sec.gen_tie}} of {{sec.both}}, with a median selection of {{sec.sel_secondary}} ms against {{sec.sel_naive}} ms. On this corpus, memory let the engine learn files it otherwise could not.

Immune memory was measured over repeated exposures. The files of each technique were shown in turn, and after each one the remembered rule was tested on every file of that technique. Every file ended up detected in {{exp.all_detected}} of {{exp.techniques}} techniques. Of the {{exp.oos_files}} files tested before their own exposure, {{exp.oos_detected}} already had an event caught by the memory of earlier files. The most benign training events any remembered rule fired on, at any step, was {{exp.self_hits_max}}.

## Datasets, models and libraries

Everything here is credited to its authors. Licences are the authors' own; each dataset's licence text is in `data/corpus/LICENSES/`.

### Datasets

| Source | Used for | Licence | Size |
|---|---|---|---|
| [NextronSystems/evtx-baseline](https://github.com/NextronSystems/evtx-baseline) v0.8.5 | Normal activity: Sysmon logs from clean installs with normal software and basic use, on {{manifest.all_hosts}} donated lab hosts | Apache-2.0 | {{manifest.benign_train}} events for training ({{manifest.train_hosts}} hosts), {{manifest.benign_holdout}} held out ({{manifest.holdout_hosts}} other hosts) |
| [splunk/attack_data](https://github.com/splunk/attack_data) | Attacks: Atomic Red Team and other lab runs | Apache-2.0 | {{manifest.splunk_events}} events, {{manifest.splunk_files}} files |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Attacks: Mordor lab captures | MIT | {{manifest.otrf_events}} events, {{manifest.otrf_files}} files |
| CISA advisories [AA23-144A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a) and [AA24-038A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa24-038a) | Inputs to the intel pipeline | CISA states no licence; raw pages kept local | 2 advisories ([data/intel/manifest.json](data/intel/manifest.json)) |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), `rules/windows/process_creation` at commit {{manifest.rules_commit}} | The existing ruleset Mithridate is measured against | DRL 1.1 | {{manifest.rules}} rules |

All of it is Windows Sysmon Event ID 1 (process creation): {{manifest.attack_events}} attack events across {{manifest.techniques}} ATT&CK techniques. Nothing in `data/corpus` is synthetic. The intel pipeline's simulated events are synthetic and labelled so, and never count as benign evidence. The demo's opening incident and every dose are variants the engine makes from real events, and they are labelled as such. Each file's source URL, licence, SHA-256, event count, labelling rule and caveats are in [data/corpus/manifest.json](data/corpus/manifest.json), and `cd data && uv run build.py` rebuilds everything from the sources. One candidate benign dataset was rejected because its rows were generated rather than captured, and upstream rows with placeholder hosts and hashes were removed; some benign command lines contain public Google API keys inside Google Drive commands, which are part of the recorded data and not credentials of ours; [data/README.md](data/README.md) lists both.

### Rules

The SigmaHQ `windows/process_creation` rules in `data/rules/sigmahq` are used under the [Detection Rule License 1.1](https://github.com/SigmaHQ/Detection-Rule-License). Each rule keeps its authors and references, and copyright stays with them. The attribution is in `data/rules/sigmahq/ATTRIBUTION.md`, with the licence text beside it.

### Models

The only model is optional: Claude, from Anthropic, through `@anthropic-ai/sdk`, with `claude-opus-5-5` as the default id; a local Ollama model can be used instead. None is configured unless an operator sets `ANTHROPIC_API_KEY` or `OLLAMA_HOST`, and no key belongs in this repository. Every certificate in the benchmark records `model: {{model.id}}`: no model produced a number in this README. The innate novelty score and the evolutionary search are written in this repository and use no pretrained model. The MCP server uses no model of its own.

### Libraries

The versions are the installed ones, read from each `package-lock.json` and `uv.lock`.

{{block:libraries}}

pySigma appears twice because the parity harness and the SIEM exporter are separate environments with their own lockfiles.

### Licences and APIs

The project is under the Mithridate Evaluation License (copyright Rithik Sumbly): judges and reviewers may download, build, run and test it; production use, commercial use, redistribution and derivative works need written permission; third-party parts keep their own licences. Third-party licences: Apache-2.0 (evtx-baseline, splunk/attack_data), MIT (OTRF/Security-Datasets), DRL 1.1 (SigmaHQ rules), SIL OFL 1.1 (fonts), CC0 (sounds); CISA advisories state none. Libraries keep their own licences, among them the MCP SDK, SimpleWebAuthn, Redoc and pySigma with its backends. Outside APIs: the optional Anthropic and Ollama model calls, off unless configured; nothing else is called over the network by the engine or service.

### Fonts, sounds and ideas

Fonts: Newsreader by Production Type, Hanken Grotesk, and Martian Mono by Evil Martians, all under the SIL Open Font License 1.1 (the licence texts are in `site/public/fonts`).

Sound: {{credits.sounds}} CC0 recordings from freesound.org by {{credits.authors}}. Each title, link and use is in [site/public/CREDITS.txt](site/public/CREDITS.txt), and the processing is in `site/src/audio`.

Ideas: self and nonself from Forrest, Perelson, Allen and Cherukuri (1994); the detection document format from Palantir's Alerting and Detection Strategy framework; the log design from the C2SP tlog specifications and RFC 6962.

## Team members and roles

**Solve_for_X**

| Member | Role |
|---|---|
| Rithik Vimal Sumbly | Built every part of the project together with Shlok Girish Thanekar |
| Shlok Girish Thanekar | Built every part of the project together with Rithik Vimal Sumbly |

## Try it in five minutes

You need Node 24 or later and git; the parity harness also needs [uv](https://docs.astral.sh/uv/). Install the engine's and the transparency log's packages once, because the site and the service load the engine's source and the service loads the log's. Each block below starts from the repository root.

```sh
git clone <this repository> mithridate && cd mithridate
(cd engine && npm ci)
(cd transparency && npm ci)
```

### The service and its operator console, in one command

```sh
deploy/demo/run.sh
```

Then open http://localhost:8931/ (use `localhost`, not 127.0.0.1: passkeys need a name). The service serves the console on the same origin; port 5231 is used only with `--dev`. It installs what is missing, creates scratch keys for two sensors registered to the canary host, plus a reader and an analyst key the script itself uses (none printed), starts the real service, seeds four people (viewer, alice the analyst, bob and carol the approvers, and the admin dana@soc.example) that you switch between in demo mode, starts the transparency witness as its own process, and replays 400 events of normal activity and then the recorded BITS jobs attack through the real sensor. After the response, 600 more benign events arrive from the second sensor, so the new shadow rules are measured outside the seed incident. SigmaHQ catches 3 of its {{bits.events}} events; alice hands in the 6 that no rule caught as an incident. What you see:

- **The stage.** The cold cyan command lines arrive, candidate rules bud and dissolve on the beat as the engine breeds, and each behaviour ends as a gold Y with the gate's own lines: how many fresh variants it was dosed with and survived, and how many held-out benign events it fired on. One incident gives six rules, one per behaviour the engine found in it, each named from its own conditions.
- **Rings.** Promote a rule to canary as one person, then hold the gold control for 1.4 s to approve enforce as another, after a passkey confirmation (in demo mode, the demo's confirmation, recorded in the ledger as method `demo`). A banner says people are switched, not signed in; `deploy/demo/run.sh --passkeys` uses real passkeys. As the same person, the service refuses, and the page shows its words.
- **Ledger.** Verify the whole hash chain; the service answers with its own result line.
- **Replay an attack.** Five more recordings that SigmaHQ mostly misses on fresh variants. Pick one and watch a second attack go through the sensor and get learned live.

Ctrl-C stops every process and removes the scratch directory and the keys. [deploy/demo/README.md](deploy/demo/README.md) has every step, the options and where the keys live.

Nothing from the attack data is executed, here or on the site. A command line you type is tested as the recorded event it came from, carrying your command line; its parent process and user stay as recorded.

### The hosted demo

- Live console, the public sandbox: [mithridate.vercel.app](https://mithridate.vercel.app)
- Story site: [mithridate.vercel.app/story/](https://mithridate.vercel.app/story/)
- The service itself, which also serves the console directly: [celestiallord-mithridate.hf.space](https://celestiallord-mithridate.hf.space)

How it is deployed: Vercel serves the console and the story site and forwards `/v1` to the service on a Hugging Face Space, with a shared secret. The Space fetches one pinned commit of this code, builds it and runs the public sandbox. The sandbox starts fresh every 8 hours. [deploy/vercel/build.mjs](deploy/vercel/build.mjs) and [deploy/vercel/setup.sh](deploy/vercel/setup.sh) build the Vercel side; [deploy/space/README.md](deploy/space/README.md) describes the Space.

The story site runs the real engine in a Web Worker in your browser, with no server behind it. It opens on the variant described in [Proof](#proof): a recorded bitsadmin download with a tab added between two arguments, which none of the {{manifest.rules}} SigmaHQ rules fire on. It uses {{web.cap}}-event samples of each benign file, so its numbers differ slightly from the full-corpus runs below. Sound starts muted. Add `?incident=<event id>` to the address to open any other attack event, for example `?incident=57078923e927435a`.

### The same site on your machine

```sh
cd site && npm ci && npm run dev
```

Then open http://localhost:5173. The port is fixed, so stop anything else on it first.

### One response from the command line

```sh
cd engine
MITHRIDATE_PROPOSER=off npm run respond -- --incident ../data/corpus/attacks/T1197__bitsadmin.jsonl \
  --out /tmp/mithridate-run --ledger /tmp/mithridate-run/ledger.jsonl
```

The incident is a recorded BITS jobs attack (T1197) from an Atomic Red Team lab run: {{bits.events}} real process events. Every step of the response prints as one JSON line: detected, antigen, candidate born, generation, candidate destroyed, dose round, winner, experiment, certificate, gate, ring, bound. The rule lands in `/tmp/mithridate-run/rules` and its certificate in `/tmp/mithridate-run/certificates`. A clone has no signing key, so the certificate is computed and left unsigned (`npm run verify` on it prints `UNSIGNED` and exits with status 3), and the ADS document is written only for a signed one. `--ledger` appends the response's decisions (detected, winner, certificate, gate, ring) to the hash-chained ledger at that path, after checking the chain already there; without `--ledger` no ledger is read or written. Nothing inside the repository changes. `MITHRIDATE_PROPOSER=off` keeps any language model out even if an API key sits in your environment, so the run is the same every time for a given seed.

Check a certificate the project signed, still in `engine/`:

```sh
npm run verify -- out/bench/certificates/T1197__bitsadmin.json
```

It prints `VALID: signature valid`, then the rule id, the verdict and the signing key.

### The service

```sh
cd server && npm ci
npm run seed    # prints two keys once: a sensor key for forwarders and an admin key for you
# First run: before any person exists, set MITHRIDATE_F_IDENTITY_BOOTSTRAP=you@example.com:admin (see deploy/README.md)
npm run keys -- create --role analyst --label alice@example.com     # one person, one active key
npm run keys -- create --role approver --label bob@example.com     # enforce needs a second person
MITHRIDATE_SHADOW_MIN_EVENTS=0 MITHRIDATE_CANARY_DWELL_S=0 MITHRIDATE_CANARY_MIN_EVENTS=0 MITHRIDATE_CANARY_HOSTS=win-dc-877 npm start    # http://127.0.0.1:8787
```

Each key except the sensor key belongs to a person (`--person`, default the label), one person holds one active key, and the two-person rule compares people, so the approver must be someone other than the analyst who promotes. The four settings on `npm start` are for this walkthrough only, and the replaying sensor key must be bound to the canary host (`npm run keys -- bind <label> --hosts win-dc-877`) or canary is refused. This key-based walkthrough works only before any person exists: once one does, people sign in and API keys are refused for approval, enforce and restore (see [deploy/README.md](deploy/README.md)). Approver and admin keys are sealed when created; older ones need `keys seal <ref>`. A rule normally needs shadow evidence from the organisation's own traffic before canary: by default 5,000 distinct analysed events over at least 24 hours from at least 2 different sensor keys (`MITHRIDATE_SHADOW_MIN_SOURCES`), leaving out the seed incident's sensor keys, with 0 false-positive hits. Host names are the sender's own and count as supporting detail only (`MITHRIDATE_SHADOW_MIN_HOSTS` defaults to 0 here; the Docker Compose file sets 5). Duplicate, deferred and held events do not count, and a replay of the attack itself is attack traffic, not a false positive. All of it is recorded in the signed promotion, and the knobs are `MITHRIDATE_SHADOW_MIN_EVENTS`, `MITHRIDATE_SHADOW_MIN_SPAN_S`, `MITHRIDATE_SHADOW_MIN_SOURCES`, `MITHRIDATE_SHADOW_MIN_HOSTS` and `MITHRIDATE_SHADOW_MAX_HITS`. Without `MITHRIDATE_SHADOW_MIN_EVENTS=0`, which turns the whole gate off, the promotion below answers 409 `shadow_evidence`. `MITHRIDATE_CANARY_DWELL_S=0` removes the hour-long wait in canary, `MITHRIDATE_CANARY_MIN_EVENTS=0` lifts the canary event minimum, and `MITHRIDATE_CANARY_HOSTS` puts the replayed incident's host in the canary group. In a second terminal, replay a recorded attack with the sensor key. The key goes in the environment, never on the command line; in a deployment, give each forwarder its own sensor key, because the deferred queue is ordered within one key. Within a key, an event goes first only if a SigmaHQ rule or a bred rule hits it; file names, invisible characters and cut fields buy nothing, and every re-queued event counts against a bound per key (`MITHRIDATE_MAX_REQUEUED_PER_KEY`, 200). This replays recorded data.

```sh
cd server
MITHRIDATE_KEY="<sensor key from the seed step>" node bin/mithridate-sensor.mjs replay \
  --file ../data/corpus/attacks/T1197__bitsadmin.jsonl --to http://127.0.0.1:8787 --rate 50
```

With the sensor key, the summary shows each event's disposition and the ids of the responses it opened (`response_ids`): ingest opens one response per program, and the engine breeds every antigen group inside it. Events that no rule catches and the novelty score flags end in shadow; events SigmaHQ already catches end known. A response lists every rule it created in `rule_ids`, one per group released to shadow. Events that no rule catches but that score as normal stay as data, and an analyst can report them as an incident with `POST /v1/responses`. Stream a response with `GET /v1/responses/<id>/stream`, read the rule and its certificate, promote it through canary to enforce with an approval, and check the ledger with `GET /v1/ledger/verify`. At boot the service checks the ledger in its database against a signed head kept beside the signing key, and does not become ready if the ledger was cut or swapped; after a deliberate restore, `MITHRIDATE_LEDGER_HEAD_RESET=1` accepts it once and the reset is recorded in the ledger. Trust in the ledger and in rule state is set once, by a recorded `service.migration` entry, and the signed head on the keys volume names that entry. If the entry is missing, changed or unsigned, the service is not ready and files a `migration-missing` finding until an operator sets `MITHRIDATE_MIGRATION_OVERRIDE=1`, which is recorded and seals nothing. After the migration, any unsigned, edited or replayed rule row, or unsigned ledger entry, is an integrity finding, and the rule stays held (it does not run, and export answers 409). The whole chain is verified at boot and again every 600 seconds (`MITHRIDATE_LEDGER_VERIFY_S`). A break files `ledger-chain-broken` and holds every promotion and approval (409 `ledger_broken`) until the ledger is restored or `MITHRIDATE_LEDGER_BREAK_ACCEPT=<first bad entry>` accepts it, which is recorded in the ledger and the signed head. Storage has a quota (16 GiB by default; ingest then answers 507) and a 30-day retention sweep that keeps every rule's evidence. Each call, every endpoint and every setting is in [deploy/README.md](deploy/README.md), and the OpenAPI document is at `GET /v1/openapi.json`. The same directory has a Docker Compose file that binds the service to 127.0.0.1, and its walkthrough sets `MITHRIDATE_SHADOW_MIN_EVENTS=0` too.

### The MCP server and the intel pipeline

```sh
(cd mcp && npm install)    # then register mcp/bin/mithridate-mcp.mjs with an MCP client; mcp/README.md has the exact command
(cd engine && npm run intel -- --report ../data/intel/raw/aa23-144a.html)
```

The MCP key file must have mode 0600 and hold one analyst key, and `MITHRIDATE_URL` must match the service you started. The service was run on Node 25.2.

## From prototype to platform

A full security operations platform needs seven layers; this prototype's core is the third, and the service covers parts of the others.

1. **Collection and data.** Connectors, provenance, normalisation, search, entity resolution, retention and health. Built: EVTX and JSONL onboarding with caps and a mapping view, sensor and source health, and search.
2. **Detection and analytics.** Rule types beyond single events, correlation, risk, intel and coverage. Built: four Sigma correlation types, an entity risk model, coverage by technique, intel to detection opportunities, and the rule algebra.
3. **The immune laboratory.** This prototype: breed, dose, measure, sign.
4. **Operations.** Alerts, investigations, cases, hunts and playbooks. Alerts, cases, hunts, reports and guarded playbooks (run against a Mock EDR) are built.
5. **Release control.** Git review, deployment adapters with read-back, drift, rollback and rule health. Built: a rule library with versions, exceptions, reviews and detections as code to a separate git repository, rule health, rings and two-person approval.
6. **Trust and administration.** SSO, tenant isolation, key separation, transparency, audit and recovery. Built: passkey identity, sessions, people administration, step-up, a witness-cosigned transparency log served by the service, sealed keys and a hash-chained ledger. Platform mode keeps one full service per tenant.
7. **Ecosystem.** APIs, SDKs, content packs and per-recipient revalidation. Built: an MCP server, per-rule exports to six SIEM targets and an OpenAPI document.


<p align="center">
  <img src="docs/assets/mark.svg" width="44" alt="The Mithridate mark, a gold Y whose arms end in two soft loops.">
</p>
