# Judge questions

The hardest questions a security-engineer judge is likely to ask (nineteen, including the five added for the five-minute pitch), each with an honest answer and the file that backs it. Short versions are on the deck's reference slides (keys in `deck/CUE.md`); these are the long versions.

Read every fresh-variant figure beside the cross-procedure one: rules bred from one file caught 76 <!-- num: bench.second_sample_caught --> of 558 <!-- num: bench.second_sample_events --> events of other files of the same technique.

Numbers are from engine 0.4.2, seed 1, bench of 30 November 2026 03:27 UTC, read from `docs/numbers.md` (refreshed 30 November 2026). Each carries its key in a comment so a refresh after a later bench is mechanical: run `node docs/regenerate.mjs` and replace from `docs/numbers.json`.

## 1. Who decides an event was an attack? You say it detects the unseen.

It does not decide that on its own today, and we say so. The trigger is an incident that no existing rule caught. On the command line and in the browser, someone hands Mithridate the events of the incident. The service also opens a response by itself when the novelty score flags an event no rule catches, and an analyst can report any other events as an incident.

Novelty on its own is weak. At a 1% benign alert rate it flags 2 <!-- num: innate.v3_missed_1 --> of the 79 <!-- num: innate.missed_total --> attack events SigmaHQ misses, and 49 <!-- num: innate.v3_missed_5 --> at 5%. Beside it, the cross-procedure figure: rules bred from one file caught 76 <!-- num: bench.second_sample_caught --> of 558 <!-- num: bench.second_sample_events --> events of other files of the same technique. So novelty ranks the events of an incident and explains each one; in practice an analyst, an EDR alert or an incident report names the incident, and Mithridate writes and proves the rule that would have caught it. "Unseen" means unseen by this organisation's rules.

Files: README.md "How it decides" and Known limits ("Novelty alone is weak"); the curve in `engine/out/bench.md`; `server/src/scoring.ts`.

## 2. Can an attacker game it?

Four ways a judge usually means it, in order of how worried we are.

- **Poisoning self.** If self is your own history and an attacker was already in it, their behaviour becomes normal and any candidate that matches it dies. This is the real risk of negative selection on production data, and we have not built a defence beyond these: SigmaHQ (or your existing rules) keeps running beside Mithridate, every rule starts in shadow, and self in this build is a fixed, provenance-labelled lab baseline. A production build would need a vetted baseline window and a review of what self kills.
- **Text aimed at a model.** Log fields are data. Since engine 0.4.0 every field, and the fields joined, is scanned for text addressed to a model, chat-template tokens and hidden or look-alike characters, also after Base64, hex and percent-encoding are decoded; findings become evidence for a rule. The scanner is a pattern list, and its patterns were written knowing the security review's examples: on a later set of 15 written after the change it still misses 4 (French, ROT13, reversed text, an override line with no imperative). <!-- src: BUILD_LOG.md "Engine builder, round 4" --> On a newer set of 16 written by the third security pass, 0.4.1 still misses 9, and so does 0.4.2 (re-run) (compressed payloads, hex with spaces, look-alike letters outside its table, reversed text, ROT13, paraphrase). <!-- src: BUILD_LOG.md "Engine builder, round 5" --> That does not reach a verdict: no model ran in the bench, and selection, metrics, the gate and the signature are code that never reads log text as instructions.
- **Hiding the payload behind a decoy.** Before engine 0.4.0, a more novel benign event sent beside the attack took the only breeding slot and the payload was never bred. Now every antigen group of an incident is bred (up to eight), and a test sends a recorded payload with a decoy in either order: the payload gets the rule it gets alone. In the bench, 15 <!-- num: grp.multi --> files have more than one group.
- **Teaching it garbage through the dose.** A dose that is no longer the same attack (it drops a defining token, or changes the binary) is refused: nothing is bred, signed or remembered. The relatedness check is in code.
- **Evading the bred rule.** Possible, and printed. A rule can pass the gate with one mutation family at 0, as long as it catches at least 70% <!-- num: gate.mutant_recall --> of all variants; the certificate shows the family at 0 and the ADS document lists it as a blind spot. A dose learns an evasion only if it falls in one of the 11 <!-- num: fam.count --> named families; a trick outside them is learned from the visitor's line alone.

Files: `engine/src/inject.ts`, `engine/src/respond.ts` (`partitionIncident`), `engine/test/round4.test.ts`, `engine/src/relate.ts`, `engine/src/dose.ts`, `engine/src/gate.ts`, `engine/gate.config.json`, README Known limits.

## 3. Your demo rule is bitsadmin plus "/transfer". Isn't that just SigmaHQ's rule without the spaces?

Largely, yes, and that is how we pitch it: it repaired the rule an evasion walked past, and proved the repair. On engine 0.4.2 the rule bred on the tab variant is unchanged from 0.3.0: `CommandLine|contains: /transfer` and (`OriginalFileName: bitsadmin.exe` or `CommandLine|contains: bitsadmin`). <!-- num: variant.rule_cell --> SigmaHQ's four <!-- num: crack.parent_rules (deck/LEDGER.md) --> rules look for " /transfer " with the spaces, so a tab silences them. The tab is one of 4 <!-- num: cmp.slipped --> like-for-like variants that slipped past every SigmaHQ rule; answered as a new incident, its rule caught 56 of 57 <!-- num: bench.variant_ours_caught, bench.variant_tested --> further variants, SigmaHQ 9. <!-- num: bench.variant_sigmahq_caught -->

Two honest caveats. It is broad: legitimate `bitsadmin /transfer` in a real fleet (installers, update scripts) would fire it, and the lab baseline happens to contain none, which is exactly why production self matters (question 7). README Known limits says this in so many words, and every certificate now states that its self is the public lab corpus. And it is one incident; across files, rules bred from one file caught 76 <!-- num: bench.second_sample_caught --> of 558 <!-- num: bench.second_sample_events --> events of other files of the same technique (13.6%, both halves), 74 of 509 <!-- num: gen.b_caught, gen.b_total --> (14.5%) on the half no tuning choice looked at. One incident teaches one behaviour.

Where it is more than a repair: on 13 files <!-- num: bench.gap_files --> SigmaHQ misses part of the attack, and there the released rules add coverage SigmaHQ has nowhere in the process tree on 10 trees (140 to 150 of 165). <!-- num: tree.gap_sigmahq, tree.gap_union, tree.gap_total -->

Files: `engine/out/bench.json` `rows[?variant].variant.rule`; `engine/out/bench.md`; README Proof.

## 4. Do your "variants" really run the same on Windows?

By construction, not by replay. Each of the 11 families is limited to edits Windows parses the same way, with the reason in code: CommandLineToArgvW and cmd.exe whitespace rules, cmd.exe caret parsing outside quotes (cmd.exe only), PowerShell's switch prefixes and dash characters, Base64 of UTF-16LE for `-EncodedCommand`, case-insensitive paths and switches, and so on. The quote family is applied only to the programs W. Beukema measured accepting it in 2021, never to PowerShell or cmd.exe. A family that cannot apply without changing behaviour is skipped with the reason recorded. None of the families was replayed on a Windows host; that is the first item of work after the event.

Files: `FAMILY_REASONS` in `engine/src/mutate/index.ts`; README "The 11 mutation families"; Known limits.

## 5. The gate rejects any rule that hits the holdout. Isn't your holdout a validation set, and your zero selection?

Structurally, yes, and the bench says so: the released rules' zero is by construction, so the claim we make is the bound, not the zero. Two facts make it less bad than it sounds. The winner is chosen without reading the holdout: the code throws if any stage other than the experiment reads it. And in this bench no rule was rejected for a holdout hit: all 26 <!-- num: holdout.bred_rules --> bred rules, the 11 released and the 15 <!-- num: holdout.comparison_rules --> like-for-like comparison rules, hit 0, <!-- num: holdout.bred_hits --> so selection on the holdout removed nothing. Engine 0.4.0 also breeds every later antigen group of an incident: of 56 <!-- num: grp.later --> later groups, 24 <!-- num: grp.later_shadow --> were released with 0 <!-- num: grp.later_released_holdout --> holdout hits, and the 14 <!-- num: grp.later_reject --> later rejections, like the file-level ones, carried no rule. The only later-group holdout hits in the bench (2 events) came from a group SigmaHQ already catches, bred for comparison and never deployed. <!-- src: engine/out/bench.json summary.groups.laterBredHoldoutHits -->

Related, and worth saying before a judge finds it: the gate's measured checks rejected no bred rule in this bench. The 2 file-level rejections <!-- num: bench.verdict_reject --> were files whose command lines carry nothing to anchor a rule, and the README now says so next to the verdicts. Candidates do die, during selection, on contact with benign training events; that is where the culling happens.

Files: `engine/src/experiment.ts` (the guarded holdout read), `engine/gate.config.json` (`holdoutHitsMax: 0`), `engine/out/bench.json` `summary.headline.holdout.note`, `rows[?verdict=='reject'].reasons` and `rows[].groups`; `docs/fill_numbers.mjs` stops the README build if a rejected response ever carries a rule.

## 6. What happens to false positives at fleet scale?

The measured statement is: 0 hits on 6,313 <!-- num: bench.holdout_events --> held-out events from 3 <!-- num: manifest.holdout_hosts --> lab hosts, which bounds each rule's rate below 4.8 per 10,000 events <!-- num: manifest.holdout_bound_10k --> at 95% confidence. That bound is loose. As plain arithmetic on an assumed volume, a fleet that logs a million process events a day could see up to about 475 hits a day from one rule before the bound is violated. Nobody should enforce on that, and the product does not let you: rules start in shadow, which records what they would catch with alerting off; canary alerts for a chosen host group; enforce needs a signed approval from a second person after at least an hour in canary. Every clean event in shadow tightens the bound with no change to the code.

For scale on the same events, SigmaHQ's 1,133 <!-- num: sigmahq.medium_plus_rules --> rules at medium level or higher hit 30, <!-- num: bench.holdout_sigmahq_medium_plus --> 9 of those rules firing: broad rules against narrow ones, so read it as scale, not a win.

Files: README Proof and Enterprise controls; `server/src/canary.ts`, `server/src/service.ts`; `data/README.md` caveat 1.

## 7. Your "self" is 6,141 events from 4 lab machines. Why trust anything learned against it?

You should trust the method, not the baseline. Self is 6,141 <!-- num: manifest.benign_train --> events from 4 <!-- num: manifest.train_hosts --> donated lab hosts (clean installs with normal software and basic use), split by host from a holdout of 6,313 from 3 others. Unique does not mean diverse: many events differ only by a counter. The only licence-clean real benign Sysmon source we found yields about 12.5k events after deduplication; a candidate benign dataset was rejected because its rows were generated, not captured.

The consequence is visible in our own key moment: the rule `CommandLine|contains|all: AntiSpyware, Defender` passed because no command line in the lab matches it; fleet scripts that manage Defender settings might. The fix is the product's own design: the service reads self from `MITHRIDATE_CORPUS_DIR`, so a team points it at its own history. There is no import tool for SIEM exports yet. Since engine 0.4.0 every certificate states its self: the bench and key-moment certificates say it is the public lab corpus, not the deploying organisation's telemetry, and to review canary hits before enforce.

Files: `data/README.md` "Honest caveats"; `data/corpus/manifest.json`; README Known limits.

## 8. Why not Panther, Cotool or CrowdStrike's rule agent?

They are ahead on what matters most in production. Panther's AI writes detections with test cases behind human approval, and its Data Replay runs a rule over the customer's own logs from the last 15 days, up to 20 GB, before it is enabled: a larger and more real false-positive check than 6,313 lab events. Cotool investigates alerts and writes and tunes detections with human approval for real customers. CrowdStrike's agent "generates, validates, and optimizes" correlation rules on far broader telemetry.

What Mithridate adds: the trigger is the incident no rule caught; each rule is dosed with behaviour-preserving variants of that attack with a family held back before release; and the experiment is a signed certificate anyone can re-run outside the vendor. None of the three documents mutation testing against evasion. These are complements: Mithridate's evasion test belongs in front of a Data Replay, not instead of it.

Files: README "Against the field"; `research/02-prior-art.md`; `BAR.md`.

## 9. Why not AMIDES? It is from the very paper you cite.

AMIDES (Uetz et al., USENIX Security 2024) is the closest academic work and generalises better than we do today. It learns from SIEM rules and known-benign events to spot evasions of those rules in general, was measured on four weeks of events from a large enterprise network, caught a majority of more than 500 hand-crafted evasions with no false alerts, and is open source.

The difference is the output. AMIDES adds a classifier beside the rules. Mithridate produces a new readable Sigma rule per incident, with its own variant test, a held-out family and a certificate, that drops into any Sigma toolchain and that an engineer can read and veto. A team could run both.

Files: README "Against the field"; `docs/numbers.md` (the AMIDES claims, checked against the abstract on 30 November 2026).

## 10. Why not Darktrace? They have owned "immune system" for a decade.

Darktrace learns each customer's own normal activity and responds across network, cloud and email at scale; it is far ahead on breadth and on learning from real history. We do not compete on the word. Our difference is the artefact: a portable Sigma rule for each incident, with the experiment that admitted it. Darktrace's product page describes its responses and names no rules. The immunology here is the algorithm you can watch (negative selection against self, maturation against variants, memory with provenance), not a brand.

Files: README "Against the field"; `research/00-verdict.md`.

## 11. What does the AI actually do?

The learning is an evolutionary search written in code, the immune proposer: it builds candidate rules from the incident's most foreign values, kills them on contact with benign events, and matures them on variants. It needs no language model and every number in the README, the deck and this file was produced with the model off (the bench certificates record `model: none`).

A model can be added as a second proposer (Anthropic or Ollama, by environment variable; `MITHRIDATE_PROPOSER=off` forces it out). Incident fields reach it as length-capped strings inside a data block; every value it proposes must already appear in the incident, or the proposal is rejected and logged; its rationale is stored as unverified. It never grades. It has not been measured, so we make no claim for it.

Files: `engine/src/proposers/immune.ts`, `engine/src/proposers/model.ts` (validation from line 85), README "How it decides".

## 12. What does it cost to run, and where does the data come from?

Cost: one laptop, no model calls, so no per-incident bill. Timings were measured while other builds ran on the same machine. In the benchmark: 1,010 ms <!-- num: bench.context_ms --> once per run to fit the baseline and compile the 1,193 <!-- num: manifest.rules --> SigmaHQ rules, then 777 ms <!-- num: bench.median_response_ms --> median per file's response, every antigen group included (engine 0.3.0 bred one group and took 431 ms); the whole benchmark runs in 119.9 s. <!-- num: bench.total_s --> A single response run on its own also pays the timed pass of the whole SigmaHQ ruleset over the holdout for the runtime check, which the benchmark pays once: the key moment took 3,389 ms <!-- num: key.response_ms --> to a signed certificate, of which 2,783 ms <!-- num: key.ruleset_pass_ms --> is that pass, after 1,060 ms <!-- num: key.context_ms --> of setup. A visitor's dose evaluates in 0.51 ms <!-- num: dose.warm_median --> median. The laptop is TODO-OWNER (name it).

Data: all Windows Sysmon Event ID 1, all real captures, nothing synthetic. Normal activity from NextronSystems/evtx-baseline v0.8.5 (Apache-2.0). Attacks from splunk/attack_data (Apache-2.0; 356 <!-- num: manifest.splunk_events --> events) and OTRF Security-Datasets (MIT; 10 <!-- num: manifest.otrf_events --> events): 366 <!-- num: manifest.attack_events --> attack events across 16 <!-- num: manifest.techniques --> ATT&CK techniques, lab runs of Atomic Red Team, Empire and Covenant, none from a real intrusion. Each attack file was selected from a larger log by a regex recorded in the manifest. Rules: SigmaHQ process creation at commit ddf1d4f, DRL 1.1. Every file has its source URL, licence, SHA-256, count, labelling rule and caveats in the manifest, and `cd data && uv run build.py` rebuilds it all. Upstream rows with placeholder hosts and hashes were removed.

Files: `engine/out/bench.json` `summary.timing`; `docs/key-moment/run.log`; `data/corpus/manifest.json`; `data/README.md`.

## 13. Is the console real, or a mock-up over canned data?

Real. `deploy/demo/run.sh` starts the real service on loopback with scratch keys made by its own `keys create`, replays a recorded attack through the real sensor CLI, and the console reads the service only through its public API (`/v1/`), streaming each response over the same event stream an integration would use. Nothing on the stage is scripted: the behaviours, candidates, doses and gate lines come from the engine's own trace frames, and each behaviour's name is read from the bred rule's conditions. The two-person refusal on Rings is the service's 403 in its own words; the console cannot get around it. Replay an attack runs the same sensor CLI on another recording; the events the existing rules catch end known and the rest are handed in by the analyst, as the page says.

What it is not: a deployment. The page never holds a key, and people sign in with passkeys. Demo mode is the exception: it switches seeded people without sign-in, says so in a banner on every page, and runs only on loopback outside production. It was checked end to end in headless Chrome (zero console errors; no key in any log; nothing listening and no keys left after Ctrl-C), not in Safari or Firefox, and without sound.

Files: `deploy/demo/README.md`, `console/vite.config.ts` (the loopback call and replay endpoints), `console/src/behaviour.ts`; README "The operator console".

## 14. How is this different from Google SecOps' Detection Engineering Agent?

Google documents the agent as a Pre-GA preview that runs from an MCP-capable AI client such as Claude Code. It builds detection opportunities from threat-intel text, generates synthetic UDM events, checks whether the rules already in the instance fire on them, and drafts YARA-L only for the uncovered ones, with an analyst approving or rejecting each draft. It needs ingested logs from one of the source types its docs list (CrowdStrike EDR, Microsoft Defender for Endpoint, SentinelOne, Windows Defender ATP, Zscaler DNS, Workspace, Okta, Office 365). Drafting, simulation and coverage checking are table stakes now, and we do not claim them as new.

Where Google is ahead: threat-intel reports as input, log sources across EDR, identity, DNS and SaaS, and a production platform with customers. Mithridate reads one slice, Windows process creation, from public lab hosts.

Where Mithridate is ahead, on what their docs state: Google's agent drafts a rule when nothing fires on a simulated attack. Mithridate also measures each rule against real normal activity it never trained on and against attack variants it held back, signs that evidence, releases through shadow, canary and enforce, needs two people before anything blocks, keeps a verifiable ledger, writes vendor-neutral Sigma with six SIEM exports, and runs offline. Their docs do not describe false-positive testing on historical or benign data, testing on variants, staged rollout, two-person approval, signing or an audit trail. That is a statement about their docs, not about their product.

An agent interface is built: an MCP server (11 tools) so any MCP client, such as Claude Code, can drive the loop, with the AI able to propose rules and never to approve them. An intel-to-proven-rules pipeline is also built (report, opportunities, simulated Sysmon events, SigmaHQ coverage and whether it survives variants, then bred and measured rules); two CISA advisories were processed, the simulated events are synthetic and never count as benign evidence, and imported rules enter shadow only.

Sources: https://docs.cloud.google.com/chronicle/docs/secops/agentic-detection-engineering; https://cloud.google.com/blog/products/identity-security/introducing-the-emerging-threats-center-in-google-security-operations (13 November 2025, "available today for licensed customers"). Files: README "Against the field" and `research/02-prior-art.md`.

## 15. Is the "immune system" real, or a metaphor?

Both, and we keep them apart. The words are a metaphor for a mechanism we can point at in code. Self is a baseline of normal activity from lab hosts, and a candidate rule that fires on it is destroyed (negative selection). Survivors are dosed with variants of the attack, which are the mutation families (maturation). The winner is graded once, on a held-out family and on hosts it never saw. Accepted behaviours are remembered with their provenance. Each of those is a function with tests, and each leaves a number in the certificate. What the metaphor does not give us is any claim about adaptive behaviour in production: nothing here has learned from a live fleet, and a rule bred on one recording does not generalise to other procedures (read the cross-procedure figure at the top of this file beside every fresh-variant figure).

Files: README "How it decides"; `engine/src/` (the proposers, the gate, the mutation families).

## 16. What is real in the demo, and what is mocked?

Real: the service, the sensor CLI, the engine, the console, the two-person rule, the signed certificate, the hash-chained ledger and the transparency proof, all started by `deploy/demo/run.sh` on one machine. The attack is a recorded lab capture replayed through the real sensor.

Labelled as a stand-in: the people (demo mode switches between seeded people, with a banner on every page, and the passkey confirmation is the demo's own, recorded in the ledger as method demo; `--passkeys` runs real sign-in), and the EDR. The EDR is a Mock EDR that the demo script starts beside the service; it protects nothing and only records the isolate and release calls a playbook sends. There is no connection to a real EDR, so how the guard rails (two approvers, read-back after each step, kill switch) behave against a real product is untested. The normal activity is a lab baseline, not a customer's.

Files: `deploy/demo/README.md`; `server/tools/mock-edr/`; README "Guarded automation" and Known limits.

## 17. Does it work for several customers at once?

Built, off by default, and thinly measured. Platform mode (set `MITHRIDATE_TENANTS_DIR`) gives each tenant one complete copy of the service: its own database, signing key, ledger, features and workers, behind a front server that picks the tenant from the credential only. A request that reaches for another tenant gets a 404, and the platform operator can suspend and resume tenants and is trusted to bootstrap one (first keys and the first admin invite, while it has no people), after which the plane is refused; it cannot mint approver or admin keys. That is the shape a managed provider needs, one tenant per customer. What we have not done: a witness per tenant (one process is one failure domain for every tenant in it), a load test (memory was measured once, on one run), or any production use.

Files: README "Platform mode (tenants)" and its limits; `server/src/platform/README.md`.

## 18. How is it secured, and who can hurt it?

The design choice is that selection, every metric, the gate and the signature are deterministic code, so text in an incident cannot talk the system into anything; text that addresses an AI is flagged and kept as evidence. People sign in with passkeys, an approval needs a fresh passkey confirmation bound to that rule's hash, enforce needs a second person, and API keys are refused for approval once any person exists. Certificates and approvals are signed; the ledger is hash-chained; a witness cosigns the transparency log. The MCP server can propose and cannot approve or enforce.

What is weak, from the README's own limits: the scanner for prompt injection is a pattern list and some phrasings still pass; the worker that signs certificates has network access and a compromised worker could sign a certificate for rule text of its choosing; a witness on one host under one user is not independent; there is no SSO or SAML, no SOC 2, ISO 27001 or FedRAMP certification, and no production run. Someone who can write the database and read the ledger key is out of scope.

Files: README "Known limits" and "Enterprise controls"; `mcp/README.md`; `server/src/auth.ts`.

## 19. What did you not test?

From the README, in plain words. No production telemetry and no live connectors; the normal activity is four lab hosts for self and three for the holdout. One slice of telemetry: Windows process creation. The variants were built to be edits Windows parses the same way, but none was replayed on a Windows host. No vendor SIEM was run for the exports: they were checked on this repository's own evaluators. The optional language-model proposer has not been measured, and every number comes from runs with it off. The Mock EDR is a mock. The console was checked in headless Chrome, without sound, and the passkey flow with virtual authenticators, not a hardware key. The Docker image was never built, and only Node 25.2 was used although the stated minimum is lower. We can say these in one breath, and the deck says the first of them on its own slide.

Files: README "Known limits"; deck slide "Measured on public lab hosts. Production needs your history."

