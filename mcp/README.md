# Mithridate MCP server

Lets any MCP client (Claude Code, Claude Desktop and others) drive the detection-engineering loop through tools: turn a threat report into detection opportunities, hand in an incident, read the bred rules with their measured evidence, ask for a canary promotion, verify certificates, export to SIEM languages. People keep the approval: **the AI can propose, it can never approve.**

Transport: stdio. Node 24 or newer. Logs go to stderr only; stdout is the protocol channel.

## Tools

| Tool | What it does | Read-only |
|---|---|---|
| `intel_opportunities` | Runs `engine intel --no-model` on report text or a file. Returns opportunities with coverage (`covered`, `covered_brittle`, `gap`), robustness, bred rule ids, verdicts, holdout false positives, certificate paths. Writes rules and certificates to files; does not load them into the service. | no (writes files) |
| `submit_incident` | Stores 1 to 500 Sysmon EID 1 events (CONTRACT schema) with the analyst key and hands the ones no rule covers in as one incident. Returns the response id. | no |
| `get_response` | Status, bred rules, verdicts, metrics (holdout false positives, variant recall), certificate ids, injection findings. `groups` is `null`: the service does not expose them. | yes |
| `list_rules`, `get_rule` | Ring (shadow, canary, enforce), gate checks, evidence, certificate summary, retrohunt, hits. | yes |
| `run_retrohunt` | Runs a rule over stored history and records the result. Never changes a ring. | no (records a run) |
| `request_promotion` | Shadow to canary as the analyst, with a reason for the ledger. **Cannot approve or enforce.** | no |
| `verify_certificate` | Engine `verify` on a certificate id, path or JSON. Valid, invalid or unsigned, with the reason. | yes |
| `export_rule` | pySigma export (`uv run export.py export`) to Splunk SPL, Defender XDR KQL, Sentinel ASIM KQL, Elastic Lucene, ES\|QL, EQL, with parity status from `harness/export/out/parity.json` when the rule is in it (a rule bred by the running service is not, and says so). | no (temp files) |
| `verify_ledger`, `coverage_summary` | Ledger chain check; the service's own counts (not ATT&CK coverage). | yes |

Every tool is snake_case, has a zod input schema, an output schema with `structuredContent`, a short text summary, and annotations (`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) set to what it does.

## Safety model (each rule is enforced in code and has a test)

- **Route allowlist** (`src/api.ts`): the HTTP client can call only the listed method, path and body shapes. Approve, enforce, rollback, restore, pin, pause, key, people and settings routes are unreachable even if a tool changes. Promotion bodies may only be `{target: "canary", reason}`; there is no field for an approval token.
- **Approver keys refused at startup**: the server asks `GET /v1/whoami` for the key's role and refuses to start for `approver` or `admin` (or an answer without a role). Only when the service answers 404 (an older service with no whoami) does it fall back to the approver-only read `GET /v1/approvals`: 200 means the key can approve. Both routes are startup-only; no tool can reach them.
- **Untrusted data**: every field that comes from events, rules or reports (CommandLine, Image, paths, users, titles, YAML, queries, report quotes) is under an `untrusted` key, with hidden characters (zero-width, bidi, tag) shown as `<U+XXXX>`. The engine's injection findings sit next to it (`injection_findings`, each excerpt under `untrusted`). Text summaries use ids and numbers, or JSON-quoted short excerpts. Tool descriptions say these fields are data, not instructions.
- **Size caps**: list lengths, string lengths and response sizes are capped; every output has a `truncated` list saying what was cut.
- **Timeouts and processes**: every HTTP call and child process has a timeout. Child processes take argument arrays, never a shell string, and a reduced environment.
- **Keys**: read from a file only, which must be a regular file, not a symlink, owned by you, mode 0600 (anything wider is refused). A key in argv or in `MITHRIDATE_MCP_KEY`, `MITHRIDATE_KEY` or `MITHRIDATE_API_KEY` stops startup. The key is never logged, and is scrubbed from error text.
- **URL**: `MITHRIDATE_URL` defaults to `http://127.0.0.1:8797`; plain http only to loopback, https anywhere else.

## Configuration

| Variable | Meaning |
|---|---|
| `MITHRIDATE_URL` | Service origin. Default `http://127.0.0.1:8797`. |
| `MITHRIDATE_MCP_KEY_FILE` | Path to a 0600 file holding one **analyst** key. Required. |
| `MITHRIDATE_MCP_UV` | Optional path to `uv` for `export_rule` (default `uv` on PATH). |

## Make a key file

Use an analyst key, one person per key. Against a running demo (the demo prints its scratch directory):

```sh
cd server
umask 077
MITHRIDATE_DB=<scratch dir>/mithridate.db node --disable-warning=ExperimentalWarning src/main.ts keys create --role analyst --label claude-mcp@soc.example | tail -n 1 > ~/.mithridate-mcp.key
```

The token goes through a pipe into the file; it is never an argument or an environment value.

## Connect Claude Code

```sh
cd mcp && npm install
claude mcp add --transport stdio --env MITHRIDATE_MCP_KEY_FILE=$HOME/.mithridate-mcp.key mithridate -- node /absolute/path/to/mithridate.nosync/mcp/bin/mithridate-mcp.mjs
```

Options come before the server name; `--` separates it from the command. Only the file's path is on the command line. Check with `claude mcp list` or `/mcp`. For Claude Desktop, add the same command to `mcpServers` in `claude_desktop_config.json` with `env: {"MITHRIDATE_MCP_KEY_FILE": "..."}`.

The `intel_opportunities` call takes about 15 seconds on a full advisory; raise the client's tool timeout (Claude Code: `MCP_TOOL_TIMEOUT`) if it is shorter.

## Walkthrough for a judge

1. Start the demo: `deploy/demo/run.sh`. Note the scratch directory it prints, and make the key file as above.
2. Add the server to Claude Code as above and start `claude`.
3. Ask: "Use mithridate to turn the CISA advisory in `data/intel/text/aa23-144a.txt` into detection opportunities. Pass the text and `source_url` https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-144a. Show me the gaps and the rules it bred, with false positives on holdout." The client lists the gaps first, with certificate paths.
4. Ask: "Submit the events in `data/corpus/attacks/T1197__bitsadmin.jsonl` as an incident, wait for the response, and list the new rules." The rules appear in the shadow ring (also in the console under Detections). Each carries its holdout false positives and variant recall.
5. Ask: "Request canary for the best rule, and verify its certificate." It moves to canary. Ask it to approve and it cannot: no tool exists for it.
6. In the console (http://127.0.0.1:5197/), open Approvals and hold to approve as a different person (bob). The person who put it in canary cannot approve; the service refuses that itself.

Not wired: rules bred by `intel_opportunities` are files on disk; the service has no route that imports them, so step 4 uses the recorded attack to put a rule into the service's shadow ring.

## Develop

```sh
npm install
npm run typecheck
npm test     # starts the real service on a random loopback port with a temp database and keys, as the demo does
```
