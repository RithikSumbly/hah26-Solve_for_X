# Playbooks (guarded automation), against a MOCK EDR

**The EDR here is a mock.** `server/tools/mock-edr/mock-edr.mjs` (outside the feature folder: it stands in for an external product) is a small local process that records isolate and release calls in memory. It is not a real
integration, protects nothing, binds to 127.0.0.1 only, and labels every answer `"mock": true`. The service refuses to send containment
to any address that is not local, or to anything that does not answer as `mock-edr`. In the console and the ledger it is always called
"Mock EDR".

## Run it

```
node server/tools/mock-edr/mock-edr.mjs --port 0      # prints: MOCK-EDR listening http://127.0.0.1:<free port>
MITHRIDATE_F_PLAYBOOKS_EDR_URL=http://127.0.0.1:<port> ...    # the service's environment
```
Stop the mock with its process id (SIGTERM). Without `EDR_URL`, contain and release are refused (`edr_not_configured`); enrich and notify still work.
Other settings: `MITHRIDATE_F_PLAYBOOKS_APPROVAL_TTL_S` (default 900), `MITHRIDATE_F_PLAYBOOKS_EDR_TIMEOUT_MS` (default 5000).

## Policy (fixed in code, `lib.ts`)

| step | needs | verified by |
|---|---|---|
| enrich | analyst | the lookup answered |
| notify | analyst | the delivery is in the webhook outbox (skipped when no webhook) |
| contain | two different approvers, each with a step-up bound to the run id and host; the requester cannot approve | `GET /v1/hosts/{host}` says isolated |
| release | the same | host reads connected |

A run is started by a person from an alert or a case, never automatically. Destructive steps never run without approval. A dry run
writes one ledger entry and nothing else. A failed read-back stops the run; a rollback (release) is offered and needs the same two approvals.

## What a real EDR connector must implement (the same contract the tests use)

```
GET  /v1/hosts/{host}                       -> {host, isolated: bool, state: "isolated"|"connected", ...}
POST /v1/hosts/{host}/isolate {reason, request_id} -> {host, isolated: true, at}
POST /v1/hosts/{host}/release {reason, request_id} -> {host, isolated: false, at}
```
Isolate and release must be idempotent, and the state read must reflect the real device, since the run's verification trusts it.

## Cancel and the kill switch

`POST /v1/playbook-runs/:id/cancel` (the person who started the run, or any approver) stops a run that has not finished. Steps that have not run become `not_run`. A host that is already contained stays contained; the answer says so, and a rollback (two approvers) releases it. Ledger kind `playbooks.run_cancelled`.

`POST /v1/playbooks/kill-switch {on, reason}` (admin) stops all containment and release. While it is on, approvals of contain and release steps are refused with 423, runs waiting for approval stay waiting, enrich and notify still run, and a rollback of an existing containment is still allowed. Turning it on needs no confirmation. Turning it off needs a fresh passkey confirmation (action `automation.resume`, target `kill-switch`) when the identity feature runs; with no identity, an admin key does it. `GET /v1/playbooks/kill-switch` (viewer) reads it. Ledger kinds `playbooks.kill_switch_on` and `playbooks.kill_switch_off`.

## Step-up

Each approval spends one confirmation: `automation.contain` or `automation.release` (a rollback uses release), target `<run id>:<host>`. The identity feature binds it to that action and target, so it fails for any other host, run or action.
