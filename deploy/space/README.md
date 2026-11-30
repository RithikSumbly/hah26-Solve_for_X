# The public sandbox (a Hugging Face Docker Space)

A copy of the demo that anyone with the link can use: an analyst, two approvers, an admin and a viewer, the real two-person flow, the real service. It is built for a Hugging Face Docker Space, but it is only a Node program and runs anywhere.

Everything in it is made up, and it starts fresh every two hours (set `MITHRIDATE_SANDBOX_RESET_HOURS`). Open the Space in its own tab at its address (`https://<owner>-<name>.hf.space`), outside the huggingface.co page, where the console's cookies and frame policy apply.

## What runs

`start.mjs` runs `deploy/demo/demo.mjs --sandbox` as a child process: the service on `0.0.0.0:7860` with `NODE_ENV=production`, the transparency witness and the Mock EDR on loopback, four demo people plus a viewer, and the recorded attack replayed so the console has data. You pick a person from the demo roster (demo mode); each has a real session, and the service enforces a step-up for approvals and the two-person rule. Every N hours `start.mjs` sends SIGINT to its own child by process id, waits for a clean stop and starts a new one. The scratch directory is under the system temp directory and holds the database and throwaway keys; the child deletes it on every stop. Each reset starts fresh. For the tens of seconds between a stop and the next ready, the address shows the platform's page.

The public origin is `https://$SPACE_HOST` (Hugging Face sets `SPACE_HOST`); without it, `http://localhost:7860`. `--port` or `MITHRIDATE_SPACE_PORT` changes the port. `MITHRIDATE_SPACE_CYCLE_SECONDS` shortens the reset period for a test (the banner then still shows the hours).

## The guardrails (MITHRIDATE_SANDBOX=1)

| Guardrail | How |
|---|---|
| Demo mode off loopback | Allowed only with `MITHRIDATE_SANDBOX=1` and `MITHRIDATE_F_IDENTITY_DEMO=1` together. The sandbox without demo mode does not start; demo mode on a public bind or in production without the sandbox flag is refused exactly as before. |
| Notice on every page | Every HTML page the service serves (sign-in, console, API docs) starts with: "Public sandbox: try anything as any of the demo people. It starts fresh every N hours (next at HH:MM UTC). Please use made-up data." |
| No outbound network | A webhook address is refused at start; `POST /v1/webhooks/test` answers 403 `sandbox_no_outbound`; playbooks talk only to the bundled Mock EDR on loopback; the transparency witness must be on loopback; the intel run takes the report text in the request and never fetches its address. |
| Limits | Request body 512 KiB; 500 events a request; 600 requests a minute per person; 600 a minute per address on public routes and 10 failed key checks a minute per address; 6,000 requests a minute per address across the API; upload 5 MiB in chunks of at most 1 MiB, 20,000 imported events; 20,000 events a minute and 8 MiB a minute per key; 64 open streams (4 per key); database 256 MiB. Data handed in (events and uploads): 16 MiB at first and 8 MiB an hour from one address, 96 MiB at first and 48 MiB an hour from everyone together, then a clear 429 `sandbox_budget` with the wait. If the database still passes its cap, the sandbox resets itself about 15 seconds later instead of waiting for the next planned reset (the banner says so), and writes `service.sandbox_reset_early` first. Request bodies must arrive within 60 seconds and may not stall for 30. Each can be lowered with its own setting. |
| Real client address | `MITHRIDATE_TRUST_PROXY=1` reads `X-Forwarded-For` only when the connection comes from a trusted proxy: `MITHRIDATE_TRUSTED_PROXIES` (addresses or CIDR ranges), which in the sandbox defaults to the private, loopback and link-local ranges, where a hosting proxy sits. The client is the right-most entry that is not itself a trusted proxy, so two proxies in a row still name the visitor, and entries a visitor writes on the left are never used. Someone who reaches the port directly is counted by their own address, whatever the header says. Without `MITHRIDATE_TRUST_PROXY` the header is ignored. |
| Platform mode | Refused with the sandbox. |
| EVTX | JSONL import works. EVTX import uses the Python parser (`uv` and the `data/` environment) and answers 422 `not_available_in_sandbox` where it is absent. |
| Ledger | At start the service writes a security entry, `service.sandbox_started`, with the reset period and the limits. |

## Building and publishing

Each Space repository holds a `README.md` and a `Dockerfile` and no source code. The Dockerfile fetches the code at build time from the private GitHub repository, at one pinned commit, with a read-only token that the owner stores as a Space secret.

```sh
git push                                                                  # the private repository must contain the commit to build
node deploy/space/build-space.mjs --commit "$(git rev-parse HEAD)" --space <owner>/<space>
node deploy/space/build-site.mjs  --commit "$(git rev-parse HEAD)"
```

- `build-space.mjs` writes `../mithridate-space.nosync`: the Space front matter and a short README, and `deploy/space/Dockerfile` with a first stage `src` (see `remote.mjs`) and every `COPY` from the build context rewritten to read from that stage. `--commit` (a 40-character SHA) is required. `--repo` changes the GitHub repository (default `RithikSumbly/ACM_W_Hack_after_hours_personal`); `--space` puts the Space's direct address in the README.
- `build-site.mjs` writes `../mithridate-site.nosync` for the story site: a build stage runs `npm ci` in `engine/` and `site/` and `npm run build` in `site/` (type check, vite build, number check), and the final stage holds only `site/dist` and `static-server.mjs` (no dependencies, port 7860, user 1000).
- Each directory gets one local commit and no remote. Neither script pushes or creates anything on GitHub or Hugging Face.

The owner's two steps:

1. On GitHub, create a fine-grained personal access token whose only repository is the private one and whose only permission is Contents: read-only.
2. In each Space's settings, add it as a secret named `GITHUB_TOKEN`. Then create a Docker Space and push the directory.

How the token stays out: the Dockerfile mounts it with `RUN --mount=type=secret,id=GITHUB_TOKEN,mode=0444,required=true`, so it exists only inside that one step. It is read from `/run/secrets/GITHUB_TOKEN` and handed to `git fetch --depth 1` as an `http.extraHeader` (basic auth, user `x-access-token`) through environment variables of that one command. It is never in a URL, an ARG, an ENV, a command line or a file in an image layer, and `.git` is deleted before the stage ends. Only the `src` stage handles it, and the later stages copy files from it. The build fails with a plain message when the secret, the commit or the repository name is missing or malformed. To build another version, push it and run the script again with the new commit. `node --test deploy/space/remote.test.mjs` tests the transformation.

The image is built by the Space (Node 25 slim, user 1000, port 7860); this project does not build it locally. To try the sandbox without Docker, from the repository root (after `npm ci` in `server/`, `engine/`, `transparency/` and `console/`, and `npm run build` in `console/`): `node deploy/space/start.mjs --port 9181`. To try the site server: `npm run build` in `site/`, then `node deploy/space/static-server.mjs --dir site/dist --port 9201`.
