#!/usr/bin/env node
// Writes the Hugging Face Docker Space repository for the public sandbox: a README.md and a Dockerfile, and nothing else.
//
//   node deploy/space/build-space.mjs --commit <40-hex sha> [--repo owner/name] [--space owner/name] [--out <dir>] [--message <text>]
//
//   --commit   required: the commit of the private GitHub repository the Space builds (git rev-parse HEAD after pushing it)
//   --repo     the private GitHub repository (default RithikSumbly/ACM_W_Hack_after_hours_personal)
//   --space    the Space's owner/name, to print its direct address in the README (default: a placeholder)
//   --out      the Space repository to write (default ../mithridate-space.nosync; replaced on every run)
//
// The Dockerfile is deploy/space/Dockerfile with a first stage that fetches that one commit with the token the owner stores as the
// Space secret GITHUB_TOKEN (see remote.mjs). The Space repository holds no source code and no link to the private repository.
// One local commit, no remote, no push, nothing created on Hugging Face.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeRepo } from "./git-out.mjs";
import { DEFAULT_REPO, SHA_RE, toRemote } from "./remote.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const argv = process.argv.slice(2);
const opt = (f) => { const i = argv.indexOf(`--${f}`); return i >= 0 ? argv[i + 1] : undefined; };
const stop = (m) => { console.error(`build-space: ${m}`); process.exit(1); };

const commit = opt("commit");
if (!commit || !SHA_RE.test(commit)) stop("--commit <40-character lowercase hex SHA> is required (the commit of the private repository to build).");
const space = opt("space");
if (space !== undefined && !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(space)) stop("--space must look like owner/name.");
const address = space ? `https://${space.toLowerCase().replace("/", "-").replace(/[._]/g, "-")}.hf.space` : "https://<user>-<space>.hf.space";
const OUT = path.resolve(opt("out") ?? path.join(ROOT, "..", "mithridate-space.nosync"));

const README = `---
title: Mithridate
colorFrom: gray
colorTo: green
sdk: docker
app_port: 7860
pinned: false
license: other
short_description: Rules bred from attacks, proven, approved by two people
---

# Mithridate public sandbox

Mithridate breeds detection rules from attacks, proves each one against normal activity, and releases it only with the approval of two different people. This Space runs the real service with demo people so you can try the whole flow.

It is a public sandbox: try anything as any of the demo people. Everything in it is made up, and it starts fresh every two hours. Please use made-up data.

Open it in its own tab at ${address}, outside the huggingface.co page.
`;

const dockerfile = toRemote(fs.readFileSync(path.join(HERE, "Dockerfile"), "utf8"), { repo: opt("repo") ?? DEFAULT_REPO, commit });
const r = writeRepo({ out: OUT, root: ROOT, marker: "mithridate-space.json", message: opt("message") ?? "Mithridate public sandbox: Space repository", files: { "README.md": README, Dockerfile: dockerfile + (dockerfile.endsWith("\n") ? "" : "\n") }, fail: stop });
console.log(`Space repository: ${OUT}\n  one commit ${r.head.slice(0, 12)} on main, files: ${r.files.join(", ")}, no remote. Not pushed.\n  Builds commit ${commit}; needs the Space secret GITHUB_TOKEN.`);
