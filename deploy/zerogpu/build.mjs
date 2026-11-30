#!/usr/bin/env node
// Writes the Hugging Face ZeroGPU Space repository for the public sandbox: README.md, app.py, requirements.txt, packages.txt,
// and nothing else.
//
//   node deploy/zerogpu/build.mjs --commit <40-hex sha> [--repo owner/name] [--space owner/name] [--out <dir>] [--message <text>]
//
// app.py fetches that one commit of the private repository at start-up with the Space secret GITHUB_TOKEN. The Space repository
// holds no product code. One local commit in --out (default ../mithridate-zerogpu.nosync; replaced on every run). No remote, no push.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeRepo } from "../space/git-out.mjs";
import { DEFAULT_REPO, SHA_RE } from "../space/remote.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");
const argv = process.argv.slice(2);
const opt = (f) => { const i = argv.indexOf(`--${f}`); return i >= 0 ? argv[i + 1] : undefined; };
const stop = (m) => { console.error(`build-zerogpu: ${m}`); process.exit(1); };

const commit = opt("commit");
if (!commit || !SHA_RE.test(commit)) stop("--commit <40-character lowercase hex SHA> is required (the commit of the private repository to build).");
const repo = opt("repo") ?? DEFAULT_REPO;
if (!/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(repo)) stop("--repo must look like owner/name.");
const space = opt("space");
if (space !== undefined && !/^[A-Za-z0-9._-]+\/[A-Za-z0-9._-]+$/.test(space)) stop("--space must look like owner/name.");
const address = space ? `https://${space.toLowerCase().replace("/", "-").replace(/[._]/g, "-")}.hf.space` : "https://<user>-<space>.hf.space";
const OUT = path.resolve(opt("out") ?? path.join(ROOT, "..", "mithridate-zerogpu.nosync"));

const requirements = fs.readFileSync(path.join(HERE, "requirements.txt"), "utf8");
const gradio = /^gradio==([0-9][0-9A-Za-z.]*)$/m.exec(requirements)?.[1];
if (!gradio) stop("requirements.txt must pin gradio with ==.");

const README = `---
title: Mithridate
colorFrom: gray
colorTo: green
sdk: gradio
sdk_version: ${gradio}
app_file: app.py
pinned: false
license: other
short_description: Rules bred from attacks, proven, approved by two people
---

# Mithridate public sandbox

Mithridate breeds detection rules from attacks, proves each one against normal activity, and releases it only with the approval of two different people. This Space runs the real service with demo people so you can try the whole flow.

It is a public sandbox: try anything as any of the demo people. Everything in it is made up, and it starts fresh every two hours. Please use made-up data. The story behind it is at /story/.

Open it in its own tab at ${address}, outside the huggingface.co page.
`;

const app = fs.readFileSync(path.join(HERE, "app.py"), "utf8");
if (!app.includes('COMMIT = "__COMMIT__"')) stop("app.py has no COMMIT placeholder.");
const appOut = app.replace('COMMIT = "__COMMIT__"', `COMMIT = "${commit}"`).replace(
  'REPO = os.environ.get("REPO", "RithikSumbly/ACM_W_Hack_after_hours_personal")', `REPO = os.environ.get("REPO", "${repo}")`);
const packages = fs.readFileSync(path.join(HERE, "packages.txt"), "utf8");

const r = writeRepo({
  out: OUT, root: ROOT, marker: "mithridate-zerogpu.json", message: opt("message") ?? "Mithridate public sandbox: ZeroGPU Space repository",
  files: { "README.md": README, "app.py": appOut, "requirements.txt": requirements, "packages.txt": packages }, fail: stop,
});
console.log(`ZeroGPU Space repository: ${OUT}\n  one commit ${r.head.slice(0, 12)} on main, files: ${r.files.join(", ")}, no remote. Not pushed.\n  Fetches commit ${commit} at start-up; needs the Space secret GITHUB_TOKEN.`);
