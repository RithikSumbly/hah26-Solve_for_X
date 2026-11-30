#!/usr/bin/env node
// Writes the story site as a Hugging Face Docker Space repository: a README.md and a Dockerfile, and nothing else.
//
//   node deploy/space/build-site.mjs --commit <40-hex sha> [--repo owner/name] [--out <dir>] [--message <text>]
//
// The Dockerfile fetches that one commit of the private repository with the Space secret GITHUB_TOKEN (see remote.mjs), runs the
// site build in site/ (type check, vite build, number check), and serves site/dist with deploy/space/static-server.mjs on 7860 as
// user 1000. One local commit in --out (default ../mithridate-site.nosync; replaced on every run). No remote, no push.
import path from "node:path";
import { fileURLToPath } from "node:url";
import { writeRepo } from "./git-out.mjs";
import { DEFAULT_REPO, SHA_RE, srcStage } from "./remote.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const argv = process.argv.slice(2);
const opt = (f) => { const i = argv.indexOf(`--${f}`); return i >= 0 ? argv[i + 1] : undefined; };
const stop = (m) => { console.error(`build-site: ${m}`); process.exit(1); };

const commit = opt("commit");
if (!commit || !SHA_RE.test(commit)) stop("--commit <40-character lowercase hex SHA> is required (the commit of the private repository to build).");
const OUT = path.resolve(opt("out") ?? path.join(ROOT, "..", "mithridate-site.nosync"));

const README = `---
title: Mithridate story site
sdk: docker
app_port: 7860
pinned: false
license: other
short_description: The story of Mithridate, with the real engine running in your browser
---

# Mithridate story site

The story behind Mithridate, a service that breeds detection rules from attacks, proves them, and releases them only with the approval of two people. The page runs the real engine in your browser; there is no server behind it other than the one that hands out the files.
`;

const DOCKERFILE = `# The Mithridate story site as a Hugging Face Docker Space. The code is fetched at build time from the private repository (stage src).
ARG NODE_IMAGE=node:25-slim

${srcStage({ repo: opt("repo") ?? DEFAULT_REPO, commit })}
FROM \${NODE_IMAGE} AS build
WORKDIR /app
# The site type-checks and bundles the engine's sources (@engine) and reads the engine's benchmark and the data manifests for its numbers.
COPY --from=src /src/engine/package.json /src/engine/package-lock.json engine/
RUN cd engine && npm ci --ignore-scripts && npm cache clean --force
COPY --from=src /src/site/package.json /src/site/package-lock.json site/
RUN cd site && npm ci --ignore-scripts && npm cache clean --force
COPY --from=src /src/engine engine
COPY --from=src /src/data data
COPY --from=src /src/site site
# Type check, vite build, then the number check: the build fails when a number on the page differs from its source.
RUN cd site && npm run build

FROM \${NODE_IMAGE}
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/site/dist site/dist
COPY --from=src /src/deploy/space/static-server.mjs deploy/space/static-server.mjs
USER 1000:1000
EXPOSE 7860
CMD ["node", "deploy/space/static-server.mjs", "--dir", "site/dist", "--port", "7860"]
`;

const r = writeRepo({ out: OUT, root: ROOT, marker: "mithridate-site.json", message: opt("message") ?? "Mithridate story site: Space repository", files: { "README.md": README, Dockerfile: DOCKERFILE }, fail: stop });
console.log(`Site repository: ${OUT}\n  one commit ${r.head.slice(0, 12)} on main, files: ${r.files.join(", ")}, no remote. Not pushed.\n  Builds commit ${commit}; needs the Space secret GITHUB_TOKEN.`);
