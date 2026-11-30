# The public sandbox image, built by a Hugging Face Docker Space from the repository root (deploy/space/build-space.mjs puts this
# file at the root of the Space repository). Not built or run by the project: the Space builds it in its own cloud.
# Node 25 is the line the project was tested on (25.2). The service runs TypeScript through Node's built-in type stripping.
ARG NODE_IMAGE=node:25-slim

FROM ${NODE_IMAGE} AS build
WORKDIR /app
# The server depends on ../transparency (file:../transparency): install it first so the link resolves.
COPY transparency/package.json transparency/package-lock.json transparency/
RUN cd transparency && npm ci --omit=dev --ignore-scripts && npm cache clean --force
# The console links the transparency package's verifier (file:../transparency), so its sources are here before the console installs.
COPY transparency/src transparency/src
COPY server/package.json server/package-lock.json server/
RUN cd server && npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY engine/package.json engine/package-lock.json engine/
# The engine's runtime closure is @noble/curves, @noble/hashes and yaml. The model proposer's SDK never loads here.
RUN cd engine && npm ci --omit=dev --ignore-scripts && npm cache clean --force \
 && find node_modules -mindepth 1 -maxdepth 1 ! -name '@noble' ! -name 'yaml' ! -name '.package-lock.json' -exec rm -rf {} +
# The console is built here, with its dev dependencies (vite, typescript); only dist/ reaches the final image.
COPY console/package.json console/package-lock.json console/
RUN cd console && npm ci --ignore-scripts && npm cache clean --force
COPY console/ console/
RUN cd console && npm run build

FROM ${NODE_IMAGE}
ENV NODE_ENV=production
WORKDIR /app
COPY --from=build /app/transparency/node_modules transparency/node_modules
COPY --from=build /app/server/node_modules server/node_modules
COPY --from=build /app/engine/node_modules engine/node_modules
COPY transparency/package.json transparency/
COPY transparency/src transparency/src
COPY engine/package.json engine/
COPY engine/src engine/src
# engine/out holds the benchmark the demo's replay list reads and the intel runs; engine/keys/public.json is a public key.
COPY engine/out engine/out
COPY engine/keys/public.json engine/keys/public.json
COPY server/package.json server/openapi.json server/
COPY server/src server/src
COPY server/bin server/bin
COPY server/tools server/tools
# The data the demo reads: the benign corpus and recorded attacks, and the existing ruleset.
COPY data/corpus data/corpus
COPY data/rules data/rules
COPY --from=build /app/console/dist console/dist
COPY deploy/demo deploy/demo
COPY deploy/space/start.mjs deploy/space/start.mjs
# User 1000 (the Space runs the container as it). Only /tmp and its home folder are writable: the scratch data lives under /tmp.
# The intel feature writes its runs under engine/out/intel.
RUN chown -R 1000:1000 /app/engine/out
USER 1000:1000
ENV HOME=/home/node
EXPOSE 7860
CMD ["node", "deploy/space/start.mjs"]
