# Build context is the project root (the server imports ../engine/src). See deploy/docker-compose.yml.
# Node 24 is a long-term-support line. The service runs TypeScript through Node's built-in type
# stripping, so no transpiler (tsx, esbuild) ships in the image. For a release build, pin the base
# image by digest:  docker build --build-arg NODE_IMAGE=node:24-slim@sha256:<digest> ...
ARG NODE_IMAGE=node:24-slim

FROM ${NODE_IMAGE} AS deps
WORKDIR /app
# The server depends on ../transparency (file:../transparency): install it first so the link resolves.
COPY transparency/package.json transparency/package-lock.json transparency/
RUN cd transparency && npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY server/package.json server/package-lock.json server/
RUN cd server && npm ci --omit=dev --ignore-scripts && npm cache clean --force
COPY engine/package.json engine/package-lock.json engine/
# The engine's runtime closure is @noble/curves, @noble/hashes and yaml (checked by its static imports).
# The model proposer's SDK and zod load only when a model provider is configured, which the service
# never does, so they and their dependencies are removed after the lockfile-verified install.
RUN cd engine && npm ci --omit=dev --ignore-scripts && npm cache clean --force \
 && find node_modules -mindepth 1 -maxdepth 1 ! -name '@noble' ! -name 'yaml' ! -name '.package-lock.json' -exec rm -rf {} +

FROM ${NODE_IMAGE}
ENV NODE_ENV=production \
    MITHRIDATE_HOST=0.0.0.0 \
    MITHRIDATE_PORT=8787 \
    MITHRIDATE_DB=/var/lib/mithridate/mithridate.db \
    MITHRIDATE_SIGNING_KEY_FILE=/keys/signing.key \
    MITHRIDATE_CORPUS_DIR=/corpus \
    MITHRIDATE_RULES_DIR=/rules
WORKDIR /app/server
COPY --from=deps /app/server/node_modules node_modules
COPY --from=deps /app/engine/node_modules ../engine/node_modules
COPY --from=deps /app/transparency/node_modules ../transparency/node_modules
COPY transparency/package.json ../transparency/package.json
COPY transparency/src ../transparency/src
COPY engine/package.json ../engine/package.json
COPY engine/src ../engine/src
COPY server/package.json server/openapi.json ./
COPY server/src src/
COPY server/bin bin/
# Non-root user. State and the signing key live on separate volumes, both owned by it and nothing else writable.
RUN mkdir -p /var/lib/mithridate /keys && chown 10001:10001 /var/lib/mithridate /keys && chmod 0700 /var/lib/mithridate /keys
USER 10001:10001
VOLUME ["/var/lib/mithridate", "/keys"]
EXPOSE 8787
# Readiness, not liveness: 200 only when events can be scored (engine, baseline, workers, signing key).
HEALTHCHECK --interval=15s --timeout=3s --start-period=60s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.MITHRIDATE_PORT||8787)+'/readyz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"
CMD ["node", "--disable-warning=ExperimentalWarning", "src/main.ts", "serve"]
