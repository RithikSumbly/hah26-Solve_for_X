#!/usr/bin/env bash
# One command: the real Mithridate service on loopback with scratch keys, the operator console, and a real
# attack replayed through the sensor. Ctrl-C stops everything. Options pass through to demo.mjs.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
[ -d "$root/server/node_modules" ] || (cd "$root/server" && npm ci --no-audit --no-fund)
[ -d "$root/engine/node_modules" ] || (cd "$root/engine" && npm ci --no-audit --no-fund)
[ -d "$root/console/node_modules" ] || (cd "$root/console" && npm ci --no-audit --no-fund)
# The service's transparency log loads the transparency package (its own dependencies), so it is installed too.
[ -d "$root/transparency/node_modules" ] || (cd "$root/transparency" && npm ci --no-audit --no-fund)
exec node "$here/demo.mjs" "$@"
