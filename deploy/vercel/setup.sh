#!/bin/bash
# One-time setup of the Vercel front, run by the owner after `vercel login`. Nothing here prints the secret.
#   1. creates the Vercel project "mithridate" if it is missing and links the bundle folder to it;
#   2. makes a random 32-byte shared edge secret and stores it as the Vercel production variable MITHRIDATE_EDGE_SECRET
#      (sensitive) and as the Hugging Face Space secret of the same name (the local Hugging Face login is used).
#
#   bash deploy/vercel/setup.sh [<bundle dir>] [<space owner/name>]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
OUT="${1:-$ROOT/../mithridate-vercel.nosync}"
SPACE="${2:-CelestialLord/mithridate}"
[ -f "$OUT/vercel.json" ] || { echo "No bundle at $OUT. Run: node deploy/vercel/build.mjs"; exit 1; }
vercel whoami >/dev/null 2>&1 || { echo "Not logged in to Vercel. Run: vercel login"; exit 1; }
if [ ! -f "$OUT/.vercel/project.json" ]; then
  vercel project inspect mithridate >/dev/null 2>&1 || vercel project create mithridate >/dev/null
  vercel link --yes --project mithridate --cwd "$OUT" >/dev/null
fi
S="$(openssl rand -hex 32)"
printf '%s' "$S" | vercel env add MITHRIDATE_EDGE_SECRET --environment production --sensitive --force --cwd "$OUT" >/dev/null
printf '%s' "$S" | python3 -I -c 'import sys; from huggingface_hub import HfApi; HfApi().add_space_secret(sys.argv[1], "MITHRIDATE_EDGE_SECRET", sys.stdin.read())' "$SPACE"
unset S
echo "Done: $OUT is linked to the Vercel project mithridate, and the edge secret is set on Vercel (production) and on the Space $SPACE. It was not printed."
