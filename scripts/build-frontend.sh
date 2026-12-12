#!/usr/bin/env bash
# Build the Termelix React SPA and stage it into priv/static/spa/ for Phoenix to serve.
#
# The production build uses same-origin API paths, so the SPA talks to this Phoenix
# endpoint directly (no nginx). Override TERMELIX_FRONTEND_SRC to point at the React source.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SRC="${TERMELIX_FRONTEND_SRC:-$ROOT/../termelix-frontend}"
DEST="$ROOT/priv/static/spa"

echo "Building Termelix frontend from: $SRC"
# npm ci removes node_modules. Keep the frontend developer's working tree intact
# and stage nothing until the locked build has succeeded.
BUILD="$(mktemp -d)"
trap 'rm -rf "$BUILD"' EXIT
rsync -a --exclude=.git --exclude=node_modules --exclude=/dist --exclude=/release \
  --exclude=/db --exclude='*.db*' --exclude='.env*' --exclude=/coverage "$SRC/" "$BUILD/"
cp "$ROOT/docker/build-spa.mjs" "$BUILD/"
cd "$BUILD"
npm ci --include=dev --ignore-scripts --no-audit --no-fund
NODE_OPTIONS="--max-old-space-size=4096" node build-spa.mjs

# Pre-compress text assets: Plug.Static serves the .gz variant when the client accepts
# gzip (the Vite build itself emits none). Keep the originals for non-gzip clients.
# The terminal font is in the list because it is the largest thing a terminal waits for: 2.7 MB
# per face as TrueType, about half of that compressed.
find "$BUILD/dist" -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.css' -o -name '*.html' -o -name '*.svg' \
  -o -name '*.json' -o -name '*.wasm' -o -name '*.ttf' \) -size +1k -exec gzip -9 -k {} +

# ...and brotli, which `Plug.Static` prefers. Skipped silently when the binary is absent: a
# local staging run without brotli should still work, just with gzip only.
if command -v brotli >/dev/null 2>&1; then
  find "$BUILD/dist" -type f \( -name '*.js' -o -name '*.mjs' -o -name '*.css' -o -name '*.html' -o -name '*.svg' \
    -o -name '*.json' -o -name '*.wasm' -o -name '*.ttf' \) -size +1k -exec brotli -q 11 -k {} +
fi

# Keep the old build available until compression succeeds. Copy new assets
# before removing fingerprints from the previous build.
mkdir -p "$DEST"
rsync -a --delete-after "$BUILD/dist/" "$DEST/"
echo "Staged SPA -> $DEST"
