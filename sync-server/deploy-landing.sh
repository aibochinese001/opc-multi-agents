#!/usr/bin/env bash
# Deploy the ai.opcgrow.org landing page (static files served by nginx from
# /www/wwwroot/ai.opcgrow.org) from sync-server/landing in this repo.
#
# Why this script exists: some landing assets were created on the server with
# mode 640 (pay-wxpay.png / pay-ecny.png). Copying them with `cp -a` kept 640,
# nginx (user www) could not read them, and the pricing section showed broken
# payment icons (403). Git only tracks the executable bit, so the fix cannot
# live in file modes alone: always normalize permissions on deploy.
#
# Usage:
#   sync-server/deploy-landing.sh [--logos-only]
# Env overrides: LANDING_SRC, LANDING_DST, LANDING_URL
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="${LANDING_SRC:-$SCRIPT_DIR/landing}"
DST="${LANDING_DST:-/www/wwwroot/ai.opcgrow.org}"
URL="${LANDING_URL:-https://ai.opcgrow.org}"

[ -d "$SRC" ] || { echo "source not found: $SRC" >&2; exit 1; }
[ -d "$DST" ] || { echo "destination not found: $DST" >&2; exit 1; }

if [ "${1:-}" = "--logos-only" ]; then
  # Safe partial deploy: refresh icons/favicon only, never touch index.html
  # (the live page may carry newer uncommitted work) or downloads/.
  mkdir -p "$DST/logos"
  cp "$SRC"/logos/* "$DST/logos/"
  cp "$SRC/favicon.svg" "$DST/favicon.svg"
else
  # Full deploy. downloads/ holds release artifacts managed by release-sync;
  # never overwrite or delete it from here.
  for item in "$SRC"/*; do
    name="$(basename "$item")"
    [ "$name" = "downloads" ] && continue
    if [ -d "$item" ]; then
      mkdir -p "$DST/$name"
      cp -R "$item"/. "$DST/$name/"
    else
      cp "$item" "$DST/$name"
    fi
  done
fi

# The actual fix: every deployed file must be world-readable for nginx.
chmod -R a+rX "$DST/logos" "$DST/favicon.svg" 2>/dev/null || true
find "$DST" -maxdepth 1 -type f -exec chmod a+r {} +
find "$DST/logos" -type f -exec chmod a+r {} +

# Verify the payment icons (and favicon) actually serve.
fail=0
for icon in logos/pay-wxpay.png logos/pay-alipay.png logos/pay-ecny.png logos/pay-usdt.png favicon.svg; do
  code="$(curl -s -o /dev/null -w '%{http_code}' "$URL/$icon")"
  echo "$icon -> $code"
  [ "$code" = "200" ] || fail=1
done
[ "$fail" = "0" ] || { echo "landing icon verification FAILED" >&2; exit 1; }
echo "landing deploy OK"
