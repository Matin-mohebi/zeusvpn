#!/usr/bin/env bash
# Copy the shared web UI into the Android app assets (same as CI does).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
mkdir -p app/src/main/assets/www app/src/main/res/drawable
cp index.html style.css app.js core.js qrcode.min.js manifest.webmanifest app/src/main/assets/www/
cp -r icons app/src/main/assets/www/
cp icons/icon-192.png app/src/main/res/drawable/icon.png
echo "Android assets prepared."
