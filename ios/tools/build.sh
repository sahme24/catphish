#!/bin/bash
# Builds the app and its tests for the phone that is running.
set -euo pipefail
cd "$(dirname "$0")/.."
xcodebuild build-for-testing -project CatPhish.xcodeproj -scheme CatPhish -derivedDataPath build \
  -destination "platform=iOS Simulator,name=$PHONE" CODE_SIGN_IDENTITY=- CATPHISH_DEBUG_PORT=8791 \
  > "$OUT/build.log" 2>&1 || { grep -E "error:|warning: .*ios/|BUILD" "$OUT/build.log" | sort -u | head -60; tail -20 "$OUT/build.log"; exit 1; }
grep -E "warning: " "$OUT/build.log" | sort -u | head -20 || true
