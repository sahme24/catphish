#!/bin/bash
# Runs one part of the tests: tools/test.sh CatPhishTests
set -euo pipefail
cd "$(dirname "$0")/.."
log="$OUT/$(echo "$1" | tr / -).log"
TEST_RUNNER_OUT="$OUT" xcodebuild test-without-building -project CatPhish.xcodeproj -scheme CatPhish \
  -derivedDataPath build -destination "platform=iOS Simulator,name=$PHONE" -parallel-testing-enabled NO \
  -only-testing:"$1" > "$log" 2>&1 && passed=yes || passed=no
grep -E "^Test Case .*(passed|failed)|error:|^AUDIT|^MARK|^READ|Executed" "$log" || true
[ "$passed" = yes ]
