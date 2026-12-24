#!/bin/bash
# Runs some of the tests: tools/test.sh CatPhishTests CatPhishUITests/LooksTests
set -euo pipefail
cd "$(dirname "$0")/.."
log="$OUT/$(echo "$1" | tr / -).log"
TEST_RUNNER_OUT="$OUT" xcodebuild test-without-building -project CatPhish.xcodeproj -scheme CatPhish \
  -derivedDataPath build -destination "platform=iOS Simulator,id=$PHONE" -parallel-testing-enabled NO \
  -collect-test-diagnostics never -test-timeouts-enabled YES -default-test-execution-time-allowance 300 \
  "${@/#/-only-testing:}" > "$log" 2>&1 && passed=yes || passed=no
grep -E "^Test Case .*(passed|failed)|error:|^AUDIT|^MARK|^READ|Executed" "$log" || true
[ "$passed" = yes ]
