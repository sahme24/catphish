#!/bin/bash
# Gets a GitHub Mac ready: what the server needs, the project file, a phone.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$RUNNER_TEMP/out"
mkdir -p "$OUT"
echo "OUT=$OUT" >> "$GITHUB_ENV"

python -m pip install --quiet -r ../requirements.txt > "$OUT/pip.log" 2>&1 & pip=$!
(brew install --quiet xcodegen && xcodegen generate) > "$OUT/xcodegen.log" 2>&1 & project=$!
(xcrun simctl boot "$PHONE" && xcrun simctl bootstatus "$PHONE") > "$OUT/boot.log" 2>&1 & phone=$!
wait $pip || { cat "$OUT/pip.log"; exit 1; }
wait $project || { cat "$OUT/xcodegen.log"; exit 1; }
wait $phone || { cat "$OUT/boot.log"; exit 1; }
xcrun simctl status_bar "$PHONE" override --time 9:41 --batteryState discharging --batteryLevel 100 \
  --dataNetwork wifi --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4
xcodebuild -version
xcrun simctl list devices booted
