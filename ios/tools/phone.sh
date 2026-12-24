#!/bin/bash
# Waits until the phone has started, five minutes at most, then tidies its status bar.
set -euo pipefail
xcrun simctl bootstatus "$PHONE" > "$OUT/boot.log" 2>&1 & waiting=$!
for _ in $(seq 300); do
  kill -0 $waiting 2> /dev/null || break
  sleep 1
done
if kill $waiting 2> /dev/null; then
  tail -5 "$OUT/boot.log"
  echo "The phone did not start in five minutes"
  exit 1
fi
xcrun simctl status_bar "$PHONE" override --time 9:41 --batteryState discharging --batteryLevel 100 \
  --dataNetwork wifi --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4
tail -2 "$OUT/boot.log"
