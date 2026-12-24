#!/bin/bash
# Waits until the phone has started, then tidies its status bar. Every step has
# a time limit, because the simulator sometimes hangs.
set -euo pipefail
limit="$(dirname "$0")/limit.sh"
"$limit" 300 xcrun simctl bootstatus "$PHONE" > "$OUT/boot.log" 2>&1 || { tail -5 "$OUT/boot.log"; exit 1; }
for try in 1 2 3 4; do
  if "$limit" 45 xcrun simctl status_bar "$PHONE" override --time 9:41 --batteryState discharging \
      --batteryLevel 100 --dataNetwork wifi --wifiMode active --wifiBars 3 --cellularMode active --cellularBars 4; then
    echo "The phone is ready (try $try)"
    exit 0
  fi
  echo "The status bar did not answer (try $try)"
done
exit 1
