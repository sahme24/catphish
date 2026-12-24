#!/bin/bash
# Gets a GitHub Mac ready: what the server needs, the project file, a phone.
set -euo pipefail
cd "$(dirname "$0")/.."
OUT="$RUNNER_TEMP/out"
mkdir -p "$OUT"

# The same model exists once per iOS version, so pick one phone by its id.
PHONE=$(xcrun simctl list devices available --json | python3 -c '
import json, sys
phones = [(kind.rsplit("iOS-", 1)[1].split("-"), one["udid"])
          for kind, found in json.load(sys.stdin)["devices"].items() if "iOS-" in kind
          for one in found if one["name"] == "'"$MODEL"'"]
print(max(phones, key=lambda p: [int(n) for n in p[0]])[1])')
{ echo "OUT=$OUT"; echo "PHONE=$PHONE"; } >> "$GITHUB_ENV"

# The phone keeps starting while the app builds. phone.sh waits for it.
tools/limit.sh 120 xcrun simctl boot "$PHONE"
python -m pip install --quiet -r ../requirements.txt > "$OUT/pip.log" 2>&1 & pip=$!
(brew install --quiet xcodegen && xcodegen generate) > "$OUT/xcodegen.log" 2>&1 & project=$!
wait $pip || { cat "$OUT/pip.log"; exit 1; }
wait $project || { cat "$OUT/xcodegen.log"; exit 1; }
tools/limit.sh 60 xcodebuild -version
