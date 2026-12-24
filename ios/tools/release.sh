#!/bin/bash
# The build people would get: it only talks to catphishai.com, and only safely.
set -euo pipefail
cd "$(dirname "$0")/.."
brew install --quiet xcodegen > /dev/null
xcodegen generate
xcodebuild build -project CatPhish.xcodeproj -scheme CatPhish -configuration Release -derivedDataPath build \
  -destination "generic/platform=iOS Simulator" CODE_SIGN_IDENTITY=- CATPHISH_DEBUG_PORT=8791 > build.log 2>&1 \
  || { grep -E "error:" build.log | sort -u | head -40; exit 1; }
app=build/Build/Products/Release-iphonesimulator/CatPhish.app
for part in "$app" "$app/PlugIns/CatPhishShare.appex"; do
  name=$(basename "$part"); name=${name%.*}
  if plutil -p "$part/Info.plist" | grep -E "NSAppTransportSecurity|CatPhishDebugPort"; then
    echo "$name: a test setting is in the release build"; exit 1
  fi
  if strings - "$part/$name" | grep -E "http://localhost|server-port"; then
    echo "$name: the test server is in the release build"; exit 1
  fi
  strings - "$part/$name" | grep -c "https://catphishai.com"
done
