#!/bin/bash
# The app with very large text, then on a dark phone.
set -euo pipefail
here="$(dirname "$0")"
"$here/test.sh" CatPhishUITests/LooksTests/testVeryLargeText && large=yes || large=no
"$here/limit.sh" 60 xcrun simctl ui "$PHONE" appearance dark
sleep 5
"$here/test.sh" CatPhishUITests/LooksTests/testDark && dark=yes || dark=no
[ "$dark$large" = yesyes ]
