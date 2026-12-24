#!/bin/bash
# The app on a dark phone, then with very large text.
set -euo pipefail
here="$(dirname "$0")"
"$here/limit.sh" 60 xcrun simctl ui "$PHONE" appearance dark
"$here/test.sh" CatPhishUITests/LooksTests/testDark && dark=yes || dark=no
"$here/limit.sh" 60 xcrun simctl ui "$PHONE" appearance light
"$here/test.sh" CatPhishUITests/LooksTests/testVeryLargeText
[ "$dark" = yes ]
