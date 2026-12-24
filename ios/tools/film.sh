#!/bin/bash
# Records the video: Photos, the Share menu, the app.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
"$here/limit.sh" 90 xcrun simctl addmedia "$PHONE" "$here"/../UITests/Pictures/*.jpg
"$here/test.sh" CatPhishUITests/FilmTests/testBeforeTheFilm

xcrun simctl io "$PHONE" recordVideo --codec h264 --force "$OUT/film.mp4" 2> "$OUT/record.log" & camera=$!
for _ in $(seq 300); do
  grep -q "Recording started" "$OUT/record.log" && break
  sleep 0.1
done
python3 -c 'import time; print("CAMERA", time.time())' | tee "$OUT/camera.txt"
"$here/test.sh" CatPhishUITests/FilmTests/testFilm && filmed=yes || filmed=no
kill -INT "$camera"
wait "$camera" || true
ls -l "$OUT/film.mp4"
[ "$filmed" = yes ]
