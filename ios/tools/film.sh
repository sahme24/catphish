#!/bin/bash
# Records the video: Photos, the Share menu, the app.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
# Photos can take a while to wake up on a phone that has just started.
for picture in "$here"/../UITests/Pictures/*.jpg; do
  for try in 1 2 3 4 5; do
    "$here/limit.sh" 60 xcrun simctl addmedia "$PHONE" "$picture" && break
    echo "Photos did not answer (try $try)"
    xcrun simctl launch "$PHONE" com.apple.mobileslideshow || true
    [ "$try" = 5 ] && exit 1
  done
done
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
