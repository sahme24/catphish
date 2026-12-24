#!/bin/bash
# Records the video: Photos, the Share menu, the app.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
pictures="$here/../UITests/Pictures"

# Photos can take a while to wake up on a phone that has just started, and
# sometimes doesn't answer although the picture is there.
media="$HOME/Library/Developer/CoreSimulator/Devices/$PHONE/data/Media/DCIM"
count() { { find "$media" -type f 2>/dev/null || true; } | wc -l; }
add() {
  local before; before=$(count)
  for try in 1 2 3; do
    "$here/limit.sh" 180 xcrun simctl addmedia "$PHONE" "$1" && return
    echo "Photos did not answer (try $try): $before files before, $(count) now"
    [ "$(count)" -gt "$before" ] && return
  done
  return 1
}
# What Photos knows about the newest pictures. Kind 10 is a screenshot.
known() {
  sqlite3 "file:$media/../PhotoData/Photos.sqlite?mode=ro" "select ZFILENAME, ZKINDSUBTYPE, \
    datetime(ZDATECREATED + 978307200, 'unixepoch') from ZASSET order by Z_PK desc limit 3" || true
  date -u
}
all=yes
add "$pictures/refund.jpg"
add "$pictures/bank.jpg"
add "$pictures/toll.jpg"
"$here/test.sh" CatPhishUITests/FilmTests/testBeforeTheFilm || all=no
"$here/limit.sh" 30 xcrun simctl spawn "$PHONE" pluginkit -m -v -p com.apple.share-services || true

# Takes a real screenshot on the phone when a test asks for one. If the
# Simulator's menu can't be used, a picture marked as a screenshot is added.
newest() { sqlite3 "file:$media/../PhotoData/Photos.sqlite?mode=ro" "select count(*) from ZASSET where ZKINDSUBTYPE = 10"; }
press() {
  "$here/limit.sh" 30 osascript -e 'tell application "System Events" to tell process "Simulator" to click menu item "Trigger Screenshot" of menu 1 of menu bar item "Device" of menu bar 1'
}
"$here/limit.sh" 60 open -a Simulator --args -CurrentDeviceUDID "$PHONE" || true
sleep 5
"$here/limit.sh" 30 osascript -e 'tell application "System Events" to tell process "Simulator" to get name of menu items of menu 1 of menu bar item "Device" of menu bar 1' || true
(
  set +e
  while sleep 0.2; do
    [ -f "$OUT/screenshot-wanted" ] || continue
    rm -f "$OUT/screenshot-wanted"
    before=$(newest)
    if press; then
      echo "PRESSED $(date -u)"
    else
      python "$here/screenshot.py" "$pictures/toll.jpg" "$OUT/toll.png"
      add "$OUT/toll.png"
      sleep 3
      [ "$(newest)" -gt "$before" ] || python "$here/mark_screenshot.py" "$media/../PhotoData/Photos.sqlite"
    fi
    echo done > "$OUT/screenshot-taken"
    (sleep 15; echo "screenshots: $before before, $(newest) now"; known) &
  done
) & button=$!
trap 'kill $button 2>/dev/null || true' EXIT
"$here/test.sh" CatPhishUITests/FilmTests/testTheNewestScreenshotIsOffered || all=no

xcrun simctl io "$PHONE" recordVideo --codec h264 --force "$OUT/film.mp4" 2> "$OUT/record.log" & camera=$!
for _ in $(seq 300); do
  grep -q "Recording started" "$OUT/record.log" && break
  sleep 0.1
done
python3 -c 'import time; print("CAMERA", time.time())' | tee "$OUT/camera.txt"
"$here/test.sh" CatPhishUITests/FilmTests/testFilm1OneTap CatPhishUITests/FilmTests/testFilm2Share \
  CatPhishUITests/FilmTests/testFilm3TheApp || all=no
kill -INT "$camera"
wait "$camera" || true
ls -l "$OUT/film.mp4"
[ "$all" = yes ]
