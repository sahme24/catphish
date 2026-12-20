#!/bin/sh
# Run the offline benchmark in a throwaway container with no network at all.
#
#   sh tools/benchmark/offline-in-container.sh [options for `run`]
#
# Run it from a checkout after `fetch --lists` and `prepare`. It uses the app
# image, which has SpamAssassin and the OCR engine, and starts SpamAssassin
# inside the container first. Settings (environment):
#   IMAGE        the image to run (default: catphish, built from this checkout
#                with `docker build -t catphish .`)
#   DOCKER       the docker command (default: docker; for example "sudo docker")
#   BAYES_MODEL  optional: a word model file, read-only
#   MAILBOX      optional: a private folder of .eml files, read-only at
#                /mailbox (then pass --mailbox /mailbox)
#   PRIVATE      optional: a folder of private tuning lists, read-only at
#                /private (for --known /private/... and --trained-on /private/...)
#
# The container has no network (--network none), a read-only root, and sees
# the code and the downloaded data read-only. The only folder it can write is
# .benchmark-data/results/. It is removed when it stops.
set -eu
HERE=$(cd "$(dirname "$0")/../.." && pwd)
IMAGE=${IMAGE:-catphish}
DOCKER=${DOCKER:-docker}
DATA="$HERE/.benchmark-data"
[ -s "$DATA/prepared/messages.jsonl" ] || [ -n "${MAILBOX:-}" ] || { echo "run fetch --lists and prepare first" >&2; exit 1; }
mkdir -p "$DATA/results"
EXTRA=""
if [ -n "${BAYES_MODEL:-}" ]; then
  EXTRA="$EXTRA -v $BAYES_MODEL:/models/bayes.json:ro -e REPORTIT_BAYES_MODEL=/models/bayes.json"
fi
if [ -n "${MAILBOX:-}" ]; then
  EXTRA="$EXTRA -v $MAILBOX:/mailbox:ro"
fi
if [ -n "${PRIVATE:-}" ]; then
  EXTRA="$EXTRA -v $PRIVATE:/private:ro"
fi
# shellcheck disable=SC2086
exec $DOCKER run --rm --network none --read-only --tmpfs /tmp:rw,mode=1777 \
  --user "$(id -u):$(id -g)" -e HOME=/tmp -e PYTHONDONTWRITEBYTECODE=1 \
  -e REPORTIT_DB_PATH=/src/.benchmark-data/lists/threadline.db \
  -e REPORTIT_SANDBOX=off -e REPORTIT_REDIRECTS=off \
  -v "$HERE:/src:ro" -v "$DATA:/src/.benchmark-data:ro" -v "$DATA/results:/src/.benchmark-data/results" \
  $EXTRA -w /src "$IMAGE" sh -c '
    spamd --socketpath=/tmp/spamd.sock --socketmode=0600 --local --nouser-config \
      --max-children=3 --min-children=1 --min-spare=1 --max-spare=3 --max-conn-per-child=500 \
      --timeout-child=10 --syslog=null --pidfile=/tmp/spamd.pid --daemonize >/dev/null 2>&1 || true
    for i in 1 2 3 4 5 6 7 8 9 10; do [ -S /tmp/spamd.sock ] && break; sleep 1; done
    exec python tools/benchmark/run.py "$@"' sh "$@"
