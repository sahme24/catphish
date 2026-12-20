#!/bin/sh
# Run the online benchmark (lookups and AI review on at most 200 messages) in a
# throwaway container next to the live app, reading the keys the app already has.
#
#   sh tools/benchmark/online-in-container.sh MAX_USD [more options for `online`]
#
# Run it from a checkout of this repository on the server, after
# `python -m tools.benchmark fetch --lists` and `prepare` have filled
# .benchmark-data/. Settings (environment):
#   ENV_FILE  the app's settings file with its keys (default ~/catphish/.env)
#   IMAGE     the image to run (default: the one the running app container uses)
#
# The container has no ports and a read-only root. It sees the code and the
# downloaded data read-only; the only folder it can write is
# .benchmark-data/results/. It is removed when it stops. It needs the network
# for the lookups, so the guard in online.py refuses every connection except
# to the lookup services (and the AI provider, when the review is on). Link tracing and the link sandbox are off. The keys
# stay in the container's environment and are never printed. Lookup caps
# (see SERVICES in online.py) leave most of each free-tier day to the live site.
set -eu
MAX_USD=${1:?usage: online-in-container.sh MAX_USD [options]}
shift
ENV_FILE=${ENV_FILE:-$HOME/catphish/.env}
IMAGE=${IMAGE:-$(docker inspect --format '{{.Config.Image}}' "$(docker ps -q --filter label=com.docker.compose.service=app | head -n 1)")}
HERE=$(cd "$(dirname "$0")/../.." && pwd)
[ -f "$ENV_FILE" ] || { echo "no settings file at $ENV_FILE" >&2; exit 1; }
[ -s "$HERE/.benchmark-data/prepared/messages.jsonl" ] || { echo "run fetch --lists and prepare first" >&2; exit 1; }
mkdir -p "$HERE/.benchmark-data/results"
exec docker run --rm --env-file "$ENV_FILE" --read-only --tmpfs /tmp:rw,mode=1777 -e HOME=/tmp \
  --user "$(id -u):$(id -g)" \
  -e REPORTIT_REDIRECTS=off -e REPORTIT_SANDBOX=off -e PYTHONDONTWRITEBYTECODE=1 \
  -e REPORTIT_DB_PATH=/bench/lists/threadline.db \
  -v "$HERE/.benchmark-data:/bench:ro" -v "$HERE/.benchmark-data/results:/bench/results" \
  -v "$HERE/tools:/app/tools:ro" \
  "$IMAGE" python -m tools.benchmark online --data /bench --max-usd "$MAX_USD" "$@"
