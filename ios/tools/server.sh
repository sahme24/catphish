#!/bin/bash
# Starts a real CatPhish server on this Mac for the tests:
#   tools/server.sh 8791 200     port, and checks a guest has per day
# No keys and no link visits. It keeps its data in a throwaway folder.
set -euo pipefail
cd "$(dirname "$0")/../.."
home=$(mktemp -d)
export REPORTIT_SANDBOX=off THREADLINE_DB="$home/tests.db" REPORTIT_ANON_DAILY_LIMIT="$2"
export REPORTIT_CALLER_PER_MINUTE=100 REPORTIT_WORK_PER_MINUTE=100
nohup python -m uvicorn app:app --host 127.0.0.1 --port "$1" > "${OUT:-$home}/server-$1.log" 2>&1 &
for _ in $(seq 60); do
  curl -sf "http://127.0.0.1:$1/healthz" > /dev/null && exit 0
  sleep 1
done
echo "The server did not start" >&2
exit 1
