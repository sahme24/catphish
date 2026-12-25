#!/usr/bin/env bash
# After a merge: did the pull request's own checks already pass on exactly these
# files? Prints found=true only when all of this holds, else found=false, and
# then every test runs again:
#   - this commit is the merge of a pull request from this repository,
#   - a whole CI/CD run of that pull request's last commit passed, and started
#     in the last 24 hours,
#   - that run tested the same tree as this commit. A tree is git's fingerprint
#     of every file, this workflow included. If main moved on in between, the
#     tree differs.
set -uo pipefail

tree=$(git rev-parse "$GITHUB_SHA^{tree}") || { echo "found=false"; exit 0; }
since=$(date -u -d "24 hours ago" +%Y-%m-%dT%H:%M:%SZ)

heads=$(gh api "repos/$GITHUB_REPOSITORY/commits/$GITHUB_SHA/pulls" \
  | jq -r --arg sha "$GITHUB_SHA" --arg repo "$GITHUB_REPOSITORY" \
      '.[] | select(.merged_at != null and .merge_commit_sha == $sha and .head.repo.full_name == $repo) | .head.sha')

for head in $heads; do
  runs=$(gh api "repos/$GITHUB_REPOSITORY/actions/workflows/ci.yml/runs?event=pull_request&head_sha=$head" \
    | jq -r --arg since "$since" --arg repo "$GITHUB_REPOSITORY" \
        '.workflow_runs[] | select(.status == "completed" and .conclusion == "success" and .created_at > $since and .head_repository.full_name == $repo) | .id')
  for run in $runs; do
    same=$(gh api "repos/$GITHUB_REPOSITORY/actions/runs/$run/artifacts?name=tested-tree-$tree" | jq -r '.total_count')
    if [ "${same:-0}" -gt 0 ] 2>/dev/null; then
      echo "Tests already passed on these exact files in run $run" >&2
      echo "found=true"
      exit 0
    fi
  done
done
echo "No earlier run tested these exact files, so every test runs" >&2
echo "found=false"
