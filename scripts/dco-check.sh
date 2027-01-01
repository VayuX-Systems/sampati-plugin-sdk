#!/usr/bin/env bash
# Verify every introduced commit carries a DCO Signed-off-by trailer.
# Range selection:
#   pull_request: base..head (every PR commit, not only the last one)
#   push tag:     only the tagged commit (a tag is not a contribution;
#                 checking all of history would re-flag old commits)
#   push branch:  before..after, excluding commits already reachable from
#                 the other protected branch. A Development -> main
#                 promotion merge therefore does not re-check commits
#                 that were already checked on Development, while a
#                 direct unsigned push to either branch still fails.
#   fallback:     only HEAD
set -euo pipefail

event_name="${EVENT_NAME:-}"
pr_base="${PR_BASE_SHA:-}"
pr_head="${PR_HEAD_SHA:-}"
push_before="${PUSH_BEFORE:-}"
push_after="${PUSH_AFTER:-HEAD}"
ref_type="${REF_TYPE:-}"
ref_name="${REF_NAME:-}"
zero="0000000000000000000000000000000000000000"
exclude=""

if [ "$event_name" = "pull_request" ] && [ -n "$pr_base" ] && [ -n "$pr_head" ]; then
  range="$pr_base..$pr_head"
elif [ "$ref_type" = "tag" ]; then
  range="$push_after^!"
elif [ -n "$push_before" ] && [ "$push_before" != "$zero" ] && git cat-file -e "$push_before^{commit}" 2>/dev/null; then
  range="$push_before..$push_after"
  if [ "$ref_name" = "main" ] && git rev-parse --verify --quiet origin/Development >/dev/null; then
    exclude="^origin/Development"
  elif [ "$ref_name" = "Development" ] && git rev-parse --verify --quiet origin/main >/dev/null; then
    exclude="^origin/main"
  fi
else
  range="HEAD^!"
fi

# An explicit range argument wins; the test script uses it.
if [ "$#" -gt 0 ]; then
  range="$1"
  exclude=""
fi

echo "Checking DCO sign-off for commits in $range $exclude"
missing=0
for sha in $(git rev-list --no-merges "$range" $exclude); do
  if ! git log -1 --format=%B "$sha" | grep -qE "^Signed-off-by: .+ <.+@.+>$"; then
    echo "::error::Commit $sha is missing a valid Signed-off-by trailer (use git commit -s)"
    missing=1
  fi
done
exit "$missing"
