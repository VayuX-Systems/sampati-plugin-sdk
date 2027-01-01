#!/usr/bin/env bash
# Verify every introduced commit carries a DCO Signed-off-by trailer.
# Range selection:
#   pull_request: base..head (every PR commit, not only the last one)
#   push:         before..after (every pushed commit)
#   fallback:     merge-base with origin/main..HEAD when available, else HEAD
set -euo pipefail

event_name="${EVENT_NAME:-}"
pr_base="${PR_BASE_SHA:-}"
pr_head="${PR_HEAD_SHA:-}"
push_before="${PUSH_BEFORE:-}"
push_after="${PUSH_AFTER:-HEAD}"
zero="0000000000000000000000000000000000000000"

if [ "$event_name" = "pull_request" ] && [ -n "$pr_base" ] && [ -n "$pr_head" ]; then
  range="$pr_base..$pr_head"
elif [ -n "$push_before" ] && [ "$push_before" != "$zero" ] && git cat-file -e "$push_before^{commit}" 2>/dev/null; then
  range="$push_before..$push_after"
elif git rev-parse --verify --quiet origin/main >/dev/null && [ -n "$(git merge-base origin/main HEAD 2>/dev/null)" ]; then
  base="$(git merge-base origin/main HEAD)"
  if [ "$base" != "$(git rev-parse HEAD)" ]; then
    range="$base..HEAD"
  else
    range="HEAD"
  fi
else
  range="HEAD"
fi

# An explicit range argument wins; the test script uses it.
if [ "$#" -gt 0 ]; then
  range="$1"
fi

echo "Checking DCO sign-off for commits in $range"
missing=0
for sha in $(git rev-list --no-merges "$range"); do
  if ! git log -1 --format=%B "$sha" | grep -qE "^Signed-off-by: .+ <.+@.+>$"; then
    echo "::error::Commit $sha is missing a valid Signed-off-by trailer (use git commit -s)"
    missing=1
  fi
done
exit "$missing"
