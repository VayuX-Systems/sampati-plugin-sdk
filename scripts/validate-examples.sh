#!/usr/bin/env bash
# Validate and audit every example, and run example tests where present.
# Exclusions: none. An intentionally invalid teaching example must be added
# to the explicit exclusion list below with a reason, never skipped by glob.
set -euo pipefail
cd "$(dirname "$0")/.."
cli="packages/js-sdk/dist/cli.js"
excluded=()
fail=0
for dir in examples/*/; do
  name="$(basename "$dir")"
  skip=0
  for entry in "${excluded[@]:-}"; do
    if [ "$name" = "$entry" ]; then skip=1; fi
  done
  if [ "$skip" = "1" ]; then
    echo "== $name (excluded, see script)"
    continue
  fi
  echo "== $name"
  if ! node "$cli" validate "$dir"; then fail=1; fi
  if ! node "$cli" marketplace audit "$dir"; then fail=1; fi
  if [ -d "$dir/tests" ]; then
    if ! node --test "$dir"tests/*.test.mjs; then fail=1; fi
  fi
done
if [ "$fail" != "0" ]; then
  echo "validate-examples: FAILED"
  exit 1
fi
echo "validate-examples: all examples valid, audited and tested"
