#!/usr/bin/env bash
# Scaffold smoke test: every template generates a plugin whose README
# commands and starter tests pass, and which validates and audits clean.
# The SDK is not on npm yet, so platform/compliance scaffolds install the
# locally packed SDK tarball exactly as their README instructs.
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
cli="$root/packages/js-sdk/dist/cli.js"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# Python is rejected clearly and creates nothing.
if node "$cli" init python "Nope" --out "$tmp/python-out" >"$tmp/python.log" 2>&1; then
  echo "FAIL: python scaffold was not rejected"
  exit 1
fi
grep -q "Python is not supported" "$tmp/python.log"
if [ -e "$tmp/python-out" ]; then
  echo "FAIL: python scaffold created files"
  exit 1
fi
echo "== python scaffold rejected, nothing created"

tarball="$(cd packages/js-sdk && npm pack --pack-destination "$tmp" 2>/dev/null | tail -n 1)"
echo "== packed SDK tarball: $tarball"

for kind in platform compliance country; do
  echo "== scaffold $kind"
  node "$cli" init "$kind" "Smoke $kind" --out "$tmp/out"
  dir="$(find "$tmp/out" -maxdepth 1 -type d -name "*smoke-$kind" | head -n 1)"
  test -n "$dir"
  test -f "$dir/README.md"
  test -f "$dir/tests/scaffold.test.mjs"
  (cd "$dir" && node --test tests/*.test.mjs)
  node "$cli" validate "$dir"
  node "$cli" marketplace audit "$dir"
  if [ "$kind" != "country" ]; then
    (cd "$dir" && npm install --no-audit --no-fund "$tmp/$tarball" >/dev/null && npm run build && npm test && npx sampati-sdk validate .)
  fi
  rm -rf "$tmp/out"
done
echo "scaffold-smoke: all templates generate working plugins"
