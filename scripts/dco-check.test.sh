#!/usr/bin/env bash
# Regression test: a multi-commit range whose FIRST commit lacks sign-off
# must fail, even when the last commit is signed. The old HEAD~1..HEAD
# range passed exactly this shape.
set -euo pipefail
script_dir="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q -b main
git config user.name "DCO Test"
git config user.email "dco-test@example.invalid"
echo base > file.txt
git add file.txt
git commit -q -s -m "base"
base="$(git rev-parse HEAD)"
echo one >> file.txt
git add file.txt
git commit -q -m "unsigned first commit"
echo two >> file.txt
git add file.txt
git commit -q -s -m "signed second commit"
if bash "$script_dir/dco-check.sh" "$base..HEAD" >out.txt 2>&1; then
  echo "FAIL: unsigned first commit was not caught"
  cat out.txt
  exit 1
fi
grep -q "missing a valid Signed-off-by" out.txt
# A fully signed range passes.
git reset -q --hard "$base"
echo one >> file.txt
git add file.txt
git commit -q -s -m "signed first commit"
echo two >> file.txt
git add file.txt
git commit -q -s -m "signed second commit"
bash "$script_dir/dco-check.sh" "$base..HEAD" >/dev/null
# A tag push checks only the tagged commit, not all of history: tagging a
# signed commit passes even though an older unsigned commit exists.
git reset -q --hard "$base"
echo one >> file.txt
git add file.txt
git commit -q -m "old unsigned commit"
echo two >> file.txt
git add file.txt
git commit -q -s -m "signed tagged commit"
EVENT_NAME=push REF_TYPE=tag REF_NAME=v0.0.0 PUSH_AFTER="$(git rev-parse HEAD)" \
  bash "$script_dir/dco-check.sh" >/dev/null
# Tagging the unsigned commit itself still fails.
git reset -q --hard HEAD~1
if EVENT_NAME=push REF_TYPE=tag REF_NAME=v0.0.0 PUSH_AFTER="$(git rev-parse HEAD)" \
  bash "$script_dir/dco-check.sh" >out.txt 2>&1; then
  echo "FAIL: unsigned tagged commit was not caught"
  cat out.txt
  exit 1
fi
# A Development -> main promotion push does not re-check commits already
# reachable from origin/Development, but a direct unsigned push to main
# that is not on Development still fails.
git checkout -q -b Development
git update-ref refs/remotes/origin/Development HEAD
git checkout -q main
git merge -q --no-ff -m "promote Development to main" Development
EVENT_NAME=push REF_TYPE=branch REF_NAME=main \
  PUSH_BEFORE="$base" PUSH_AFTER="$(git rev-parse HEAD)" \
  bash "$script_dir/dco-check.sh" >/dev/null
echo direct >> file.txt
git add file.txt
git commit -q -m "direct unsigned push to main"
if EVENT_NAME=push REF_TYPE=branch REF_NAME=main \
  PUSH_BEFORE="HEAD~1" PUSH_AFTER="$(git rev-parse HEAD)" \
  bash "$script_dir/dco-check.sh" >out.txt 2>&1; then
  echo "FAIL: direct unsigned push to main was not caught"
  cat out.txt
  exit 1
fi
echo "dco-check.test.sh: ok"
