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
echo "dco-check.test.sh: ok"
