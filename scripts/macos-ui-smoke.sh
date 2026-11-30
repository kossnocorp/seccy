#!/usr/bin/env bash
set -eu

cd "${SECCY_SMOKE_REPO:-$HOME/code/tmp/seccy-test}"
nested=${SECCY_SMOKE_NESTED_REPO:-nested/deeply/another/git/repo}

seccy s exec VERY_SECRET -- echo
seccy s exec VERY_SECRET VERY_SECRET2 VERY_SECRET3 VERY_SECRET4 VERY_SECRET5 -- echo

printf '\nTest\n' >> README.md
git add -- README.md
git commit --only -m "Test" -- README.md
git push
git pull

cd "$nested"
git push
