#!/usr/bin/env bash
# push-results.sh — commit the newest W0 result archive into results/ and push it.
set -euo pipefail
cd "$(dirname "$0")"
f=$(ls -t out/w0-*.tar.gz 2>/dev/null | head -1)
[ -n "$f" ] || { echo "push-results: no out/w0-*.tar.gz yet (run bash w0.sh <label> first)" >&2; exit 1; }
mkdir -p results
cp "$f" results/
git add "results/$(basename "$f")"
git -c user.name="${GIT_NAME:-w0-runner}" -c user.email="${GIT_EMAIL:-w0-runner@localhost}" commit -m "W0 results: $(basename "$f")"
git pull --rebase --quiet || true
git push
echo "push-results: pushed results/$(basename "$f")"
