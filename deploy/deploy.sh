#!/usr/bin/env bash
# SecRecon VM update — mirrors the RepoRecon deploy flow (git pull, ci, build,
# restart, health check). Run from the repo root on the VM: ./deploy/deploy.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> pulling latest"
git checkout -- package-lock.json 2>/dev/null || true
git pull --ff-only

echo "==> installing (clean)"
npm ci

echo "==> refreshing framework caches (ATT&CK, ATLAS, D3FEND)"
npm run ingest
npm run ingest:intel || echo "threat-intel feed not refreshed (KEV); findings will be ranked without it"

echo "==> building"
npm run build
# refuse to restart on a missing build, like the RepoRecon guard
test -f .next/BUILD_ID || { echo "build produced no .next/BUILD_ID — aborting restart"; exit 1; }

echo "==> restarting service"
sudo systemctl restart secrecon

echo "==> health check"
sleep 2
if curl -fsS http://127.0.0.1:3002/api/health >/dev/null; then
  echo "ok — secrecon is up"
else
  echo "health check failed — check: journalctl -u secrecon -n 50"
  exit 1
fi
