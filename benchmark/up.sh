#!/usr/bin/env bash
# Start the SecRecon live benchmark targets. Run only on a host you own.
set -euo pipefail
cd "$(dirname "$0")"
echo "Starting Juice Shop (:8081) and VAmPI (:8082)…"
echo "Run this only on infrastructure you own, and remove public exposure after the scan."
docker compose -f docker-compose.yml up -d "$@"
echo "Up. Next: verify DNS ownership, edit scope.benchmark-live.yaml, then run an engagement."
