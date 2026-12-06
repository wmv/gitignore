#!/usr/bin/env bash
# usage: ./run.sh AO     (cron: 0 7 * * * /path/to/radar/run.sh AO)
set -euo pipefail
cd "$(dirname "$0")"
docker build -q -t landing-radar . >/dev/null
mkdir -p data && chmod 777 data
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  --memory 256m --pids-limit 64 --tmpfs /tmp \
  -v "$PWD/data:/data" landing-radar "${1:-AO}" /data
