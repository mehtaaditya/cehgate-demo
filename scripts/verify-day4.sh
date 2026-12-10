#!/usr/bin/env bash
set -euo pipefail
# Use a disposable Compose project so testing cannot reset the user's dashboard password.
export COMPOSE_PROJECT_NAME="cehgatecheck${RANDOM}$$"
trap 'docker compose down -v' EXIT
docker compose build dashboard
python3 scripts/verify-compose.py
docker build --platform linux/amd64 --target cli -t cehgate-cli:0.6.0 .
docker run --rm --entrypoint python -v "$PWD:/work:ro" cehgate-cli:0.6.0 -m unittest discover -s tests -v
node --test tests/*.cjs
