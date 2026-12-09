#!/usr/bin/env bash
set -euo pipefail
docker compose build dashboard
openssl rand -hex 32 | docker compose run --rm -T dashboard set-password --stdin
docker compose up -d --wait
trap 'docker compose down' EXIT
curl -fsS http://127.0.0.1:8765/healthz
test "$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:8765/api/runs)" = 401
docker build --platform linux/amd64 --target cli -t cehgate-cli:0.5.0 .
docker run --rm --entrypoint python -v "$PWD:/work:ro" cehgate-cli:0.5.0 -m unittest discover -s tests -v
node --test tests/*.cjs
