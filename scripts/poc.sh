#!/usr/bin/env bash
# Full demo-mode POC without Keycloak.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

DB="${BUZZ_SSO_DATABASE:-sqlite:${ROOT}/buzz-sso-poc.db}"
BIND="${BUZZ_SSO_BIND:-127.0.0.1:8799}"
BASE="http://${BIND}"

echo "== building =="
cargo build -q -p buzz-sso-server -p buzz-sso-cli

echo "== starting server on ${BIND} =="
rm -f "${ROOT}/buzz-sso-poc.db"
BUZZ_SSO_DATABASE="$DB" BUZZ_SSO_BIND="$BIND" BUZZ_SSO_DEMO=true \
  cargo run -q -p buzz-sso-server &
SERVER_PID=$!
cleanup() { kill "$SERVER_PID" 2>/dev/null || true; }
trap cleanup EXIT

for i in $(seq 1 40); do
  if curl -sf "${BASE}/health" >/dev/null; then
    break
  fi
  sleep 0.25
done
curl -sf "${BASE}/health" >/dev/null

echo "== running CLI poc =="
cargo run -q -p buzz-sso-cli -- poc --base-url "$BASE"

echo "== done =="
