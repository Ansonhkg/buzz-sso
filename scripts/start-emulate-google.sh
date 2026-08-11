#!/usr/bin/env bash
# Start vercel-labs/emulate Google OIDC on :4002
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

PORT="${EMULATE_GOOGLE_PORT:-4002}"
SEED="${EMULATE_SEED:-$ROOT/emulate.config.yaml}"

if ! command -v npx >/dev/null 2>&1; then
  echo "npx not found — install Node.js 20+" >&2
  exit 1
fi

if curl -sf "http://127.0.0.1:${PORT}/.well-known/openid-configuration" >/dev/null 2>&1; then
  echo "emulate Google already running on :${PORT}"
  curl -sS "http://127.0.0.1:${PORT}/.well-known/openid-configuration" | head -c 200
  echo
  exit 0
fi

echo "starting emulate Google on http://127.0.0.1:${PORT}"
echo "  seed: ${SEED}"
echo "  stop with Ctrl+C"
echo
# Prefer 127.0.0.1 in docs; emulate may advertise localhost in discovery.
# buzz-sso server should use the same host as the token's iss claim.
exec npx --yes emulate@0.9.0 --service google --port "${PORT}" --seed "${SEED}"
