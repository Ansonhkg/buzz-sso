#!/usr/bin/env bash
# Full Google-shaped OIDC path via vercel-labs/emulate (no real Google Cloud).
#
# Flow:
#   1) ensure emulate Google is up (:4002)
#   2) start buzz-sso-server in emulate-google profile
#   3) non-interactive OAuth (pick alice) → id_token
#   4) buzz-sso google-poc → verify → bind → NIP-42
#
# Interactive browser UI:
#   OPEN_BROWSER=1 ./scripts/poc-google.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

EMULATE_URL="${EMULATE_GOOGLE_URL:-http://127.0.0.1:4002}"
# emulate discovery issuer is typically http://localhost:4002 — match token iss
ISSUER="${BUZZ_SSO_ISSUER:-http://localhost:4002}"
CLIENT_ID="${GOOGLE_CLIENT_ID:-buzz-sso-poc.apps.googleusercontent.com}"
CLIENT_SECRET="${GOOGLE_CLIENT_SECRET:-buzz-sso-poc-secret}"
REDIRECT_URI="${GOOGLE_REDIRECT_URI:-http://127.0.0.1:8765/callback}"
SSO_BIND="${BUZZ_SSO_BIND:-127.0.0.1:8799}"
SSO_BASE="http://${SSO_BIND}"
EMAIL="${GOOGLE_POC_EMAIL:-alice@example.com}"
OPEN_BROWSER="${OPEN_BROWSER:-0}"

echo "== building =="
cargo build -q -p buzz-sso-server -p buzz-sso-cli

EMULATE_PID=""
cleanup_emulate() {
  if [[ -n "${EMULATE_PID}" ]]; then
    kill "${EMULATE_PID}" 2>/dev/null || true
  fi
}

echo "== ensure emulate Google =="
if ! curl -sf "${EMULATE_URL}/.well-known/openid-configuration" >/dev/null; then
  echo "emulate not running — starting in background..."
  # Don't use start script's exec path; invoke npx directly so we can kill it.
  npx --yes emulate@0.9.0 --service google --port "${EMULATE_GOOGLE_PORT:-4002}" \
    --seed "${ROOT}/emulate.config.yaml" >/tmp/buzz-sso-emulate.log 2>&1 &
  EMULATE_PID=$!
  for _ in $(seq 1 80); do
    if curl -sf "${EMULATE_URL}/.well-known/openid-configuration" >/dev/null; then
      break
    fi
    sleep 0.25
  done
fi
if ! curl -sf "${EMULATE_URL}/.well-known/openid-configuration" >/dev/null; then
  echo "emulate failed to start; see /tmp/buzz-sso-emulate.log" >&2
  exit 1
fi

# Prefer issuer from discovery so JWT iss matches
DISC_ISS=$(curl -sf "${EMULATE_URL}/.well-known/openid-configuration" | python3 -c "import sys,json; print(json.load(sys.stdin)['issuer'])")
ISSUER="${DISC_ISS:-$ISSUER}"
echo "  issuer=${ISSUER}"

echo "== start buzz-sso-server (emulate-google) =="
rm -f "${ROOT}/buzz-sso-google.db"
BUZZ_SSO_DATABASE="sqlite:${ROOT}/buzz-sso-google.db" \
BUZZ_SSO_BIND="${SSO_BIND}" \
BUZZ_SSO_ISSUER="${ISSUER}" \
BUZZ_SSO_AUDIENCE="${CLIENT_ID}" \
BUZZ_SSO_PROFILE=emulate-google \
BUZZ_SSO_DEMO=false \
  cargo run -q -p buzz-sso-server &
SERVER_PID=$!
cleanup_all() {
  kill "$SERVER_PID" 2>/dev/null || true
  cleanup_emulate 2>/dev/null || true
}
trap cleanup_all EXIT

for _ in $(seq 1 40); do
  curl -sf "${SSO_BASE}/health" >/dev/null && break
  sleep 0.25
done
curl -sf "${SSO_BASE}/health" >/dev/null

echo "== OAuth code flow (user=${EMAIL}) =="
if [[ "${OPEN_BROWSER}" == "1" ]]; then
  AUTH_URL="${ISSUER}/o/oauth2/v2/auth?client_id=${CLIENT_ID}&redirect_uri=$(python3 -c "import urllib.parse; print(urllib.parse.quote('${REDIRECT_URI}', safe=''))")&response_type=code&scope=openid%20email%20profile&state=buzz-sso"
  echo "Open this URL, pick a user, then paste the redirect URL:"
  echo "  ${AUTH_URL}"
  if command -v open >/dev/null 2>&1; then open "${AUTH_URL}" || true; fi
  read -r -p "Paste full redirect URL: " REDIRECT_BACK
  CODE=$(python3 -c "import sys,urllib.parse; u=urllib.parse.urlparse(sys.argv[1]); print(urllib.parse.parse_qs(u.query).get('code',[''])[0])" "${REDIRECT_BACK}")
else
  # Non-interactive: POST the user-picker form (same as clicking Alice)
  LOC=$(curl -sS -D - -o /dev/null -X POST "${ISSUER}/o/oauth2/v2/auth/callback" \
    --data-urlencode "email=${EMAIL}" \
    --data-urlencode "redirect_uri=${REDIRECT_URI}" \
    --data-urlencode "scope=openid email profile" \
    --data-urlencode "state=buzz-sso" \
    --data-urlencode "client_id=${CLIENT_ID}" \
    | tr -d '\r' | awk 'tolower($1)=="location:"{print $2; exit}')
  if [[ -z "${LOC}" ]]; then
    echo "failed to get OAuth redirect from emulate" >&2
    exit 1
  fi
  CODE=$(python3 -c "import sys,urllib.parse; u=urllib.parse.urlparse(sys.argv[1]); print(urllib.parse.parse_qs(u.query).get('code',[''])[0])" "${LOC}")
  echo "  code=${CODE:0:12}..."
fi

if [[ -z "${CODE}" ]]; then
  echo "missing authorization code" >&2
  exit 1
fi

echo "== token exchange =="
TOKEN_JSON=$(curl -sS -X POST "${ISSUER}/oauth2/token" \
  -H 'Content-Type: application/x-www-form-urlencoded' \
  --data-urlencode "grant_type=authorization_code" \
  --data-urlencode "code=${CODE}" \
  --data-urlencode "redirect_uri=${REDIRECT_URI}" \
  --data-urlencode "client_id=${CLIENT_ID}" \
  --data-urlencode "client_secret=${CLIENT_SECRET}")

ID_TOKEN=$(python3 -c "import sys,json; print(json.load(sys.stdin).get('id_token',''))" <<<"${TOKEN_JSON}")
if [[ -z "${ID_TOKEN}" ]]; then
  echo "token exchange failed: ${TOKEN_JSON}" >&2
  exit 1
fi
echo "  id_token length=${#ID_TOKEN}"

echo "== buzz-sso google-poc (verify → bind → NIP-42) =="
cargo run -q -p buzz-sso-cli -- google-poc \
  --base-url "${SSO_BASE}" \
  --id-token "${ID_TOKEN}"

echo "== done =="
