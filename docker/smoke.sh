#!/usr/bin/env bash
set -euo pipefail
IMAGE=${1:?local image}
docker run --rm --network none "$IMAGE" sh -ec '
  ! command -v npm && ! command -v npx &&
  command -v pdfsig && test -s public/fonts/inter-regular.ttf && test -d build/client/assets &&
  test -x /app/node_modules/.bin/prisma && test -s preflight.mjs'
if output=$(docker run --rm --network none "$IMAGE" node /app/apps/remix/preflight.mjs 2>&1); then
  exit 1
fi
grep -Fq 'Signing preflight failed' <<< "$output"
NET="documenso-smoke-$$"
docker network create "$NET"

cleanup() {
  docker ps -aq --filter "network=$NET" | while read -r id; do
    docker rm -f "$id" >/dev/null 2>&1 || true
  done
  docker network rm "$NET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker run -d --name smoke-postgres --network "$NET" \
  -e POSTGRES_USER=documenso \
  -e POSTGRES_PASSWORD=password \
  -e POSTGRES_DB=documenso \
  postgres:16

docker run -d --name smoke-valkey --network "$NET" \
  valkey/valkey:8-alpine valkey-server --appendonly yes --maxmemory-policy noeviction

docker run -d --name smoke-gotenberg --network "$NET" \
  -e GOTENBERG_API_BASIC_AUTH_USERNAME=documenso \
  -e GOTENBERG_API_BASIC_AUTH_PASSWORD=smoke-gotenberg-password \
  gotenberg/gotenberg:8-libreoffice \
  gotenberg --api-enable-basic-auth --libreoffice-deny-private-ips --pdfengines-disable-routes --webhook-disable --api-timeout=60s

PG_READY=0
for _ in $(seq 1 30); do
  if docker exec smoke-postgres pg_isready -h 127.0.0.1 -p 5432 -U documenso -d documenso >/dev/null 2>&1; then
    PG_READY=1
    break
  fi
  sleep 1
done

if [ "$PG_READY" -ne 1 ]; then
  docker logs smoke-postgres || true
  echo "Postgres failed to accept TCP connections on 127.0.0.1:5432"
  exit 1
fi

docker run -d --name smoke-app --network "$NET" -p 127.0.0.1:3000:3000 \
  -e NEXT_PRIVATE_NO_STORE=true \
  -e PORT=3000 \
  -e NEXTAUTH_SECRET="smoke-test-nextauth-secret-32-chars-minimum" \
  -e NEXT_PRIVATE_ENCRYPTION_KEY="smoke-test-encryption-key-32-chars-min" \
  -e NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY="smoke-test-secondary-key-32-chars-min" \
  -e NEXT_PUBLIC_WEBAPP_URL="http://127.0.0.1:3000" \
  -e NEXT_PRIVATE_INTERNAL_WEBAPP_URL="http://127.0.0.1:3000" \
  -e NEXT_PRIVATE_DATABASE_URL="postgres://documenso:password@smoke-postgres:5432/documenso" \
  -e NEXT_PRIVATE_DIRECT_DATABASE_URL="postgres://documenso:password@smoke-postgres:5432/documenso" \
  -e NEXT_PRIVATE_JOBS_PROVIDER="bullmq" \
  -e NEXT_PRIVATE_REDIS_URL="redis://smoke-valkey:6379" \
  -e NEXT_PRIVATE_DOCUMENT_CONVERSION_URL="http://smoke-gotenberg:3000" \
  -e NEXT_PRIVATE_DOCUMENT_CONVERSION_USERNAME="documenso" \
  -e NEXT_PRIVATE_DOCUMENT_CONVERSION_PASSWORD="smoke-gotenberg-password" \
  -e NEXT_PRIVATE_SMTP_TRANSPORT="smtp-auth" \
  -e NEXT_PRIVATE_SMTP_HOST="127.0.0.1" \
  -e NEXT_PRIVATE_SMTP_PORT="2500" \
  -e NEXT_PRIVATE_SMTP_FROM_NAME="Oppulence Sign" \
  -e NEXT_PRIVATE_SMTP_FROM_ADDRESS="noreply@example.com" \
  -e NEXT_PRIVATE_SIGNING_TRANSPORT="local" \
  -e NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA="true" \
  "$IMAGE"

READY=0
for _ in $(seq 1 60); do
  if curl -fsS --max-time 5 http://127.0.0.1:3000/api/health 2>/dev/null |
    jq -e '.checks.conversion.status == "ok" and .checks.database.status == "ok"' >/dev/null; then
    READY=1
    break
  fi
  sleep 2
done

if [ "$READY" -ne 1 ]; then
  echo "App startup failed"
  echo "Container failed to become healthy on /api/health"
  exit 1
fi

echo "Verifying /api/health/signing-cert..."
CERT_BODY="$(curl -sS http://127.0.0.1:3000/api/health/signing-cert)"
printf '%s\n' "$CERT_BODY" | grep -q '"provider"'

echo "Verifying AGPL Section 13 Link header on /api/v2/openapi.json..."
HEADERS="$(curl -sSI http://127.0.0.1:3000/api/v2/openapi.json)"
printf '%s\n' "$HEADERS" | grep -Fiq "link: <https://github.com/Oppulence-Engineering/documenso/tree/$GITHUB_SHA>; rel=\"source\""

grep -Fiq "cache-control: private, no-store" <<< "$HEADERS"
echo "Container live smoke test passed."
