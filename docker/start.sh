#!/bin/sh
set -eu

printf "Starting Oppulence Sign (Documenso fork)...\n\n"
printf "Checking PDF signing configuration...\n"

SIGNING_TRANSPORT="${NEXT_PRIVATE_SIGNING_TRANSPORT:-local}"

case "$SIGNING_TRANSPORT" in
  gcloud-hsm)
    HAS_HSM_KEY=0
    HAS_HSM_CERT=0

    if [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH:-}" ]; then
      HAS_HSM_KEY=1
    fi

    if [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS:-}" ] \
      || [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_CONTENTS:-}" ] \
      || [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_SECRET_MANAGER_CERT_PATH:-}" ] \
      || { [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_FILE_PATH:-}" ] && [ -r "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_FILE_PATH}" ]; } \
      || { [ -n "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_PATH:-}" ] && [ -r "${NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_PATH}" ]; }; then
      HAS_HSM_CERT=1
    fi

    if [ "$HAS_HSM_KEY" -eq 1 ] && [ "$HAS_HSM_CERT" -eq 1 ]; then
      printf "OK: Google Cloud HSM signing configured (no local cert.p12 required).\n"
    else
      printf "WARN: NEXT_PRIVATE_SIGNING_TRANSPORT=gcloud-hsm is missing required configuration:\n"
      if [ "$HAS_HSM_KEY" -eq 0 ]; then
        printf "  - NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH is unset\n"
      fi
      if [ "$HAS_HSM_CERT" -eq 0 ]; then
        printf "  - No readable HSM certificate/chain env var or file path configured\n"
      fi
      printf "  Check /api/health/signing-cert for detailed diagnostics.\n"
    fi
    ;;

  local)
    CERT_PATH="${NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH:-/opt/documenso/cert.p12}"

    if [ -n "${NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS:-}" ]; then
      printf "OK: Inline local signing certificate configured via NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS.\n"
    elif [ -f "$CERT_PATH" ] && [ -r "$CERT_PATH" ]; then
      printf "OK: Local certificate file found and readable at %s.\n" "$CERT_PATH"
    else
      printf "WARN: Local certificate not found or not readable at %s.\n" "$CERT_PATH"
      printf "Tip: Set NEXT_PRIVATE_SIGNING_TRANSPORT=gcloud-hsm for production HSM signing,\n"
      printf "     or mount/set NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH / NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS.\n"
    fi
    ;;

  *)
    printf "INFO: Signing transport configured as '%s'.\n" "$SIGNING_TRANSPORT"
    ;;
esac

if [ -n "${PREFLIGHT_KEY_VERSION:-}${PREFLIGHT_CERT_SHA256:-}" ]; then
  node /app/apps/remix/preflight.mjs --identity-only
fi

PORT_VALUE="${PORT:-3000}"

printf "\nUseful Endpoints & Links:\n"
printf "  Health check:         http://localhost:%s/api/health\n" "$PORT_VALUE"
printf "  Signing cert health:  http://localhost:%s/api/health/signing-cert\n" "$PORT_VALUE"
printf "  Source repository:    https://github.com/Oppulence-Engineering/documenso\n\n"

# The Prisma schema requires a direct URL. Without a connection pooler, it is the same as the database URL.
export NEXT_PRIVATE_DIRECT_DATABASE_URL="${NEXT_PRIVATE_DIRECT_DATABASE_URL:-${NEXT_PRIVATE_DATABASE_URL:-}}"

if [ "${SKIP_MIGRATIONS:-false}" = "true" ]; then
  printf "Skipping database migrations (SKIP_MIGRATIONS=true).\n"
else
  printf "Running database migrations...\n"
  /app/node_modules/.bin/prisma migrate deploy --schema ../../packages/prisma/schema.prisma
fi

printf "Starting server on 0.0.0.0:%s...\n" "$PORT_VALUE"
exec env HOSTNAME=0.0.0.0 node build/server/main.js
