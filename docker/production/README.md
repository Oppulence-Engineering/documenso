# Production Docker Deployment

This directory contains the reference single-host Docker Compose stack for **Oppulence Sign** (`ghcr.io/oppulence-engineering/documenso`).

## Quickstart

1. Copy `.env.example` from the repository root into an environment file and fill in all required secrets (`NEXTAUTH_SECRET`, `NEXT_PRIVATE_ENCRYPTION_KEY`, `NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY`, database credentials, SMTP credentials, and signing configuration).
2. Validate your Compose configuration before starting:

```sh
docker compose -f docker/production/compose.yml --env-file .env.production config
```

3. Start the core stack (Postgres + App):

```sh
docker compose -f docker/production/compose.yml --env-file .env.production up -d
```

4. Enable optional durable background jobs (Valkey/BullMQ) and/or hardened DOCX conversion (Gotenberg):

```sh
# Valkey for BullMQ jobs + webhook DLQ:
docker compose -f docker/production/compose.yml --env-file .env.production --profile bullmq up -d

# Hardened Gotenberg for DOCX -> PDF conversion:
docker compose -f docker/production/compose.yml --env-file .env.production --profile gotenberg up -d

# Both profiles together:
docker compose -f docker/production/compose.yml --env-file .env.production --profile full up -d
```

## Signing Configuration

- **Recommended (`gcloud-hsm`):** Set `NEXT_PRIVATE_SIGNING_TRANSPORT=gcloud-hsm`, `NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH`, a certificate chain source (`NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS` or Secret Manager path), and `NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY`. No local `/opt/documenso/cert.p12` mount is required.
- **Local P12 (staging/dev only):** Set `NEXT_PRIVATE_SIGNING_TRANSPORT=local` and supply `NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS` (base64) or mount a read-only `.p12` volume and set `NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH`.

## Health & Monitoring Endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /api/health` | Process liveness & readiness probe |
| `GET /api/health/signing-cert` | Signing certificate validity, expiry countdown, and staged slot inspection (`?format=prometheus` for Prometheus scraping) |
| `GET /api/v2/openapi.json` | OpenAPI schema + AGPL-3.0 §13 `Link: <...>; rel="source"` header |

## Multi-Arch Container Verification

Images published to `ghcr.io/oppulence-engineering/documenso` support both `linux/amd64` and `linux/arm64`. The release workflow (`.github/workflows/publish.yml`) runs a live smoke test against ephemeral Postgres, Valkey, and Gotenberg containers and verifies `/api/health`, `/api/health/signing-cert`, and the AGPL §13 `Link` header before tagging `:latest` or release manifests.

For Kubernetes deployments with HPA, NetworkPolicies, and Gotenberg sidecar isolation, see [`deploy/k8s/README.md`](../../deploy/k8s/README.md).
