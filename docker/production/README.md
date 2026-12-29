# Production Docker Deployment

This directory contains the reference single-host Docker Compose stack for **Oppulence Sign** (`ghcr.io/oppulence-engineering/documenso`).

## Quickstart

1. Copy `.env.example` from the repository root into an environment file and fill in all required secrets (`NEXTAUTH_SECRET`, `NEXT_PRIVATE_ENCRYPTION_KEY`, `NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY`, database credentials, SMTP credentials, and signing configuration).
2. Set `DOCUMENSO_IMAGE_DIGEST` in the environment file to the verified release digest (`sha256:` followed by 64 lowercase hexadecimal characters). Validate your Compose configuration before starting.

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

The [publisher](../../.github/workflows/publish.yml) builds for `linux/amd64`. It tests the image with temporary PostgreSQL, Valkey and Gotenberg containers, verifies the health endpoints and AGPL source link, and scans the image before publishing. Verify the build attestation against the expected repository and revision before using its digest. The publisher does not update a floating tag.

The release workflow no longer publishes ARM64 images. For an existing ARM64 installation, retain the previous verified digest for rollback, prepare an AMD64 host and rehearse the restore and migration there. Drain writers and workers on the old host before switching. Verify health, document access and a synthetic signature before resuming traffic. Never run both worker sets against the live queue during the move.

For Kubernetes deployments with HPA, NetworkPolicies, and Gotenberg sidecar isolation, see [`deploy/k8s/README.md`](../../deploy/k8s/README.md).

## Optional SES web identity

For `NEXT_PRIVATE_SMTP_TRANSPORT=sesv2`, set `NEXT_PRIVATE_AWS_SES_REGION`, `NEXT_PRIVATE_AWS_SES_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE=/run/oidc/token` in the environment file. Omit static SES credentials. Add a local Compose override to mount the directory where your issuer rotates the token file. Keep it outside the repository and readable by the container user.

```yaml
services:
  documenso:
    volumes:
      - /path/to/issuer-directory:/run/oidc:ro
```

Pass the override with a second `-f` flag. Deployments using the default credential chain can omit the role and override.
