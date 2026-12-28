# Kubernetes Deployment Reference

Generic, open-source Kubernetes reference manifests for running **Oppulence Sign** (`ghcr.io/oppulence-engineering/documenso`) in production. All secret values are referenced via `Secret` keys — never commit real credentials into manifests.

Use the [Helm chart](../helm/documenso/) for a new deployment. For this example, replace `sha256:REPLACE_WITH_VERIFIED_DIGEST` with the verified linux/amd64 manifest digest before applying the Deployment. The publisher does not update a floating tag. On a mixed cluster, schedule the workload only on nodes labeled `kubernetes.io/arch=amd64`. Follow the [ARM64 migration guidance](../../docker/production/README.md) before replacing an existing ARM64 release.

## Topology & Hardening Highlights

- **Non-root container execution:** Runs as UID/GID `1001` (`nodejs`), `allowPrivilegeEscalation: false`, all Linux capabilities dropped (`capabilities.drop: ["ALL"]`), and `seccompProfile.type: RuntimeDefault`.
- **Read-only root filesystem:** `readOnlyRootFilesystem: true` on the app container with an explicit `emptyDir` mounted at `/tmp` for temporary PDF/canvas buffers and GCP credentials staging.
- **Gotenberg sidecar isolation:** Gotenberg runs as a localhost-only sidecar (`127.0.0.1:3001`) with `--api-enable-basic-auth`, `--libreoffice-deny-private-ips`, `--pdfengines-disable-routes`, `--webhook-disable`, and strict memory limits. `networkpolicy.yaml` blocks pod egress to cloud metadata (`169.254.169.254/32`) and unapproved internal CIDRs.
- **Graceful BullMQ worker drain:** `docker/start.sh` executes Node via `exec`, ensuring `SIGTERM` reaches the server process directly. `deployment.yaml` sets `terminationGracePeriodSeconds: 60` and a 5-second `preStop` sleep so load balancers stop sending new traffic while in-flight PDF sealing and webhook jobs finish cleanly.
- **Externalized stateful dependencies:** PostgreSQL (managed or operator), Valkey/Redis (`--maxmemory-policy noeviction`), Cloudflare R2 / S3 object storage (with 365-day hot-tier lifecycle rule), Google Cloud HSM (Workload Identity Federation preferred over static JSON keys), and AWS SESv2 SMTP relay (with `NONE` opt-out for Virtual Deliverability / Essentials).

## Files

- [`serviceaccount.yaml`](./serviceaccount.yaml) — Dedicated `ServiceAccount` (`documenso`) ready for Workload Identity / IRSA annotations.
- [`deployment.yaml`](./deployment.yaml) — Hardened `Deployment` with app + optional Gotenberg sidecar, probes, and graceful shutdown.
- [`service.yaml`](./service.yaml) — ClusterIP `Service` targeting port `3000`.
- [`hpa.yaml`](./hpa.yaml) — `HorizontalPodAutoscaler` scaling on CPU and memory utilization.
- [`networkpolicy.yaml`](./networkpolicy.yaml) — Default-deny ingress/egress policy permitting ingress, Prometheus scraping, Postgres/Valkey, HTTPS/SMTP/OCSP, and optional GKE Workload Identity.
- [`values.example.yaml`](./values.example.yaml) — Helm-compatible configuration values template.

## Required Kubernetes Secret Keys (`documenso-secrets`)

Create the secret out-of-band (External Secrets Operator, Sealed Secrets, or KMS-backed CSI driver) with:

- `NEXTAUTH_SECRET`
- `NEXT_PRIVATE_ENCRYPTION_KEY`
- `NEXT_PRIVATE_ENCRYPTION_SECONDARY_KEY`
- `NEXT_PRIVATE_DATABASE_URL`
- `NEXT_PRIVATE_DIRECT_DATABASE_URL`
- `NEXT_PRIVATE_REDIS_URL`
- `NEXT_PRIVATE_UPLOAD_BUCKET`
- `NEXT_PRIVATE_UPLOAD_ENDPOINT` (required for Cloudflare R2 / S3-compatible object storage)
- `NEXT_PRIVATE_UPLOAD_ACCESS_KEY_ID`
- `NEXT_PRIVATE_UPLOAD_SECRET_ACCESS_KEY`
- `NEXT_PRIVATE_SMTP_HOST`
- `NEXT_PRIVATE_SMTP_PORT`
- `NEXT_PRIVATE_SMTP_USERNAME`
- `NEXT_PRIVATE_SMTP_PASSWORD`
- `NEXT_PRIVATE_DOCUMENT_CONVERSION_PASSWORD`
- `NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH`
- `NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS`
- `NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY`
