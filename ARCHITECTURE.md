# Oppulence Sign Architecture

This document describes the architecture of **Oppulence Sign** (`Oppulence-Engineering/documenso`), a pure **AGPL-3.0** self-hosted document signing platform.

## Overview

Oppulence Sign is built as a TypeScript **monorepo** using npm workspaces and Turborepo. It provides multi-tenant document preparation, cryptographic PAdES-B-LTA signing, Standard Webhooks V2 delivery, public zero-upload SHA-256 verification, and instance/organisation-scoped REST & tRPC APIs.

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│                        React Router v7 + Hono Server (apps/remix)                    │
├──────────────┬──────────────┬──────────────┬──────────────┬──────────────┬───────────┤
│  /api/v1/*   │  /api/v2/*   │ /api/trpc/*  │ /api/files/* │ /api/webhooks│  React 19 │
│  (ts-rest)   │ (tRPC+OpenAPI│   (tRPC)     │ (OTP-gated)  │ (AWS SNS)    │  UI/SSR   │
│              │ + /verify)   │              │              │              │           │
├──────────────┴──────────────┴──────────────┴──────────────┴──────────────┴───────────┤
│  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌─────────┐  ┌──────────┐  ┌─────────────┐  │
│  │  @api   │  │  @trpc  │  │  @lib   │  │  @email │  │ @signing │  │   @prisma   │  │
│  │ (REST)  │  │  (RPC)  │  │ (CORE)  │  │ (SESv2) │  │ (PAdES)  │  │ (PG+Kysely) │  │
│  └─────────┘  └─────────┘  └────┬────┘  └─────────┘  └──────────┘  └─────────────┘  │
│                                 │                                                    │
│        ┌────────────────────────┼────────────────────────┬───────────────────────┐   │
│        ▼                        ▼                        ▼                       ▼   │
│ ┌─────────────┐          ┌─────────────┐          ┌─────────────┐        ┌─────────┐ │
│ │   Storage   │          │    Jobs     │          │ PDF Signing │        │ Convert │ │
│ │ DB / S3 /   │          │   BullMQ    │          │ Local P12 / │        │Gotenberg│ │
│ │ R2 / WORM   │          │  (Valkey) / │          │  GCP Cloud  │        │  8 +    │ │
│ │  Archival   │          │Local/Inngest│          │ HSM + TSA   │        │  Typst  │ │
│ └─────────────┘          └─────────────┘          └─────────────┘        └─────────┘ │
└──────────────────────────────────────────────────────────────────────────────────────┘
```

## Monorepo Structure

### Applications (`apps/`)

| Package                   | Description                                                      | Port |
| ------------------------- | ---------------------------------------------------------------- | ---- |
| `@documenso/remix`        | Main web application — React 19 + React Router v7 on Hono server | 3000 |
| `@documenso/openpage-api` | Public analytics API                                             | 3003 |
| `@documenso/docs`         | Documentation site (pure AGPL-3.0 content)                       | 3004 |

### Core Packages (`packages/`)

| Package              | Description                                                        |
| -------------------- | ------------------------------------------------------------------ |
| `@documenso/lib`     | Core business logic (server-only, client-only, universal, jobs)    |
| `@documenso/trpc`    | tRPC API layer with OpenAPI v2 generation (`/api/v2/openapi.json`) |
| `@documenso/api`     | Legacy REST API v1 layer using `ts-rest`                           |
| `@documenso/prisma`  | PostgreSQL schema, Prisma ORM, and Kysely types                    |
| `@documenso/ui`      | UI component library (Shadcn UI + Radix + Tailwind CSS)            |
| `@documenso/email`   | React Email templates + transports (`sesv2`, `smtp-*`, `resend`)   |
| `@documenso/auth`    | Authentication (OAuth via Arctic, WebAuthn/Passkeys, sessions)     |
| `@documenso/signing` | PAdES-B-LTA signing (Local P12, Google Cloud HSM, RFC 3161 TSA)    |
| `@documenso/assets`  | Static assets                                                      |

### Supporting Packages

| Package                      | Description                                               |
| ---------------------------- | --------------------------------------------------------- |
| `@documenso/app-tests`       | Playwright E2E suite (API, UI, mobile, WCAG 2.1 AA axe)   |
| `@documenso/tailwind-config` | Shared Tailwind CSS configuration                         |
| `@documenso/tsconfig`        | Shared TypeScript configs and `process-env.d.ts` bindings |

## Tech Stack

| Category       | Technology                                                          |
| -------------- | ------------------------------------------------------------------- |
| Frontend       | React 19, React Router v7, Tailwind CSS, Radix UI, Shadcn UI        |
| Server         | Hono (CSP nonces, CSRF, body limits, Idempotency-Key, AGPL §13 Link)|
| Database       | PostgreSQL 15+, Prisma ORM, Kysely                                  |
| Queue / Cache  | BullMQ + Valkey / Redis (or Local / Inngest)                        |
| Storage        | S3 / Cloudflare R2 + optional dual-tier S3 Object Lock (WORM)       |
| PDF Signing    | `@libpdf/core`, PAdES-B-LTA (`ETSI.CAdES.detached`), GCP Cloud HSM  |
| PDF Conversion | Gotenberg 8 (LibreOffice/Chromium, SSRF-hardened) + optional Typst  |
| Email          | React Email, Nodemailer, native AWS SESv2 + SNS bounce forwarding   |
| Webhooks       | Standard Webhooks V2 (`whsec_`, HMAC-SHA256, 24h retry + DLQ)       |
| Verification   | Public zero-upload browser SHA-256 `/verify` + `GET /api/v2/verify` |
| i18n           | Lingui (11 locales including `pt` → `pt-BR` alias)                  |
| Testing        | Vitest, Playwright, `@axe-core/playwright`, Poppler `pdfsig`        |

## API & Multi-Tenancy Architecture

### API V2 (`/api/v2/*`)

- **Framework**: tRPC + `trpc-to-openapi`, plus dedicated Hono routes for streaming downloads (`/api/v2/.../download`) and unauthenticated public seal verification (`GET /api/v2/verify/:sha256`).
- **Tenant Scopes**: `TEAM`, `ORGANISATION` (`x-team-id`), and `INSTANCE` (`x-team-id` / `x-organisation-id`).
- **Idempotency**: Mutating envelope creation, distribution, template use, and batch field creation endpoints honor the `Idempotency-Key` header with payload hash verification and 24-hour TTL deduplication.
- **Coordinates**: `POST /api/v2/envelope/field/create-many` accepts `coordinateSpace: 'percent' | 'normalized_0_1'`.
- **OpenAPI Spec**: Live at `GET /api/v2/openapi.json` and validated in CI via `npx tsx scripts/verify-openapi-v2.mjs`.

## Swappable Providers

### Storage (`NEXT_PUBLIC_UPLOAD_TRANSPORT`)

| Provider | Description                                                | Env Value  |
| -------- | ---------------------------------------------------------- | ---------- |
| Database | Base64 rows in PostgreSQL (development only)               | `database` |
| S3 / R2  | S3-compatible object storage with `org_<id>/team_<id>/`    | `s3`       |

Optional **Dual-Tier WORM Archival** (`NEXT_PRIVATE_ARCHIVE_S3_BUCKET`): after PAdES-B-LTA sealing completes, `internal.archive-sealed-envelope` replicates `{ sealedPdf, completionCert, detachedProofJson }` to a secondary bucket with `ChecksumSHA256`, `ContentMD5`, and S3 Object Lock (`GOVERNANCE` / `COMPLIANCE`) retention headers.

### PDF Signing (`NEXT_PRIVATE_SIGNING_TRANSPORT`)

| Provider         | Description                                     | Env Value    |
| ---------------- | ----------------------------------------------- | ------------ |
| Local            | PKCS#12 (`.p12`) certificate file / env         | `local`      |
| Google Cloud HSM | GCP Cloud KMS asymmetric HSM key + BYO AATL CA  | `gcloud-hsm` |

See [`SIGNING.md`](SIGNING.md) for the complete GCP Cloud HSM + AATL setup, RFC 3161 TSA failover, certificate rotation, and `pdfsig` verification runbook.

### Email (`NEXT_PRIVATE_SMTP_TRANSPORT`)

| Provider     | Description                                                | Env Value      |
| ------------ | ---------------------------------------------------------- | -------------- |
| AWS SESv2    | Native SESv2 (`SendEmailCommand`, DKIM Config Sets, NONE)  | `sesv2`        |
| SMTP Auth    | Standard SMTP with username/password                       | `smtp-auth`    |
| SMTP API     | SMTP with API key                                          | `smtp-api`     |
| Resend       | Resend HTTP API                                            | `resend`       |
| MailChannels | MailChannels HTTP API                                      | `mailchannels` |

AWS SNS bounce/complaint notifications can be posted to `POST /api/webhooks/ses-sns`, which verifies the AWS SNS X.509 signature and emits signed `envelope.email_bounced` Standard Webhooks V2 events.

### Background Jobs (`NEXT_PRIVATE_JOBS_PROVIDER`)

| Provider | Description                                       | Env Value         |
| -------- | ------------------------------------------------- | ----------------- |
| Local    | In-process / database-backed (development)        | `local` (default) |
| BullMQ   | Valkey / Redis durable queue + DLQ (production)   | `bullmq`          |
| Inngest  | External workflow runner                          | `inngest`         |

### PDF Conversion (`NEXT_PRIVATE_DOCUMENT_CONVERSION_URL`)

- **Gotenberg 8** (LibreOffice / Chromium) with client-side SSRF URL blocking (cloud metadata `169.254.169.254`, RFC 1918 private networks, loopback, `file://`), payload byte caps, post-render page caps, optional PDF/A-2b output, structured `422`/`504` errors, and non-fatal health reporting in `GET /api/health`.
- **Optional Typst Adapter** (`NEXT_PRIVATE_TYPST_ENABLED=true`): sandboxed `--root` deterministic template compilation.

## AGPL-3.0 Compliance & Security Boundaries

- Pure **AGPL-3.0** codebase enforced in CI by `scripts/check-agpl-boundary.mjs` (zero proprietary modules or commercial license checks).
- Every HTTP API response emits RFC 8288 `Link: <source-url>; rel="source"` and UI pages render the AGPL §13 source disclosure link.
- Recipient pre-view OTP confidentiality gate (`TWO_FACTOR_AUTH` / `EXTERNAL_TWO_FACTOR_AUTH` / `otp.dispatch` SMS webhook) guards all `/api/files/token/:token/*` byte streams before viewing.
