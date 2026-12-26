# Multi-Tenant Provisioning & Isolation Runbook

This runbook documents the recommended provisioning topology for operating Oppulence Sign (Documenso AGPL-3.0 fork) in a multi-tenant self-hosted deployment.

## 1. Distinct Service-Owner User per Organisation

When provisioning organisations programmatically via an `INSTANCE`-scoped API token (`/api/v2/admin/*` and `/api/v2/organisation/*`), create a **dedicated service-owner `User` record per `Organisation`** (for example, `tenant+<org-slug>@service.internal`) rather than sharing a single owner `User` across multiple organisations.

Why this matters:
- `ORGANISATION`-scoped API tokens execute with the acting context of the organisation's owner `User`.
- Although `packages/trpc/server/scope-guard.ts` enforces strict `organisationId` ownership checks on all primary and secondary references (`organisationGroupId`, `teamGroupId`, `memberIds`, `invitationId`, `teamId`, `envelopeId`, `webhookId`) and returns uniform `404` on cross-tenant probes, pairing that guard with a distinct service-owner `User` per `Organisation` establishes true database-layer defense in depth.

### Provisioning Sequence
1. Create a dedicated service-owner user (`POST /api/v2/admin/user/create`) with an isolated non-login service email.
2. Create the tenant organisation owned by that service user.
3. Mint an `ORGANISATION`-scoped API token bound strictly to that organisation (and `TEAM`-scoped tokens for narrow per-team workers).
4. Never reuse a single human administrator account as the owner of unrelated customer organisations.

## 2. Object Storage (S3 / Cloudflare R2) Tenant Key Prefixes

All newly uploaded documents, sealed PDFs, templates, and presigned uploads store objects under deterministic tenant-isolated prefixes:

```text
org_<organisationId>/team_<teamId>/<randomId>/<slug>.<ext>
```

- **Backward compatibility:** Existing unprefixed flat object keys (`<randomId>/<slug>.<ext>`) stored in `DocumentData` continue to resolve cleanly via `getPresignGetUrl(key)`.
- **Bucket policies / lifecycle:** Operators can apply per-tenant S3/R2 IAM prefix conditions, lifecycle transitions, or offboarding prefix purges safely without cross-tenant key overlap.
