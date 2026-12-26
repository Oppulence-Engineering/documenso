# Embedded Authoring Counsel Gate (`F011` / #16)

Embedded authoring routes (`apps/remix/app/routes/embed+/v1+/authoring+/` and
`apps/remix/app/routes/embed+/v2+/authoring+/`) are **hard-gated** until written
OSS IP counsel sign-off clears provenance (see
`docs/superpowers/specs/2026-09-19-remove-enterprise-package-design.md`, L25–27)
or approves a clean-room replacement.

## Activation Requirements

Embedded authoring requires **both** gates to be explicitly satisfied:

1. **Deployment-level counsel clearance:** `NEXT_PRIVATE_EMBED_AUTHORING_COUNSEL_CLEARED=true`
   (defaults to `false` in all environments).
2. **Organisation claim flag:** `organisationClaim.flags.embedAuthoring === true`.

Until written IP counsel sign-off is recorded, `NEXT_PRIVATE_EMBED_AUTHORING_COUNSEL_CLEARED`
must remain unset (`false`).

## Origin Security Controls

- All embed routes enforce per-organisation `OrganisationGlobalSettings.embedAllowedOrigins`
  via `Content-Security-Policy: frame-ancestors` (`apps/remix/server/embed-csp.ts`) and
  concrete `targetOrigin` `postMessage` delivery (`apps/remix/app/utils/embed-post-message.ts`).
- Embedded authoring routes fail closed to `frame-ancestors 'self'` when no organisation
  allowlist or bound session origin is configured (never `frame-ancestors *`).
- Embed presign/session JWTs minted by `TEAM`, `ORGANISATION`, or `INSTANCE` API tokens
  support optional origin binding (`allowedOrigin`, short-lived TTL capped at 60 minutes)
  and live intersection with the target organisation's `embedAllowedOrigins`.
