# Fresh Step-Up Authentication Counsel Gate (F021 / #21)

## Status

**Disabled by default across all environments.**

Fresh `<= 300s` OIDC / MFA / Passkey step-up signing enforcement (`Envelope.requireFreshStepUp`) is gated behind an explicit environment clearance flag pending written OSS IP counsel sign-off on Document Action Reauthentication (flagged in `docs/superpowers/specs/2026-09-19-remove-enterprise-package-design.md`, lines 25–27):

```bash
NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED=true
```

## Guarantees

1. **Zero `packages/ee` code:** Implemented cleanly in AGPL-3.0 modules (`packages/lib/server-only/auth/step-up-assertion.ts`).
2. **Fail-closed default:** When `NEXT_PRIVATE_STEP_UP_AUTH_COUNSEL_CLEARED !== 'true'`, enabling `requireFreshStepUp` or presenting a step-up assertion fails closed with `403`.
3. **Strict freshness window:** Signed OIDC (`RS256`/`ES256`/`PS256`/`HS256`) and WebAuthn/MFA step-up assertions must carry an integer `auth_time` within `<= 300` seconds (5 minutes) of verification time (max 30s clock skew). Stale assertions fail closed with `401 Step-up authentication expired`.
4. **Tamper-evident proof:** Verified assertions record `{ stepUpMethod, assertionHash, authTime }` in the hash-chained `DocumentAuditLog` and detached `EnvelopeSealProof` JSON without persisting raw tokens.
