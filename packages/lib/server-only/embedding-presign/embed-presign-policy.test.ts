import { ApiTokenScope } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { buildEmbedFrameAncestorsDirective, resolvePostMessageTargetOrigin } from '../../utils/embed-origins';
import {
  canUseEmbedAuthoring,
  intersectBoundOriginWithAllowlist,
  isEmbedAuthoringCounselCleared,
  resolveEmbedMintTeamTarget,
  resolveEmbedPresignTtlMinutes,
  resolveEmbedSessionOrigin,
} from './embed-presign-policy';

describe('embed-presign-policy (F011 / #16)', () => {
  describe('counsel legal gate', () => {
    it('blocks embedAuthoring by default unless both counsel env and org flag are true', () => {
      expect(isEmbedAuthoringCounselCleared(undefined)).toBe(false);
      expect(isEmbedAuthoringCounselCleared('false')).toBe(false);
      expect(isEmbedAuthoringCounselCleared('true')).toBe(true);

      expect(canUseEmbedAuthoring({ organisationFlag: true, counselCleared: false })).toBe(false);
      expect(canUseEmbedAuthoring({ organisationFlag: false, counselCleared: true })).toBe(false);
      expect(canUseEmbedAuthoring({ organisationFlag: true, counselCleared: true })).toBe(true);
    });
  });

  describe('tenant isolation for TEAM, ORGANISATION, and INSTANCE tokens', () => {
    it('allows TEAM token only for its own team and blocks cross-team minting', () => {
      expect(
        resolveEmbedMintTeamTarget({
          tokenScope: ApiTokenScope.TEAM,
          tokenTeamId: 10,
          tokenOrganisationId: 'org_a',
          requestedTeamId: null,
          resolvedTeam: null,
        }),
      ).toEqual({ ok: true, teamId: 10, organisationId: 'org_a' });

      const crossTeam = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.TEAM,
        tokenTeamId: 10,
        tokenOrganisationId: 'org_a',
        requestedTeamId: 11,
        resolvedTeam: { id: 11, organisationId: 'org_a' },
      });

      expect(crossTeam.ok).toBe(false);
      if (!crossTeam.ok) {
        expect(crossTeam.status).toBe(403);
      }
    });

    it('allows ORGANISATION token for same-org team and rejects cross-org or missing team', () => {
      const missingTeam = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.ORGANISATION,
        tokenTeamId: null,
        tokenOrganisationId: 'org_a',
        requestedTeamId: null,
        resolvedTeam: null,
      });

      expect(missingTeam.ok).toBe(false);
      if (!missingTeam.ok) {
        expect(missingTeam.status).toBe(400);
      }

      const sameOrg = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.ORGANISATION,
        tokenTeamId: null,
        tokenOrganisationId: 'org_a',
        requestedTeamId: 22,
        resolvedTeam: { id: 22, organisationId: 'org_a' },
      });

      expect(sameOrg).toEqual({ ok: true, teamId: 22, organisationId: 'org_a' });

      const crossOrg = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.ORGANISATION,
        tokenTeamId: null,
        tokenOrganisationId: 'org_a',
        requestedTeamId: 99,
        resolvedTeam: { id: 99, organisationId: 'org_b' },
      });

      expect(crossOrg.ok).toBe(false);
      if (!crossOrg.ok) {
        expect(crossOrg.status).toBe(403);
      }
    });

    it('allows INSTANCE token for any existing team and returns 404 for unknown team', () => {
      const ok = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.INSTANCE,
        tokenTeamId: null,
        tokenOrganisationId: null,
        requestedTeamId: 99,
        resolvedTeam: { id: 99, organisationId: 'org_b' },
      });

      expect(ok).toEqual({ ok: true, teamId: 99, organisationId: 'org_b' });

      const notFound = resolveEmbedMintTeamTarget({
        tokenScope: ApiTokenScope.INSTANCE,
        tokenTeamId: null,
        tokenOrganisationId: null,
        requestedTeamId: 404,
        resolvedTeam: null,
      });

      expect(notFound.ok).toBe(false);
      if (!notFound.ok) {
        expect(notFound.status).toBe(404);
      }
    });
  });

  describe('origin-bound session validation & CSP/postMessage lock', () => {
    it('rejects non-allowlisted or wildcard origins and binds valid origins', () => {
      const ok = resolveEmbedSessionOrigin({
        requestedOrigin: 'https://portal.tenant-a.com/',
        orgAllowedOrigins: ['https://portal.tenant-a.com', 'https://app.tenant-a.com'],
        allowLocalhost: false,
      });

      expect(ok).toEqual({ ok: true, boundOrigin: 'https://portal.tenant-a.com' });

      const disallowed = resolveEmbedSessionOrigin({
        requestedOrigin: 'https://evil.attacker.com',
        orgAllowedOrigins: ['https://portal.tenant-a.com'],
        allowLocalhost: false,
      });

      expect(disallowed.ok).toBe(false);
      if (!disallowed.ok) {
        expect(disallowed.status).toBe(403);
      }

      const wildcard = resolveEmbedSessionOrigin({
        requestedOrigin: '*',
        orgAllowedOrigins: [],
        allowLocalhost: false,
      });

      expect(wildcard.ok).toBe(false);
      if (!wildcard.ok) {
        expect(wildcard.status).toBe(400);
      }
    });

    it('caps origin-bound session TTL at 60 minutes and defaults to 15 minutes', () => {
      expect(resolveEmbedPresignTtlMinutes({ expiresIn: undefined, hasBoundOrigin: true, isDevelopment: false })).toBe(
        15,
      );
      expect(resolveEmbedPresignTtlMinutes({ expiresIn: 500, hasBoundOrigin: true, isDevelopment: false })).toBe(60);
      expect(resolveEmbedPresignTtlMinutes({ expiresIn: 30, hasBoundOrigin: true, isDevelopment: false })).toBe(30);
    });

    it('intersects bound origin with org allowlist and blocks revoked or non-allowlisted parents', () => {
      const locked = intersectBoundOriginWithAllowlist({
        boundOrigin: 'https://portal.tenant-a.com',
        orgAllowedOrigins: ['https://portal.tenant-a.com', 'https://app.tenant-a.com'],
        allowLocalhost: false,
      });

      expect(locked).toEqual({ blocked: false, origins: ['https://portal.tenant-a.com'] });

      // Non-allowlisted origin receives frame-ancestors 'none' and zero postMessage events.
      const cspBlocked = buildEmbedFrameAncestorsDirective({
        allowedOrigins: locked.origins,
        requestParentOrigin: 'https://evil.attacker.com',
        selfOrigin: 'https://sign.oppulence.com',
        allowLocalhost: false,
      });

      expect(cspBlocked).toBe("frame-ancestors 'none'");

      const postMessageBlocked = resolvePostMessageTargetOrigin({
        allowedOrigins: locked.origins,
        currentOrigin: 'https://sign.oppulence.com',
        referrer: 'https://evil.attacker.com/iframe',
        allowLocalhost: false,
      });

      expect(postMessageBlocked).toBeNull();

      // Revoking origin at the organisation level blocks an in-flight bound token immediately.
      const revoked = intersectBoundOriginWithAllowlist({
        boundOrigin: 'https://portal.tenant-a.com',
        orgAllowedOrigins: ['https://app.tenant-a.com'],
        allowLocalhost: false,
      });

      expect(revoked).toEqual({ blocked: true, origins: [] });
    });
  });
});
