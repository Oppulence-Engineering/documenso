import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { createOrganisationApiToken } from '@documenso/lib/server-only/public-api/create-scoped-api-token';
import { createWebhook } from '@documenso/lib/server-only/webhooks/create-webhook';
import { prefixedId } from '@documenso/lib/universal/id';
import { buildObjectStorageKey, buildTenantKeyPrefix } from '@documenso/lib/universal/upload/tenant-key';
import { prisma } from '@documenso/prisma';
import { seedBlankDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { seedBlankTemplate } from '@documenso/prisma/seed/templates';
import { expect, test } from '@playwright/test';
import { OrganisationMemberRole, WebhookTriggerEvents } from '@prisma/client';

const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();
const API_V2 = `${WEBAPP_BASE_URL}/api/v2`;

test.describe('Drill 2 — Cross-Org Tenant Isolation Storm (F005)', () => {
  test('concurrent cross-org probes return strict 404 non-existence and tenant keys isolate S3/R2 prefixes', async ({
    request,
  }) => {
    const { owner: ownerA, team: teamA, organisation: orgA } = await seedTeam();
    const { owner: ownerB, team: teamB, organisation: orgB } = await seedTeam({ createTeamMembers: 1 });

    const { token: orgAToken } = await createOrganisationApiToken({
      userId: ownerA.id,
      organisationId: orgA.id,
      tokenName: 'drill-2-org-a',
      expiresIn: null,
    });

    const ownEnvelope = await seedBlankDocument(ownerA, teamA.id, { key: 'own-envelope' });
    const foreignEnvelope = await seedBlankDocument(ownerB, teamB.id, { key: 'foreign-envelope' });
    const foreignTemplate = await seedBlankTemplate(ownerB, teamB.id, { key: 'foreign-template' });

    const foreignOrgGroup = await prisma.organisationGroup.findFirstOrThrow({
      where: {
        organisationId: orgB.id,
      },
    });

    const foreignMember = orgB.members.find((member) => member.userId !== ownerB.id) ?? orgB.members[0];

    const foreignInvitation = await prisma.organisationMemberInvite.create({
      data: {
        id: prefixedId('org_invite'),
        email: `foreign-invite-${Date.now()}@test.documenso.com`,
        token: `drill2-invite-${Date.now()}`,
        organisationId: orgB.id,
        organisationRole: OrganisationMemberRole.MEMBER,
      },
    });

    const foreignWebhook = await createWebhook({
      userId: ownerB.id,
      teamId: teamB.id,
      webhookUrl: 'https://example.com/foreign-hook',
      eventTriggers: [WebhookTriggerEvents.DOCUMENT_CREATED],
      secret: null,
      enabled: true,
    });

    const headers = {
      Authorization: `Bearer ${orgAToken}`,
      'x-team-id': String(teamA.id),
      'x-organisation-id': orgA.id,
    };

    // Positive control: own-organisation envelope succeeds with 200.
    const ownEnvelopeResponse = await request.get(`${API_V2}/envelope/${ownEnvelope.id}`, { headers });
    expect(ownEnvelopeResponse.status()).toBe(200);

    // Real registered OpenAPI v2 routes probing foreign secondary IDs across organisations.
    const probes = await Promise.all([
      request.get(`${API_V2}/envelope/${foreignEnvelope.id}`, { headers }),
      request.get(`${API_V2}/template/${foreignTemplate.secondaryId.replace('template_', '')}`, { headers }),
      request.post(`${API_V2}/organisation/${orgA.id}/groups/${foreignOrgGroup.id}/delete`, {
        headers,
        data: {},
      }),
      request.post(`${API_V2}/organisation/${orgA.id}/member/${foreignMember.id}/delete`, {
        headers,
        data: {},
      }),
      request.post(`${API_V2}/organisation/${orgA.id}/member/invite/${foreignInvitation.id}/resend`, {
        headers,
        data: {},
      }),
      request.post(`${API_V2}/organisation/${orgA.id}/webhook/${foreignWebhook.id}/delete`, {
        headers,
        data: {},
      }),
    ]);

    for (const response of probes) {
      expect(response.status()).toBe(404);
    }

    // Verify S3/R2 tenant prefix isolation cannot be traversed across organisations.
    const keyA = buildObjectStorageKey({
      fileName: 'contract.pdf',
      tenantPrefix: buildTenantKeyPrefix({
        organisationId: orgA.id,
        teamId: teamA.id,
      }),
    });
    const keyB = buildObjectStorageKey({
      fileName: 'contract.pdf',
      tenantPrefix: buildTenantKeyPrefix({
        organisationId: orgB.id,
        teamId: teamB.id,
      }),
    });

    expect(keyA).toMatch(new RegExp(`^org_${orgA.id}/team_${teamA.id}/`));
    expect(keyB).toMatch(new RegExp(`^org_${orgB.id}/team_${teamB.id}/`));
    expect(keyA).not.toBe(keyB);
  });
});
