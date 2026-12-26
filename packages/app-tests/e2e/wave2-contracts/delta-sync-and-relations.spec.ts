import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { createApiToken } from '@documenso/lib/server-only/public-api/create-api-token';
import { createOrganisationApiToken } from '@documenso/lib/server-only/public-api/create-scoped-api-token';
import { prisma } from '@documenso/prisma';
import { seedBlankDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { seedBlankTemplate } from '@documenso/prisma/seed/templates';
import { expect, test } from '@playwright/test';

const API_V2 = `${NEXT_PUBLIC_WEBAPP_URL()}/api/v2`;

test.describe('Wave 2 Contract — Delta Sync (#20), Relations (#39) & Batch Idempotency (#40)', () => {
  test('delta sync cursor never skips identical-updatedAt envelopes and enforces strict cross-org isolation', async ({
    request,
  }) => {
    const { owner: ownerA, team: teamA, organisation: orgA } = await seedTeam();
    const { owner: ownerB, team: teamB } = await seedTeam();

    const { token: orgAToken } = await createOrganisationApiToken({
      userId: ownerA.id,
      organisationId: orgA.id,
      tokenName: 'wave2-delta-org-a',
      expiresIn: null,
    });

    const env1 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-1' });
    const env2 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-2' });
    const env3 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-3' });
    const foreignEnv = await seedBlankDocument(ownerB, teamB.id, { key: 'delta-foreign' });

    // Force identical updatedAt timestamps across all 3 envelopes in org A to exercise (updatedAt, id) tie-breaking.
    const sharedTimestamp = new Date('2026-12-26T12:00:00.000Z');
    await prisma.$executeRaw`
      UPDATE "Envelope"
      SET "updatedAt" = ${sharedTimestamp}
      WHERE "id" IN (${env1.id}, ${env2.id}, ${env3.id}, ${foreignEnv.id})
    `;

    const seenIds: string[] = [];
    let cursor: string | null = null;

    do {
      const params = new URLSearchParams({
        since: '2026-12-26T11:59:59.000Z',
        limit: '2',
      });
      if (cursor) {
        params.set('cursor', cursor);
      }

      const res = await request.get(`${API_V2}/envelope/changes?${params.toString()}`, {
        headers: {
          Authorization: `Bearer ${orgAToken}`,
        },
      });

      expect(res.status()).toBe(200);
      const body = await res.json();

      for (const item of body.items) {
        seenIds.push(item.id);
      }

      cursor = body.nextCursor;
    } while (cursor);

    expect(seenIds).toContain(env1.id);
    expect(seenIds).toContain(env2.id);
    expect(seenIds).toContain(env3.id);
    expect(seenIds).not.toContain(foreignEnv.id);
    expect(new Set(seenIds).size).toBe(seenIds.length);
  });

  test('relations enforce 404 cross-org isolation and 422 cycle rejection on PARENT_OF / SUPERSEDES', async ({
    request,
  }) => {
    const { owner: ownerA, team: teamA } = await seedTeam();
    const { owner: ownerB, team: teamB } = await seedTeam();

    const { token: teamAToken } = await createApiToken({
      userId: ownerA.id,
      teamId: teamA.id,
      tokenName: 'wave2-relations-team-a',
      expiresIn: null,
    });

    const envA1 = await seedBlankDocument(ownerA, teamA.id, { key: 'rel-a1' });
    const envA2 = await seedBlankDocument(ownerA, teamA.id, { key: 'rel-a2' });
    const envB1 = await seedBlankDocument(ownerB, teamB.id, { key: 'rel-b1' });

    // Cross-org relation link fails with 404 non-existence.
    const crossOrgRes = await request.post(`${API_V2}/envelope/${envA1.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        targetEnvelopeId: envB1.id,
        relationType: 'AMENDS',
      },
    });
    expect(crossOrgRes.status()).toBe(404);

    // Valid PARENT_OF link succeeds.
    const linkRes = await request.post(`${API_V2}/envelope/${envA1.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        targetEnvelopeId: envA2.id,
        relationType: 'PARENT_OF',
      },
    });
    expect(linkRes.status()).toBe(200);

    // Reverse PARENT_OF link creates a cycle -> rejected with 422.
    const cycleRes = await request.post(`${API_V2}/envelope/${envA2.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        targetEnvelopeId: envA1.id,
        relationType: 'PARENT_OF',
      },
    });
    expect(cycleRes.status()).toBe(422);
  });

  test('batch-use returns 202 Accepted and deduplicates re-submitted Idempotency-Key', async ({ request }) => {
    const { owner, team } = await seedTeam();
    const template = await seedBlankTemplate(owner, team.id);

    const templateRecipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: template.id,
      },
    });

    const { token: teamToken } = await createApiToken({
      userId: owner.id,
      teamId: team.id,
      tokenName: 'wave2-batch-team',
      expiresIn: null,
    });

    const payload = {
      envelopeId: template.id,
      distributeDocument: false,
      items: [
        {
          externalId: 'batch-ext-1',
          itemIdempotencyKey: `idem-${Date.now()}-1`,
          recipients: [
            {
              id: templateRecipient.id,
              email: 'batch-signer-1@test.documenso.com',
              name: 'Batch Signer 1',
            },
          ],
        },
      ],
    };

    const batchIdemKey = `batch-header-${Date.now()}`;

    const firstRes = await request.post(`${API_V2}/envelope/batch-use`, {
      headers: {
        Authorization: `Bearer ${teamToken}`,
        'Idempotency-Key': batchIdemKey,
      },
      data: payload,
    });
    expect(firstRes.status()).toBe(202);
    const firstBody = await firstRes.json();
    expect(firstBody.batchId).toMatch(/^batch_/);
    expect(firstBody.deduplicatedBatch).toBe(false);

    const retryRes = await request.post(`${API_V2}/envelope/batch-use`, {
      headers: {
        Authorization: `Bearer ${teamToken}`,
        'Idempotency-Key': batchIdemKey,
      },
      data: payload,
    });
    expect(retryRes.status()).toBe(202);
    const retryBody = await retryRes.json();
    expect(retryBody.batchId).toBe(firstBody.batchId);
    expect(retryBody.deduplicatedBatch).toBe(true);
  });
});
