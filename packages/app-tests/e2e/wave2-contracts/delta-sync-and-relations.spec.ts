import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { createApiToken } from '@documenso/lib/server-only/public-api/create-api-token';
import { createOrganisationApiToken } from '@documenso/lib/server-only/public-api/create-scoped-api-token';
import { prisma } from '@documenso/prisma';
import { seedBlankDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { seedTemplate } from '@documenso/prisma/seed/templates';
import { expect, test } from '@playwright/test';
import { FieldType } from '@prisma/client';

const API_V2 = `${NEXT_PUBLIC_WEBAPP_URL()}/api/v2`;

test.describe('Wave 2 Contract — Delta Sync (#20), Relations (#39) & Batch Idempotency (#40)', () => {
  test('delta sync cursor handles identical updatedAt, concurrent writes, cross-org isolation, and structured-values redaction', async ({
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

    const { token: teamAToken } = await createApiToken({
      userId: ownerA.id,
      teamId: teamA.id,
      tokenName: 'wave2-structured-team-a',
      expiresIn: null,
    });

    const env1 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-1' });
    const env2 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-2' });
    const env3 = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-3' });
    const foreignEnv = await seedBlankDocument(ownerB, teamB.id, { key: 'delta-foreign' });

    // Oversized >16 KB metadata must fail validation with 400.
    const oversizedMetaRes = await request.post(`${API_V2}/envelope/update`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        envelopeId: env1.id,
        data: {
          metadata: {
            blob: 'x'.repeat(17_000),
          },
        },
      },
    });
    expect(oversizedMetaRes.status()).toBe(400);

    // Structured values endpoint must respect redactPii=false vs redactPii=true.
    const envelopeItem = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: env1.id,
      },
    });
    const recipient = await prisma.recipient.create({
      data: {
        envelopeId: env1.id,
        email: 'structured-signer@test.documenso.com',
        name: 'Structured Signer',
        token: `tok_${Date.now()}_structured`,
      },
    });
    await prisma.field.create({
      data: {
        envelopeId: env1.id,
        envelopeItemId: envelopeItem.id,
        recipientId: recipient.id,
        type: FieldType.EMAIL,
        page: 1,
        positionX: 10,
        positionY: 10,
        width: 20,
        height: 5,
        customText: 'secret-pii@example.com',
        inserted: true,
        externalId: 'signer_email',
      },
    });

    const unredactedRes = await request.get(`${API_V2}/envelope/${env1.id}/structured-values?redactPii=false`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
    });
    expect(unredactedRes.status()).toBe(200);
    const unredactedBody = await unredactedRes.json();
    expect(unredactedBody.values[0].value).toBe('secret-pii@example.com');

    const redactedRes = await request.get(`${API_V2}/envelope/${env1.id}/structured-values?redactPii=true`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
    });
    expect(redactedRes.status()).toBe(200);
    const redactedBody = await redactedRes.json();
    expect(redactedBody.values[0].value).toBe('[redacted]');

    // Force identical updatedAt timestamps across all 3 envelopes in org A to exercise (updatedAt, id) tie-breaking.
    const sharedTimestamp = new Date('2026-12-26T12:00:00.000Z');
    await prisma.$executeRaw`
      UPDATE "Envelope"
      SET "updatedAt" = ${sharedTimestamp}
      WHERE "id" IN (${env1.id}, ${env2.id}, ${env3.id}, ${foreignEnv.id})
    `;

    const seenIds: string[] = [];
    let cursor: string | null = null;
    let pageNumber = 0;
    let concurrentEnvId: string | null = null;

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

      // Introduce a concurrent write with a newer timestamp between page 1 and page 2.
      if (pageNumber === 0) {
        const concurrentEnv = await seedBlankDocument(ownerA, teamA.id, { key: 'delta-concurrent' });
        concurrentEnvId = concurrentEnv.id;
        await prisma.$executeRaw`
          UPDATE "Envelope"
          SET "updatedAt" = ${new Date('2026-12-26T12:05:00.000Z')}
          WHERE "id" = ${concurrentEnv.id}
        `;
      }

      pageNumber += 1;
      cursor = body.nextCursor;
    } while (cursor);

    expect(seenIds).toContain(env1.id);
    expect(seenIds).toContain(env2.id);
    expect(seenIds).toContain(env3.id);
    expect(seenIds).toContain(concurrentEnvId);
    expect(seenIds).not.toContain(foreignEnv.id);
    expect(new Set(seenIds).size).toBe(seenIds.length);
  });

  test('relations enforce 404 cross-org isolation, GET traversal, and 422 cycle rejection on PARENT_OF & SUPERSEDES', async ({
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

    // SUPERSEDES also enforces acyclicity (422).
    const supersedesRes = await request.post(`${API_V2}/envelope/${envA1.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        targetEnvelopeId: envA2.id,
        relationType: 'SUPERSEDES',
      },
    });
    expect(supersedesRes.status()).toBe(200);

    const supersedesCycleRes = await request.post(`${API_V2}/envelope/${envA2.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
      data: {
        targetEnvelopeId: envA1.id,
        relationType: 'SUPERSEDES',
      },
    });
    expect(supersedesCycleRes.status()).toBe(422);

    // GET /relations returns both outgoing and incoming edges for the same team.
    const getRelRes = await request.get(`${API_V2}/envelope/${envA1.id}/relations`, {
      headers: {
        Authorization: `Bearer ${teamAToken}`,
      },
    });
    expect(getRelRes.status()).toBe(200);
    const relBody = await getRelRes.json();
    expect(relBody.data).toEqual(
      expect.arrayContaining([
        expect.objectContaining({
          direction: 'outgoing',
          targetEnvelopeId: envA2.id,
          relationType: 'PARENT_OF',
        }),
        expect.objectContaining({
          direction: 'outgoing',
          targetEnvelopeId: envA2.id,
          relationType: 'SUPERSEDES',
        }),
      ]),
    );
  });

  test('batch-use returns 202 Accepted, deduplicates Idempotency-Key and overlapping itemIdempotencyKey, and exposes status polling', async ({
    request,
  }) => {
    const { owner, team } = await seedTeam();
    const template = await seedTemplate({
      userId: owner.id,
      teamId: team.id,
      title: 'Wave 2 Batch Template',
    });

    const templateRecipient = template.recipients[0];

    const { token: teamToken } = await createApiToken({
      userId: owner.id,
      teamId: team.id,
      tokenName: 'wave2-batch-team',
      expiresIn: null,
    });

    const sharedItemKey = `idem-item-${Date.now()}`;
    const payload = {
      envelopeId: template.id,
      distributeDocument: false,
      items: [
        {
          externalId: 'batch-ext-1',
          itemIdempotencyKey: sharedItemKey,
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

    // Re-submitting identical batch Idempotency-Key returns same batchId.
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

    // A second batch with a different batch Idempotency-Key overlapping on itemIdempotencyKey must deduplicate the item.
    const overlappingRes = await request.post(`${API_V2}/envelope/batch-use`, {
      headers: {
        Authorization: `Bearer ${teamToken}`,
        'Idempotency-Key': `${batchIdemKey}-second`,
      },
      data: payload,
    });
    expect(overlappingRes.status()).toBe(202);
    const overlappingBody = await overlappingRes.json();
    expect(overlappingBody.deduplicatedItems).toBe(1);

    // Status polling endpoint returns the batch metadata and item list.
    const statusRes = await request.get(`${API_V2}/envelope/batch/${firstBody.batchId}`, {
      headers: {
        Authorization: `Bearer ${teamToken}`,
      },
    });
    expect(statusRes.status()).toBe(200);
    const statusBody = await statusRes.json();
    expect(statusBody.batchId).toBe(firstBody.batchId);
    expect(statusBody.totalItems).toBe(1);
    expect(statusBody.items).toHaveLength(1);
  });
});
