import { EnvelopeRelationType } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import { isSameTenantEnvelopeLink, wouldCreateEnvelopeRelationCycle } from './envelope-relations';

describe('envelope-relations (F101b / #39)', () => {
  it('rejects self-links for all relation types', () => {
    expect(
      wouldCreateEnvelopeRelationCycle({
        sourceEnvelopeId: 'env_1',
        targetEnvelopeId: 'env_1',
        relationType: EnvelopeRelationType.RELATED,
        existingEdges: [],
      }),
    ).toBe(true);
  });

  it('detects direct and transitive cycles on PARENT_OF and SUPERSEDES', () => {
    const edges = [
      { sourceEnvelopeId: 'env_1', targetEnvelopeId: 'env_2' },
      { sourceEnvelopeId: 'env_2', targetEnvelopeId: 'env_3' },
    ];

    expect(
      wouldCreateEnvelopeRelationCycle({
        sourceEnvelopeId: 'env_3',
        targetEnvelopeId: 'env_1',
        relationType: EnvelopeRelationType.PARENT_OF,
        existingEdges: edges,
      }),
    ).toBe(true);

    expect(
      wouldCreateEnvelopeRelationCycle({
        sourceEnvelopeId: 'env_2',
        targetEnvelopeId: 'env_1',
        relationType: EnvelopeRelationType.SUPERSEDES,
        existingEdges: edges,
      }),
    ).toBe(true);

    expect(
      wouldCreateEnvelopeRelationCycle({
        sourceEnvelopeId: 'env_1',
        targetEnvelopeId: 'env_4',
        relationType: EnvelopeRelationType.PARENT_OF,
        existingEdges: edges,
      }),
    ).toBe(false);
  });

  it('allows bidirectional RELATED links without flagging cycles', () => {
    expect(
      wouldCreateEnvelopeRelationCycle({
        sourceEnvelopeId: 'env_2',
        targetEnvelopeId: 'env_1',
        relationType: EnvelopeRelationType.RELATED,
        existingEdges: [{ sourceEnvelopeId: 'env_1', targetEnvelopeId: 'env_2' }],
      }),
    ).toBe(false);
  });

  it('enforces strict same-organisation and same-team ownership', () => {
    expect(
      isSameTenantEnvelopeLink({
        callerTeamId: 10,
        callerOrganisationId: 'org_a',
        source: { id: 'env_1', teamId: 10, organisationId: 'org_a' },
        target: { id: 'env_2', teamId: 10, organisationId: 'org_a' },
      }),
    ).toBe(true);

    expect(
      isSameTenantEnvelopeLink({
        callerTeamId: 10,
        callerOrganisationId: 'org_a',
        source: { id: 'env_1', teamId: 10, organisationId: 'org_a' },
        target: { id: 'env_2', teamId: 20, organisationId: 'org_b' },
      }),
    ).toBe(false);

    expect(
      isSameTenantEnvelopeLink({
        callerTeamId: 10,
        callerOrganisationId: 'org_a',
        source: { id: 'env_1', teamId: 10, organisationId: 'org_a' },
        target: { id: 'env_2', teamId: 11, organisationId: 'org_a' },
      }),
    ).toBe(false);
  });
});
