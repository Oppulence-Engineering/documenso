import { EnvelopeRelationType } from '@prisma/client';

export const ACYCLIC_ENVELOPE_RELATION_TYPES = new Set<EnvelopeRelationType>([
  EnvelopeRelationType.PARENT_OF,
  EnvelopeRelationType.SUPERSEDES,
]);

export type DirectedEnvelopeEdge = {
  sourceEnvelopeId: string;
  targetEnvelopeId: string;
};

/**
 * Returns `true` if adding `sourceEnvelopeId -> targetEnvelopeId` would create a
 * self-loop (for any relation type) or a directed cycle (for `PARENT_OF` / `SUPERSEDES`).
 */
export const wouldCreateEnvelopeRelationCycle = ({
  sourceEnvelopeId,
  targetEnvelopeId,
  relationType,
  existingEdges,
}: {
  sourceEnvelopeId: string;
  targetEnvelopeId: string;
  relationType: EnvelopeRelationType;
  existingEdges: readonly DirectedEnvelopeEdge[];
}): boolean => {
  if (sourceEnvelopeId === targetEnvelopeId) {
    return true;
  }

  if (!ACYCLIC_ENVELOPE_RELATION_TYPES.has(relationType)) {
    return false;
  }

  const adjacency = new Map<string, string[]>();

  for (const edge of existingEdges) {
    const targets = adjacency.get(edge.sourceEnvelopeId);

    if (targets) {
      targets.push(edge.targetEnvelopeId);
    } else {
      adjacency.set(edge.sourceEnvelopeId, [edge.targetEnvelopeId]);
    }
  }

  // BFS from targetEnvelopeId using an integer head index (O(V + E)):
  // if we can reach sourceEnvelopeId, adding source -> target closes a cycle.
  const visited = new Set<string>([targetEnvelopeId]);
  const queue: string[] = [targetEnvelopeId];
  let head = 0;

  while (head < queue.length) {
    const current = queue[head];
    head += 1;

    const neighbors = adjacency.get(current) ?? [];

    for (const next of neighbors) {
      if (next === sourceEnvelopeId) {
        return true;
      }

      if (!visited.has(next)) {
        visited.add(next);
        queue.push(next);
      }
    }
  }

  return false;
};

export type TenantEnvelopeOwner = {
  id: string;
  teamId: number;
  organisationId: string;
};

/**
 * Verifies both source and target envelopes exist within the caller's exact
 * organisation and team. Cross-tenant links fail closed with `404`.
 */
export const isSameTenantEnvelopeLink = ({
  callerTeamId,
  callerOrganisationId,
  source,
  target,
}: {
  callerTeamId: number;
  callerOrganisationId: string;
  source: TenantEnvelopeOwner | null;
  target: TenantEnvelopeOwner | null;
}): boolean => {
  if (!source || !target) {
    return false;
  }

  if (source.teamId !== callerTeamId || target.teamId !== callerTeamId) {
    return false;
  }

  if (source.organisationId !== callerOrganisationId || target.organisationId !== callerOrganisationId) {
    return false;
  }

  return true;
};
