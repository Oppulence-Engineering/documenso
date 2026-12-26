import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import {
  checkInputAgainstScope,
  extractSecondaryReferences,
  readTypedTeamReferences,
} from '@documenso/lib/server-only/public-api/check-input-against-scope';
import type { ApiScope } from '@documenso/lib/server-only/public-api/resolve-api-token-scope';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { prisma } from '@documenso/prisma';
import { EnvelopeType, TemplateType } from '@prisma/client';
import { experimental_standaloneMiddleware } from '@trpc/server';

import type { TrpcRouteMeta } from './trpc-instance';

type ScopeGuardContext = {
  scope: ApiScope | null;
  metadata: ApiRequestMetadata;
};

const throwCrossTenantNotFound = (): never => {
  // Uniform 404 prevents cross-tenant existence oracle leaks on secondary IDs.
  throw new AppError(AppErrorCode.NOT_FOUND, {
    message: 'Resource not found',
    statusCode: 404,
  });
};

/**
 * Standalone so it can be chained after any context-narrowing middleware.
 * Rejects API-token requests whose input references a tenant or secondary
 * resource outside the token's scope, closing the multi-org shared-owner
 * escape vector on organisationGroupId, memberIds, invitationId, teamId,
 * envelopeId, and webhookId.
 */
export const enforceApiTokenScope = experimental_standaloneMiddleware<{
  ctx: ScopeGuardContext;
  meta: TrpcRouteMeta;
}>().create(async ({ ctx, next, meta, getRawInput }) => {
  if (!ctx.scope || ctx.metadata.auth !== 'api') {
    return await next();
  }

  const openapiPath = meta?.openapi?.path ?? '';
  const rawInput = await getRawInput();

  // Organisation routes accept an id OR a url; look the url up once so the guard can compare both.
  const organisationUrl =
    ctx.scope.kind === 'organisation' && ctx.scope.organisationId
      ? (
          await prisma.organisation.findFirst({
            where: {
              id: ctx.scope.organisationId,
            },
            select: {
              url: true,
            },
          })
        )?.url
      : undefined;

  const violation = checkInputAgainstScope(ctx.scope, rawInput, openapiPath, organisationUrl);

  if (violation) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: violation.message,
      statusCode: violation.status,
    });
  }

  if (ctx.scope.kind === 'instance' || !ctx.scope.organisationId) {
    return await next();
  }

  const scopedOrganisationId = ctx.scope.organisationId;
  const scopedTeamId = ctx.scope.kind === 'team' ? ctx.scope.teamId : null;

  // ORGANISATION tokens: every team named in the input must belong to the organisation.
  // Numeric ID keys (`teamId`, `transferTeamId`, `excludeTeamId`) match ONLY `team.id` (never `team.url`),
  // while `teamReference` may match either `team.id` or `team.url`.
  if (ctx.scope.kind === 'organisation') {
    const { teamIds, teamReferences } = readTypedTeamReferences(rawInput);

    if (teamIds.length > 0 || teamReferences.length > 0) {
      const numericTeamIds = [...teamIds, ...teamReferences]
        .map(Number)
        .filter((value) => Number.isInteger(value) && value > 0);

      const teams = await prisma.team.findMany({
        where: {
          organisationId: scopedOrganisationId,
          OR: [
            ...(numericTeamIds.length > 0
              ? [
                  {
                    id: {
                      in: numericTeamIds,
                    },
                  },
                ]
              : []),
            ...(teamReferences.length > 0
              ? [
                  {
                    url: {
                      in: teamReferences,
                    },
                  },
                ]
              : []),
          ],
        },
        select: {
          id: true,
          url: true,
        },
      });

      const knownIds = new Set(teams.map((team) => String(team.id)));
      const knownIdsOrUrls = new Set(teams.flatMap((team) => [String(team.id), team.url]));

      const allIdsValid = teamIds.every((id) => knownIds.has(id));
      const allRefsValid = teamReferences.every((reference) => knownIdsOrUrls.has(reference));

      if (!allIdsValid || !allRefsValid) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Token is scoped to a different organisation',
          statusCode: 403,
        });
      }
    }
  }

  // Secondary reference ownership checks: fail closed with uniform 404 on any cross-tenant ID.
  const secondaryRefs = extractSecondaryReferences(rawInput, openapiPath);

  if (secondaryRefs.organisationGroupIds.length > 0) {
    const ownedCount = await prisma.organisationGroup.count({
      where: {
        id: {
          in: secondaryRefs.organisationGroupIds,
        },
        organisationId: scopedOrganisationId,
      },
    });

    if (ownedCount !== secondaryRefs.organisationGroupIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.teamGroupIds.length > 0) {
    const ownedCount = await prisma.teamGroup.count({
      where: {
        id: {
          in: secondaryRefs.teamGroupIds,
        },
        team: {
          organisationId: scopedOrganisationId,
        },
      },
    });

    if (ownedCount !== secondaryRefs.teamGroupIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.organisationMemberIds.length > 0) {
    const ownedCount = await prisma.organisationMember.count({
      where: {
        id: {
          in: secondaryRefs.organisationMemberIds,
        },
        organisationId: scopedOrganisationId,
      },
    });

    if (ownedCount !== secondaryRefs.organisationMemberIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.invitationIds.length > 0) {
    const ownedCount = await prisma.organisationMemberInvite.count({
      where: {
        id: {
          in: secondaryRefs.invitationIds,
        },
        organisationId: scopedOrganisationId,
      },
    });

    if (ownedCount !== secondaryRefs.invitationIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (
    secondaryRefs.envelopeIds.length > 0 ||
    secondaryRefs.numericDocumentIds.length > 0 ||
    secondaryRefs.numericTemplateIds.length > 0
  ) {
    const candidateSecondaryIds = [
      ...secondaryRefs.envelopeIds,
      ...secondaryRefs.numericDocumentIds.map((id) => `document_${id}`),
      ...secondaryRefs.numericTemplateIds.map((id) => `template_${id}`),
    ];

    const ownedEnvelopes = await prisma.envelope.findMany({
      where: {
        AND: [
          {
            OR: [
              ...(secondaryRefs.envelopeIds.length > 0
                ? [
                    {
                      id: {
                        in: secondaryRefs.envelopeIds,
                      },
                    },
                  ]
                : []),
              {
                secondaryId: {
                  in: candidateSecondaryIds,
                },
              },
            ],
          },
          scopedTeamId !== null
            ? {
                OR: [
                  {
                    teamId: scopedTeamId,
                  },
                  {
                    type: EnvelopeType.TEMPLATE,
                    templateType: TemplateType.ORGANISATION,
                    team: {
                      organisationId: scopedOrganisationId,
                    },
                  },
                ],
              }
            : {
                team: {
                  organisationId: scopedOrganisationId,
                },
              },
        ],
      },
      select: {
        id: true,
        secondaryId: true,
      },
    });

    const matchedKeys = new Set<string>();

    for (const envelope of ownedEnvelopes) {
      matchedKeys.add(envelope.id);
      matchedKeys.add(envelope.secondaryId);
    }

    const allStringsOwned = secondaryRefs.envelopeIds.every((id) => matchedKeys.has(id));
    const allDocumentsOwned = secondaryRefs.numericDocumentIds.every((id) => matchedKeys.has(`document_${id}`));
    const allTemplatesOwned = secondaryRefs.numericTemplateIds.every((id) => matchedKeys.has(`template_${id}`));

    if (!allStringsOwned || !allDocumentsOwned || !allTemplatesOwned) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.fieldIds.length > 0) {
    const ownedCount = await prisma.field.count({
      where: {
        id: {
          in: secondaryRefs.fieldIds,
        },
        envelope: {
          team: {
            organisationId: scopedOrganisationId,
            ...(scopedTeamId !== null ? { id: scopedTeamId } : {}),
          },
        },
      },
    });

    if (ownedCount !== secondaryRefs.fieldIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.attachmentIds.length > 0) {
    const ownedCount = await prisma.envelopeAttachment.count({
      where: {
        id: {
          in: secondaryRefs.attachmentIds,
        },
        envelope: {
          team: {
            organisationId: scopedOrganisationId,
            ...(scopedTeamId !== null ? { id: scopedTeamId } : {}),
          },
        },
      },
    });

    if (ownedCount !== secondaryRefs.attachmentIds.length) {
      throwCrossTenantNotFound();
    }
  }

  if (secondaryRefs.webhookIds.length > 0) {
    const ownedCount = await prisma.webhook.count({
      where: {
        id: {
          in: secondaryRefs.webhookIds,
        },
        ...(scopedTeamId !== null
          ? {
              teamId: scopedTeamId,
            }
          : {
              OR: [
                {
                  organisationId: scopedOrganisationId,
                },
                {
                  team: {
                    organisationId: scopedOrganisationId,
                  },
                },
              ],
            }),
      },
    });

    if (ownedCount !== secondaryRefs.webhookIds.length) {
      throwCrossTenantNotFound();
    }
  }

  return await next();
});
