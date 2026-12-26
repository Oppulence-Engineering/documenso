import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { createEmbeddingPresignToken } from '@documenso/lib/server-only/embedding-presign/create-embedding-presign-token';
import { canUseEmbedAuthoring } from '@documenso/lib/server-only/embedding-presign/embed-presign-policy';
import { getOrganisationClaimByTeamId } from '@documenso/lib/server-only/organisation/get-organisation-claims';
import { getApiTokenByToken } from '@documenso/lib/server-only/public-api/get-api-token-by-token';
import { resolveApiTokenScope } from '@documenso/lib/server-only/public-api/resolve-api-token-scope';
import { assertUserNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { prisma } from '@documenso/prisma';

import { procedure } from '../trpc';
import {
  createEmbeddingPresignTokenMeta,
  ZCreateEmbeddingPresignTokenRequestSchema,
  ZCreateEmbeddingPresignTokenResponseSchema,
} from './create-embedding-presign-token.types';

/**
 * Route to create embedding presign / origin-bound session tokens.
 */
export const createEmbeddingPresignTokenRoute = procedure
  .meta(createEmbeddingPresignTokenMeta)
  .input(ZCreateEmbeddingPresignTokenRequestSchema)
  .output(ZCreateEmbeddingPresignTokenResponseSchema)
  .mutation(async ({ input, ctx: { req } }) => {
    try {
      const authorizationHeader = req.headers.get('authorization');
      const [apiToken] = (authorizationHeader || '').split('Bearer ').filter((s) => s.length > 0);

      if (!apiToken) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'No API token provided',
        });
      }

      const { expiresIn, scope, teamId: inputTeamId, allowedOrigin } = input;

      const rawToken = await getApiTokenByToken({
        token: apiToken,
      });

      const resolvedScope = await resolveApiTokenScope({
        apiToken: rawToken,
        headers: req.headers,
      });

      assertUserNotDisabled(resolvedScope.user);

      const targetTeamId = inputTeamId ?? resolvedScope.scope.teamId;

      if (targetTeamId === null) {
        throw new AppError(AppErrorCode.INVALID_REQUEST, {
          message: 'A target teamId (or x-team-id header) is required to mint an embedding token',
          statusCode: 400,
        });
      }

      if (resolvedScope.scope.teamId !== null && resolvedScope.scope.teamId !== targetTeamId) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Requested teamId does not match the scoped token target team',
          statusCode: 403,
        });
      }

      if (resolvedScope.scope.kind === 'organisation') {
        const targetTeam = await prisma.team.findFirst({
          where: {
            id: targetTeamId,
          },
          select: {
            organisationId: true,
          },
        });

        if (!targetTeam) {
          throw new AppError(AppErrorCode.NOT_FOUND, {
            message: 'Target team not found',
            statusCode: 404,
          });
        }

        if (targetTeam.organisationId !== resolvedScope.scope.organisationId) {
          throw new AppError(AppErrorCode.FORBIDDEN, {
            message: 'Target team does not belong to the organisation this API token is scoped to',
            statusCode: 403,
          });
        }
      }

      const organisationClaim = await getOrganisationClaimByTeamId({
        teamId: targetTeamId,
      });

      // Hard legal gate (F011 / #16): embedded authoring stays disabled until both
      // written OSS IP counsel clearance env and organisation claim flag are enabled.
      if (!canUseEmbedAuthoring({ organisationFlag: organisationClaim.flags.embedAuthoring })) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Embedded authoring is not available.',
        });
      }

      const presignToken = await createEmbeddingPresignToken({
        apiToken,
        expiresIn,
        scope,
        teamId: targetTeamId,
        allowedOrigin,
      });

      return {
        token: presignToken.token,
        expiresAt: presignToken.expiresAt,
        expiresIn: presignToken.expiresIn,
        allowedOrigin: presignToken.allowedOrigin,
      };
    } catch (error) {
      if (error instanceof AppError) {
        throw error;
      }

      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: 'Failed to create embedding presign token',
      });
    }
  });
