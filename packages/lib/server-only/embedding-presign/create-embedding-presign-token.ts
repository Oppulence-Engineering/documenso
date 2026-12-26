import { prisma } from '@documenso/prisma';
import { ApiTokenScope } from '@prisma/client';
import { SignJWT } from 'jose';
import { DateTime } from 'luxon';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';
import { getApiTokenByToken } from '../public-api/get-api-token-by-token';
import {
  resolveEmbedMintTeamTarget,
  resolveEmbedPresignTtlMinutes,
  resolveEmbedSessionOrigin,
} from './embed-presign-policy';

export type CreateEmbeddingPresignTokenOptions = {
  apiToken: string;
  /**
   * Number of minutes until the token expires.
   * In development mode, can be set to 0 to create a token that expires immediately (for testing).
   */
  expiresIn?: number;
  scope?: string;
  /**
   * Target team ID. Required when minting with ORGANISATION or INSTANCE scoped API tokens.
   */
  teamId?: number;
  /**
   * Optional strict parent origin to bind into the short-lived JWT embed session.
   */
  allowedOrigin?: string;
};

export const createEmbeddingPresignToken = async ({
  apiToken,
  expiresIn,
  scope,
  teamId,
  allowedOrigin,
}: CreateEmbeddingPresignTokenOptions) => {
  try {
    const validatedToken = await getApiTokenByToken({
      token: apiToken,
      bypassRateLimit: true,
    });

    let resolvedTeam: {
      id: number;
      organisationId: string;
      embedAllowedOrigins: string[];
    } | null = null;

    if (validatedToken.scope === ApiTokenScope.TEAM) {
      if (validatedToken.teamId !== null) {
        const teamRecord = await prisma.team.findFirst({
          where: {
            id: validatedToken.teamId,
          },
          select: {
            id: true,
            organisationId: true,
            organisation: {
              select: {
                organisationGlobalSettings: {
                  select: {
                    embedAllowedOrigins: true,
                  },
                },
              },
            },
          },
        });

        if (teamRecord) {
          resolvedTeam = {
            id: teamRecord.id,
            organisationId: teamRecord.organisationId,
            embedAllowedOrigins: teamRecord.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [],
          };
        }
      }
    } else if (teamId !== undefined) {
      const teamRecord = await prisma.team.findFirst({
        where: {
          id: teamId,
        },
        select: {
          id: true,
          organisationId: true,
          organisation: {
            select: {
              organisationGlobalSettings: {
                select: {
                  embedAllowedOrigins: true,
                },
              },
            },
          },
        },
      });

      if (teamRecord) {
        resolvedTeam = {
          id: teamRecord.id,
          organisationId: teamRecord.organisationId,
          embedAllowedOrigins: teamRecord.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [],
        };
      }
    }

    const target = resolveEmbedMintTeamTarget({
      tokenScope: validatedToken.scope,
      tokenTeamId: validatedToken.teamId,
      tokenOrganisationId:
        validatedToken.scope === ApiTokenScope.TEAM
          ? (resolvedTeam?.organisationId ?? null)
          : validatedToken.organisationId,
      requestedTeamId: teamId ?? null,
      resolvedTeam: resolvedTeam
        ? {
            id: resolvedTeam.id,
            organisationId: resolvedTeam.organisationId,
          }
        : null,
    });

    if (!target.ok) {
      const errorCode =
        target.status === 404
          ? AppErrorCode.NOT_FOUND
          : target.status === 403
            ? AppErrorCode.FORBIDDEN
            : AppErrorCode.INVALID_REQUEST;

      throw new AppError(errorCode, {
        message: target.message,
        statusCode: target.status,
      });
    }

    const isDevelopment = env('NODE_ENV') !== 'production';
    const originCheck = resolveEmbedSessionOrigin({
      requestedOrigin: allowedOrigin,
      orgAllowedOrigins: resolvedTeam?.embedAllowedOrigins ?? [],
      allowLocalhost: isDevelopment,
    });

    if (!originCheck.ok) {
      throw new AppError(originCheck.status === 403 ? AppErrorCode.FORBIDDEN : AppErrorCode.INVALID_REQUEST, {
        message: originCheck.message,
        statusCode: originCheck.status,
      });
    }

    const now = DateTime.now();
    const effectiveExpiresIn = resolveEmbedPresignTtlMinutes({
      expiresIn,
      hasBoundOrigin: Boolean(originCheck.boundOrigin),
      isDevelopment,
    });
    const expiresAt = now.plus({ minutes: effectiveExpiresIn });

    const secret = new TextEncoder().encode(validatedToken.token);

    const payload: Record<string, unknown> = {
      aud: String(target.teamId),
      sub: String(validatedToken.id),
      tid: target.teamId,
      oid: target.organisationId,
      scope,
    };

    if (originCheck.boundOrigin) {
      payload.origin = originCheck.boundOrigin;
    }

    const token = await new SignJWT(payload)
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuedAt(now.toJSDate())
      .setExpirationTime(expiresAt.toJSDate())
      .sign(secret);

    return {
      token,
      expiresAt: expiresAt.toJSDate(),
      expiresIn: Math.floor(expiresAt.diff(now).toMillis() / 1000),
      teamId: target.teamId,
      allowedOrigin: originCheck.boundOrigin,
    };
  } catch (error) {
    if (error instanceof AppError) {
      throw error;
    }

    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'Failed to create presign token',
    });
  }
};
