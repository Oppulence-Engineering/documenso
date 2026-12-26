import { prisma } from '@documenso/prisma';
import { ApiTokenScope } from '@prisma/client';
import type { JWTPayload } from 'jose';
import { decodeJwt, jwtVerify } from 'jose';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { normalizeEmbedOrigin } from '../../utils/embed-origins';
import { env } from '../../utils/env';
import { intersectBoundOriginWithAllowlist } from './embed-presign-policy';

export type VerifyEmbeddingPresignTokenOptions = {
  token: string;
  scope?: string;
  expectedOrigin?: string;
};

type EmbeddingPresignJwtPayload = JWTPayload & {
  scope?: string;
  tid?: number;
  oid?: string;
  origin?: string;
};

export const verifyEmbeddingPresignToken = async ({
  token,
  scope,
  expectedOrigin,
}: VerifyEmbeddingPresignTokenOptions) => {
  let decodedToken: EmbeddingPresignJwtPayload;

  try {
    decodedToken = decodeJwt<EmbeddingPresignJwtPayload>(token);
  } catch (error) {
    console.error('Error decoding JWT token:', error);
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid presign token format',
    });
  }

  if (!decodedToken.sub || typeof decodedToken.sub !== 'string') {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid presign token format: missing or invalid subject claim',
    });
  }

  if (!decodedToken.aud || typeof decodedToken.aud !== 'string') {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid presign token format: missing or invalid audience claim',
    });
  }

  const tokenId = Number(decodedToken.sub);
  const audienceId = Number(decodedToken.aud);

  if (Number.isNaN(tokenId) || !Number.isInteger(tokenId)) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid token ID format in subject claim',
    });
  }

  if (Number.isNaN(audienceId) || !Number.isInteger(audienceId)) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid user ID format in audience claim',
    });
  }

  const apiToken = await prisma.apiToken.findFirst({
    where: {
      id: tokenId,
    },
    include: {
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          disabled: true,
        },
      },
    },
  });

  if (!apiToken) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid presign token: API token not found',
    });
  }

  if (apiToken.expires && apiToken.expires < new Date()) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Invalid presign token: API token has expired',
    });
  }

  if (apiToken.user?.disabled) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'User is disabled',
    });
  }

  const secret = new TextEncoder().encode(apiToken.token);
  let verifiedPayload: EmbeddingPresignJwtPayload;

  try {
    const verified = await jwtVerify<EmbeddingPresignJwtPayload>(token, secret);
    verifiedPayload = verified.payload;
  } catch (error) {
    if (error instanceof Error && error.name === 'JWTExpired') {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Presign token has expired',
      });
    }

    if (error instanceof Error && error.name === 'JWSInvalid') {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token signature',
      });
    }

    console.error('Error verifying JWT token:', error);
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Failed to verify presign token',
    });
  }

  const claimTeamId =
    typeof verifiedPayload.tid === 'number' && Number.isInteger(verifiedPayload.tid) ? verifiedPayload.tid : audienceId;

  let teamId: number;
  let organisationId: string;
  let orgAllowedOrigins: string[] = [];
  let actingUser: { id: number; name: string | null; email: string };

  if (apiToken.scope === ApiTokenScope.TEAM) {
    if (!apiToken.userId || !apiToken.user || apiToken.teamId === null) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: API token is not team-scoped',
      });
    }

    teamId = apiToken.teamId;

    if (audienceId !== teamId && audienceId !== apiToken.userId) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: API token does not match audience',
      });
    }

    const team = await prisma.team.findFirst({
      where: {
        id: teamId,
      },
      select: {
        organisationId: true,
        organisation: {
          select: {
            owner: {
              select: {
                disabled: true,
              },
            },
            organisationGlobalSettings: {
              select: {
                embedAllowedOrigins: true,
              },
            },
          },
        },
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: team not found',
      });
    }

    if (team.organisation.owner.disabled) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'User is disabled',
      });
    }

    organisationId = team.organisationId;
    orgAllowedOrigins = team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
    actingUser = {
      id: apiToken.user.id,
      name: apiToken.user.name,
      email: apiToken.user.email,
    };
  } else {
    const team = await prisma.team.findFirst({
      where: {
        id: claimTeamId,
      },
      select: {
        id: true,
        organisationId: true,
        organisation: {
          select: {
            owner: {
              select: {
                id: true,
                name: true,
                email: true,
                disabled: true,
              },
            },
            organisationGlobalSettings: {
              select: {
                embedAllowedOrigins: true,
              },
            },
          },
        },
      },
    });

    if (!team) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: target team not found',
      });
    }

    if (team.organisation.owner.disabled) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'User is disabled',
      });
    }

    if (apiToken.scope === ApiTokenScope.ORGANISATION && team.organisationId !== apiToken.organisationId) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: target team does not belong to token organisation',
      });
    }

    if (verifiedPayload.oid && verifiedPayload.oid !== team.organisationId) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Invalid presign token: organisation claim mismatch',
      });
    }

    teamId = team.id;
    organisationId = team.organisationId;
    orgAllowedOrigins = team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
    // Act as the target organisation owner for ORGANISATION and INSTANCE scoped tokens,
    // matching resolveApiTokenScope so downstream team-membership checks succeed.
    actingUser = {
      id: team.organisation.owner.id,
      name: team.organisation.owner.name,
      email: team.organisation.owner.email,
    };
  }

  if (verifiedPayload.scope && scope && verifiedPayload.scope !== scope) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'Presign token scope not matched',
    });
  }

  const isDevelopment = env('NODE_ENV') !== 'production';
  const rawBoundOrigin = typeof verifiedPayload.origin === 'string' ? verifiedPayload.origin : null;

  if (rawBoundOrigin) {
    const intersection = intersectBoundOriginWithAllowlist({
      boundOrigin: rawBoundOrigin,
      orgAllowedOrigins,
      allowLocalhost: isDevelopment,
    });

    if (intersection.blocked || intersection.origins.length !== 1) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Presign token origin is no longer allowed by the organisation',
      });
    }

    if (expectedOrigin) {
      const normalizedExpected = normalizeEmbedOrigin(expectedOrigin, { allowLocalhost: isDevelopment });

      if (!normalizedExpected || normalizedExpected !== intersection.origins[0]) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Presign token origin mismatch',
        });
      }
    }
  } else if (expectedOrigin && orgAllowedOrigins.length > 0) {
    const normalizedExpected = normalizeEmbedOrigin(expectedOrigin, { allowLocalhost: isDevelopment });

    if (!normalizedExpected) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Origin is not permitted by organisation embedAllowedOrigins',
      });
    }

    const intersection = intersectBoundOriginWithAllowlist({
      boundOrigin: normalizedExpected,
      orgAllowedOrigins,
      allowLocalhost: isDevelopment,
    });

    if (intersection.blocked) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Origin is not permitted by organisation embedAllowedOrigins',
      });
    }
  }

  return {
    ...apiToken,
    userId: actingUser.id,
    teamId,
    organisationId,
    allowedOrigin: rawBoundOrigin,
    user: actingUser,
  };
};
