import { buildEmbedFrameAncestorsDirective } from '@documenso/lib/utils/embed-origins';
import { prisma } from '@documenso/prisma';

const EMBED_SIGN_PATH_REGEX = /^\/embed\/sign\/([^/?#.]+)/;
const EMBED_DIRECT_PATH_REGEX = /^\/embed\/direct\/([^/?#.]+)/;

const extractOriginHeader = (raw: string | null): string | null => {
  if (!raw) {
    return null;
  }

  try {
    const parsed = new URL(raw);
    return parsed.origin;
  } catch {
    return null;
  }
};

export const getEmbedAllowedOriginsForTeamId = async (teamId: number): Promise<string[]> => {
  const team = await prisma.team.findFirst({
    where: {
      id: teamId,
    },
    select: {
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

  return team?.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
};

/**
 * Resolves the per-organisation `frame-ancestors` CSP directive for embedded
 * signing routes (`/embed/sign/:token` and `/embed/direct/:token`).
 *
 * Returns `null` for non-signing embed routes so the caller keeps default policy.
 */
export const resolveEmbedSigningFrameAncestors = async (path: string, request: Request): Promise<string | null> => {
  const signMatch = EMBED_SIGN_PATH_REGEX.exec(path);
  const directMatch = !signMatch ? EMBED_DIRECT_PATH_REGEX.exec(path) : null;

  if (!signMatch && !directMatch) {
    return null;
  }

  let allowedOrigins: string[] = [];

  if (signMatch) {
    const token = decodeURIComponent(signMatch[1]);
    const recipient = await prisma.recipient.findFirst({
      where: {
        token,
      },
      select: {
        envelope: {
          select: {
            team: {
              select: {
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
            },
          },
        },
      },
    });

    allowedOrigins = recipient?.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
  } else if (directMatch) {
    const token = decodeURIComponent(directMatch[1]);
    const directLink = await prisma.templateDirectLink.findFirst({
      where: {
        token,
      },
      select: {
        envelope: {
          select: {
            team: {
              select: {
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
            },
          },
        },
      },
    });

    allowedOrigins = directLink?.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
  }

  const requestParentOrigin =
    extractOriginHeader(request.headers.get('referer')) ?? extractOriginHeader(request.headers.get('origin'));
  const selfOrigin = extractOriginHeader(request.url);

  return buildEmbedFrameAncestorsDirective({
    allowedOrigins,
    requestParentOrigin,
    selfOrigin,
  });
};
