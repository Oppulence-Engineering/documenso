import { getBasePath, NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { buildEmbedFrameAncestorsDirective } from '@documenso/lib/utils/embed-origins';
import { prisma } from '@documenso/prisma';

const EMBED_SIGN_PATH_REGEX = /^\/(?:embed\/)?sign\/([^/?#]+)/;
const EMBED_DIRECT_PATH_REGEX = /^\/(?:embed\/direct|d)\/([^/?#]+)/;
const EMBED_MULTISIGN_PATH_REGEX = /^\/embed\/v1\/multisign(?:\/|$)/;

const EMBED_ORIGINS_SELECT = {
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
} as const;

const stripBasePath = (rawPath: string): string => {
  const basePath = getBasePath();

  if (basePath && rawPath.startsWith(basePath)) {
    return rawPath.slice(basePath.length) || '/';
  }

  return rawPath;
};

const safeDecodeSegment = (raw: string): string | null => {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
};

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
 * Resolves the per-organisation `frame-ancestors` CSP directive for signing routes
 * (`/embed/sign/:token`, `/embed/direct/:token`, `/embed/v1/multisign`, `/sign/:token`, `/d/:token`).
 *
 * Returns `null` for non-signing routes or React Router `.data` fetches so the caller keeps default policy.
 */
export const resolveEmbedSigningFrameAncestors = async (rawPath: string, request: Request): Promise<string | null> => {
  const path = stripBasePath(rawPath);

  if (path.endsWith('.data')) {
    return null;
  }

  const signMatch = EMBED_SIGN_PATH_REGEX.exec(path);
  const directMatch = !signMatch ? EMBED_DIRECT_PATH_REGEX.exec(path) : null;
  const isMultisign = !signMatch && !directMatch && EMBED_MULTISIGN_PATH_REGEX.test(path);

  if (!signMatch && !directMatch && !isMultisign) {
    return null;
  }

  let allowedOrigins: string[] = [];

  if (signMatch) {
    const token = safeDecodeSegment(signMatch[1]);

    if (!token) {
      return "'none'";
    }

    const recipient = await prisma.recipient.findFirst({
      where: {
        token,
      },
      select: EMBED_ORIGINS_SELECT,
    });

    allowedOrigins = recipient?.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
  } else if (directMatch) {
    const token = safeDecodeSegment(directMatch[1]);

    if (!token) {
      return "'none'";
    }

    const directLink = await prisma.templateDirectLink.findFirst({
      where: {
        token,
      },
      select: EMBED_ORIGINS_SELECT,
    });

    allowedOrigins = directLink?.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
  } else if (isMultisign) {
    const parsedUrl = new URL(request.url);
    const firstToken = parsedUrl.searchParams.get('token');

    if (firstToken) {
      const recipient = await prisma.recipient.findFirst({
        where: {
          token: firstToken,
        },
        select: EMBED_ORIGINS_SELECT,
      });

      allowedOrigins = recipient?.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? [];
    }
  }

  const requestParentOrigin =
    extractOriginHeader(request.headers.get('referer')) ?? extractOriginHeader(request.headers.get('origin'));
  const selfOrigin = extractOriginHeader(NEXT_PUBLIC_WEBAPP_URL()) ?? extractOriginHeader(request.url);

  return buildEmbedFrameAncestorsDirective({
    allowedOrigins,
    requestParentOrigin,
    selfOrigin,
  });
};
