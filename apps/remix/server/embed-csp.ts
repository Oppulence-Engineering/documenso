import { getBasePath, NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { intersectBoundOriginWithAllowlist } from '@documenso/lib/server-only/embedding-presign/embed-presign-policy';
import { verifyEmbeddingPresignToken } from '@documenso/lib/server-only/embedding-presign/verify-embedding-presign-token';
import { buildEmbedFrameAncestorsDirective, normalizeEmbedOrigins } from '@documenso/lib/utils/embed-origins';
import { prisma } from '@documenso/prisma';

const EMBED_SIGN_PATH_REGEX = /^\/(?:embed\/)?sign\/([^/?#]+)/;
const EMBED_DIRECT_PATH_REGEX = /^\/(?:embed\/direct|d)\/([^/?#]+)/;
const EMBED_MULTISIGN_PATH_REGEX = /^\/embed\/v1\/multisign(?:\/|$)/;
const EMBED_AUTHORING_PATH_REGEX = /^\/embed\/v[12]\/authoring(?:\/|$)/;
const EMBED_AUTHORING_ERROR_PATH_REGEX = /^\/embed\/v[12]\/authoring\/error(?:\/|$)/;
const FRAME_ANCESTORS_NONE = "frame-ancestors 'none'";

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

/**
 * Intersects multiple organisations' `embedAllowedOrigins` lists for multi-token embeds.
 * Returns `{ blocked: true }` when two restricted orgs share zero allowed origins.
 */
export const intersectEmbedAllowedOrigins = (
  originLists: readonly (readonly string[])[],
): { blocked: boolean; origins: string[] } => {
  const restrictedLists = originLists.filter((list) => list.length > 0);

  if (restrictedLists.length === 0) {
    return { blocked: false, origins: [] };
  }

  const normalizedSets = restrictedLists.map((list) => new Set(normalizeEmbedOrigins(list)));

  if (normalizedSets.some((set) => set.size === 0)) {
    return { blocked: true, origins: [] };
  }

  const [first, ...rest] = normalizedSets;
  const intersection = Array.from(first).filter((origin) => rest.every((set) => set.has(origin)));

  if (intersection.length === 0) {
    return { blocked: true, origins: [] };
  }

  return { blocked: false, origins: intersection };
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
  const isAuthoring = !signMatch && !directMatch && !isMultisign && EMBED_AUTHORING_PATH_REGEX.test(path);

  if (!signMatch && !directMatch && !isMultisign && !isAuthoring) {
    return null;
  }

  let allowedOrigins: string[] = [];

  if (signMatch) {
    const token = safeDecodeSegment(signMatch[1]);

    if (!token) {
      return FRAME_ANCESTORS_NONE;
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
      return FRAME_ANCESTORS_NONE;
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
    const tokens = parsedUrl.searchParams.getAll('token').filter(Boolean);

    if (tokens.length > 0) {
      const recipients = await prisma.recipient.findMany({
        where: {
          token: {
            in: tokens,
          },
        },
        select: EMBED_ORIGINS_SELECT,
      });

      const intersected = intersectEmbedAllowedOrigins(
        recipients.map((r) => r.envelope.team.organisation.organisationGlobalSettings.embedAllowedOrigins ?? []),
      );

      if (intersected.blocked) {
        return FRAME_ANCESTORS_NONE;
      }

      allowedOrigins = intersected.origins;
    }
  }

  const requestParentOrigin =
    extractOriginHeader(request.headers.get('referer')) ?? extractOriginHeader(request.headers.get('origin'));
  const selfOrigin = extractOriginHeader(NEXT_PUBLIC_WEBAPP_URL()) ?? extractOriginHeader(request.url);

  if (isAuthoring) {
    if (EMBED_AUTHORING_ERROR_PATH_REGEX.test(path)) {
      allowedOrigins = [];
    } else {
      const parsedUrl = new URL(request.url);
      const token = parsedUrl.searchParams.get('token');

      if (token) {
        const verified = await verifyEmbeddingPresignToken({
          token,
          expectedOrigin:
            requestParentOrigin && (!selfOrigin || requestParentOrigin !== selfOrigin)
              ? requestParentOrigin
              : undefined,
        }).catch(() => null);

        if (!verified) {
          return FRAME_ANCESTORS_NONE;
        }

        const orgAllowedOrigins = await getEmbedAllowedOriginsForTeamId(verified.teamId);
        const intersected = intersectBoundOriginWithAllowlist({
          boundOrigin: verified.allowedOrigin,
          orgAllowedOrigins,
        });

        if (intersected.blocked) {
          return FRAME_ANCESTORS_NONE;
        }

        allowedOrigins = intersected.origins;
      } else if (path.startsWith('/embed/v1/authoring/completed/create')) {
        const documentId = parsedUrl.searchParams.get('documentId');
        const templateId = parsedUrl.searchParams.get('templateId');
        const secondaryId = templateId ? `template_${templateId}` : documentId ? `document_${documentId}` : null;

        if (secondaryId) {
          const envelope = await prisma.envelope.findFirst({
            where: {
              secondaryId,
            },
            select: {
              teamId: true,
            },
          });

          allowedOrigins = envelope ? await getEmbedAllowedOriginsForTeamId(envelope.teamId) : [];
        }
      } else {
        return FRAME_ANCESTORS_NONE;
      }
    }

    // Embedded authoring routes never emit wildcard `frame-ancestors *`; if no
    // organisation allowlist or bound session origin is set, restrict to `'self'`.
    if (allowedOrigins.length === 0) {
      return `frame-ancestors 'self'`;
    }
  }

  return buildEmbedFrameAncestorsDirective({
    allowedOrigins,
    requestParentOrigin,
    selfOrigin,
  });
};
