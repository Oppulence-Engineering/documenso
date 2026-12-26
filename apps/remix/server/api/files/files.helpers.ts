import { getOptionalNonEmbedSession } from '@documenso/auth/server/lib/session/embed-session-restrictions';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { verifyEmbeddingPresignToken } from '@documenso/lib/server-only/embedding-presign/verify-embedding-presign-token';
import { generatePartialSignedPdf } from '@documenso/lib/server-only/pdf/generate-partial-signed-pdf';
import { getTeamById } from '@documenso/lib/server-only/team/get-team';
import { sha256 } from '@documenso/lib/universal/crypto';
import { type CmekContext, getFileServerSide } from '@documenso/lib/universal/upload/get-file.server';
import { removePdfExtension } from '@documenso/lib/utils/envelope';
import { prisma } from '@documenso/prisma';
import {
  type DocumentDataType,
  DocumentStatus,
  type EnvelopeType,
  EnvelopeType as EnvelopeTypeEnum,
  type RecipientRole,
  type SigningStatus,
  type TemplateType,
  TemplateType as TemplateTypeEnum,
} from '@prisma/client';
import contentDisposition from 'content-disposition';
import type { Context } from 'hono';
import { match } from 'ts-pattern';

import type { HonoEnv } from '../../router';

type DocumentDataInput = {
  type: DocumentDataType;
  data: string;
  initialData: string;
};

export const resolveFileUploadAuth = async (
  c: Context<HonoEnv>,
): Promise<{ userId: number; teamId?: number } | null> => {
  const authorizationHeader = c.req.header('authorization');
  const [bearerToken] = (authorizationHeader || '').split('Bearer ').filter((part) => part.length > 0);
  const queryToken = c.req.query('token');
  const presignToken = bearerToken || queryToken;

  // Prefer explicit embedding presign token over an ambient browser session cookie so
  // embedded authoring uploads always retain their validated `teamId` tenant prefix.
  if (presignToken) {
    const verifiedToken = await verifyEmbeddingPresignToken({ token: presignToken }).catch(() => undefined);

    if (!verifiedToken?.userId) {
      return null;
    }

    return {
      userId: verifiedToken.userId,
      teamId: verifiedToken.teamId,
    };
  }

  const session = await getOptionalNonEmbedSession(c);

  if (session.user?.id) {
    const rawTeamId = c.req.header('x-team-id') ?? c.req.query('teamId');
    const parsedTeamId = rawTeamId && /^\d+$/.test(rawTeamId) ? Number(rawTeamId) : undefined;

    if (parsedTeamId) {
      const team = await getTeamById({
        userId: session.user.id,
        teamId: parsedTeamId,
      }).catch(() => null);

      return {
        userId: session.user.id,
        teamId: team?.id,
      };
    }

    return {
      userId: session.user.id,
    };
  }

  return null;
};

export const resolveFileUploadUserId = async (c: Context<HonoEnv>): Promise<number | null> => {
  const auth = await resolveFileUploadAuth(c);
  return auth?.userId ?? null;
};

type EnvelopeForPendingDownload = {
  id: string;
  status: DocumentStatus;
  internalVersion: number;
  recipients: Array<{
    role: RecipientRole;
    signingStatus: SigningStatus;
  }>;
};

/**
 * Options shape varies by `version`:
 * - `signed` / `original`: serves stored bytes; only needs envelope `status` for cache headers.
 * - `pending`: generates a fresh PDF with currently-inserted fields burned in; needs the
 *   full envelope (id, status, internalVersion, recipients) plus envelopeItemId to query fields.
 */
type HandleEnvelopeItemFileRequestOptions = {
  title: string;
  documentData: DocumentDataInput;
  isDownload: boolean;
  context: Context<HonoEnv>;
  cmekContext?: CmekContext;
  noStoreCache?: boolean;
  transformPdf?: (pdfBytes: Uint8Array) => Promise<Uint8Array>;
} & (
  | {
      version: 'signed' | 'original';
      status: DocumentStatus;
    }
  | {
      version: 'pending';
      envelopeItemId: string;
      envelope: EnvelopeForPendingDownload;
    }
);

/**
 * Single entry point for envelope item file requests (view and download).
 *
 * Dispatches on `version`:
 * - `signed` / `original`: returns the stored PDF bytes as-is.
 * - `pending`: generates an on-demand PDF with all currently-inserted fields burned in.
 */
export const handleEnvelopeItemFileRequest = async (options: HandleEnvelopeItemFileRequestOptions) => {
  if (options.version === 'pending') {
    return handlePendingFileRequest(options);
  }

  return handleStaticFileRequest(options);
};

type StaticFileRequestOptions = Extract<HandleEnvelopeItemFileRequestOptions, { version: 'signed' | 'original' }>;

const hasEnvelopeCmekKey = async (cmekContext?: CmekContext): Promise<boolean> => {
  if (!cmekContext) {
    return false;
  }

  const dek = await prisma.envelopeDek.findUnique({
    where: {
      envelopeId: cmekContext.envelopeId,
    },
    select: {
      id: true,
    },
  });

  return dek !== null;
};

const handleStaticFileRequest = async ({
  title,
  status,
  documentData,
  version,
  isDownload,
  context: c,
  cmekContext,
  noStoreCache = false,
  transformPdf,
}: StaticFileRequestOptions) => {
  const documentDataToUse = version === 'signed' ? documentData.data : documentData.initialData;
  const isCmekProtected = await hasEnvelopeCmekKey(cmekContext);
  const disableCaching = isCmekProtected || noStoreCache || Boolean(transformPdf);

  const etag = Buffer.from(sha256(documentDataToUse)).toString('hex');

  if (!disableCaching && c.req.header('If-None-Match') === etag && !isDownload) {
    return c.body(null, 304);
  }

  let file: Uint8Array;

  try {
    file = await getFileServerSide({
      type: documentData.type,
      data: documentDataToUse,
      cmekContext,
    });
  } catch (error) {
    if (error instanceof AppError) {
      const { status: errorStatus, body } = AppError.toRestAPIError(error);
      c.header('Cache-Control', 'private, no-store');
      return c.json({ error: body.message, code: error.code }, errorStatus);
    }

    console.error(error);
    return c.json({ error: 'File not found' }, 404);
  }

  if (transformPdf) {
    try {
      file = await transformPdf(file);
    } catch (error) {
      c.header('Cache-Control', 'private, no-store');

      if (error instanceof AppError) {
        const { status: errorStatus, body } = AppError.toRestAPIError(error);
        return c.json({ error: body.message, code: error.code }, errorStatus);
      }

      console.error(error);
      return c.json({ error: 'Unable to prepare document preview' }, 500);
    }
  }

  c.header('Content-Type', 'application/pdf');

  if (!disableCaching) {
    c.header('ETag', etag);
  }

  if (!isDownload) {
    if (disableCaching) {
      c.header('Cache-Control', 'private, no-store');
    } else if (status === DocumentStatus.COMPLETED) {
      c.header('Cache-Control', 'public, max-age=31536000, immutable');
    } else {
      c.header('Cache-Control', 'public, max-age=0, must-revalidate');
    }
  }

  if (isDownload) {
    // Generate filename following the pattern from envelope-download-dialog.tsx
    const baseTitle = removePdfExtension(title);
    const suffix = version === 'signed' ? '_signed.pdf' : '.pdf';
    const filename = `${baseTitle}${suffix}`;

    c.header('Content-Disposition', contentDisposition(filename));

    // For downloads, prevent caching to ensure fresh data; include `private` when viewer-attributed/protected.
    c.header(
      'Cache-Control',
      disableCaching ? 'private, no-cache, no-store, must-revalidate' : 'no-cache, no-store, must-revalidate',
    );
    c.header('Pragma', 'no-cache');
    c.header('Expires', '0');
  }

  return c.body(file);
};

type PendingFileRequestOptions = Extract<HandleEnvelopeItemFileRequestOptions, { version: 'pending' }>;

const handlePendingFileRequest = async ({
  title,
  envelopeItemId,
  envelope,
  documentData,
  context: c,
  cmekContext,
  noStoreCache,
  transformPdf,
}: PendingFileRequestOptions) => {
  if (envelope.status !== DocumentStatus.PENDING) {
    const errorCode = match(envelope.status)
      .with(DocumentStatus.DRAFT, () => AppErrorCode.ENVELOPE_DRAFT)
      .with(DocumentStatus.COMPLETED, () => AppErrorCode.ENVELOPE_COMPLETED)
      .with(DocumentStatus.REJECTED, () => AppErrorCode.ENVELOPE_REJECTED)
      .otherwise(() => AppErrorCode.INVALID_REQUEST);

    throw new AppError(errorCode, {
      message: `Envelope ${envelope.id} must be pending to download a partially signed PDF`,
      statusCode: 400,
    });
  }

  if (envelope.internalVersion !== 2) {
    throw new AppError(AppErrorCode.ENVELOPE_LEGACY, {
      message: `Envelope ${envelope.id} is a legacy envelope and does not support partially signed PDF downloads`,
      statusCode: 400,
    });
  }

  const fields = await prisma.field.findMany({
    where: {
      envelopeItemId,
      inserted: true,
    },
    include: {
      signature: true,
    },
    orderBy: {
      id: 'asc',
    },
  });

  const etag = Buffer.from(
    sha256(
      JSON.stringify({
        envelopeStatus: envelope.status,
        fields: fields.map((field) => ({
          id: field.id,
          customText: field.customText,
          signatureId: field.signature?.id ?? null,
          signatureCreated: field.signature?.created ?? null,
        })),
      }),
    ),
  ).toString('hex');

  const isCmekProtected = await hasEnvelopeCmekKey(cmekContext);
  const disableCaching = Boolean(noStoreCache || transformPdf || isCmekProtected);

  if (!disableCaching && c.req.header('If-None-Match') === etag) {
    c.header('ETag', etag);
    c.header('Cache-Control', 'no-store, private');

    return c.body(null, 304);
  }

  let file: Uint8Array;

  try {
    file = await getFileServerSide({
      type: documentData.type,
      data: documentData.initialData,
      cmekContext,
    });
  } catch (error) {
    if (error instanceof AppError) {
      const { status: errorStatus, body } = AppError.toRestAPIError(error);
      c.header('Cache-Control', 'private, no-store');
      return c.json({ error: body.message, code: error.code }, errorStatus);
    }

    console.error(error);
    return c.json({ error: 'File not found' }, 404);
  }

  const contents = await prisma.envelopeContent.findMany({
    where: {
      envelopeItemId,
    },
  });

  let pdf = await generatePartialSignedPdf({
    pdfData: file,
    fields,
    contents,
  });

  if (transformPdf) {
    try {
      pdf = await transformPdf(pdf);
    } catch (error) {
      c.header('Cache-Control', 'private, no-store');

      if (error instanceof AppError) {
        const { status: errorStatus, body } = AppError.toRestAPIError(error);
        return c.json({ error: body.message, code: error.code }, errorStatus);
      }

      return c.json({ error: 'Failed to prepare protected PDF', code: 'WATERMARK_FAILED' }, 500);
    }
  }

  c.get('logger').info({
    source: 'pendingPdfDownload',
    envelopeId: envelope.id,
    envelopeItemId,
    insertedFieldCount: fields.length,
    etag,
  });

  c.header('Content-Type', 'application/pdf');
  c.header('Cache-Control', 'private, no-store');

  if (!disableCaching) {
    c.header('ETag', etag);
  }

  const baseTitle = removePdfExtension(title);
  const filename = `${baseTitle}_pending.pdf`;

  c.header('Content-Disposition', contentDisposition(filename));

  return c.body(pdf);
};

type CheckEnvelopeFileAccessOptions = {
  userId: number;
  teamId: number;
  envelopeType: EnvelopeType;
  templateType: TemplateType;
  /**
   * When authenticated via a team-scoped embedding presign token, constrain file
   * access to `scopedTeamId` (or sibling ORGANISATION templates in the same org).
   */
  scopedTeamId?: number;
};

/**
 * Check whether a user has access to an envelope's file.
 *
 * First checks team membership. If that fails and the envelope is an
 * ORGANISATION template (not a document), falls back to checking whether
 * the user belongs to any team in the same organisation.
 */
export const checkEnvelopeFileAccess = async ({
  userId,
  teamId,
  envelopeType,
  templateType,
  scopedTeamId,
}: CheckEnvelopeFileAccessOptions): Promise<boolean> => {
  if (scopedTeamId !== undefined) {
    if (teamId === scopedTeamId) {
      const team = await getTeamById({ userId, teamId: scopedTeamId }).catch(() => null);
      return Boolean(team);
    }

    if (envelopeType === EnvelopeTypeEnum.TEMPLATE && templateType === TemplateTypeEnum.ORGANISATION) {
      const [scopedTeam, targetTeam] = await Promise.all([
        getTeamById({ userId, teamId: scopedTeamId }).catch(() => null),
        prisma.team.findUnique({
          where: {
            id: teamId,
          },
          select: {
            organisationId: true,
          },
        }),
      ]);

      return Boolean(scopedTeam && targetTeam && scopedTeam.organisationId === targetTeam.organisationId);
    }

    return false;
  }

  const team = await getTeamById({ userId, teamId }).catch(() => null);

  if (team) {
    return true;
  }

  if (envelopeType === EnvelopeTypeEnum.TEMPLATE && templateType === TemplateTypeEnum.ORGANISATION) {
    const orgAccess = await prisma.team.findFirst({
      where: {
        id: teamId,
        organisation: {
          teams: {
            some: {
              teamGroups: {
                some: {
                  organisationGroup: {
                    organisationGroupMembers: {
                      some: {
                        organisationMember: { userId },
                      },
                    },
                  },
                },
              },
            },
          },
        },
      },
      select: { id: true },
    });

    return orgAccess !== null;
  }

  return false;
};
