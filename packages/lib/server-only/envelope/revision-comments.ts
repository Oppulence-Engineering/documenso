import { prisma } from '@documenso/prisma';
import {
  DocumentSigningOrder,
  DocumentStatus,
  EnvelopeType,
  RevisionCommentStatus,
  SigningStatus,
  WebhookScope,
} from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { isRecipientExpired } from '../../utils/recipients';
import { getIsRecipientsTurnToSign } from '../recipient/get-is-recipient-turn';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';
import { lockEnvelope } from './lock-envelope';
import { isEnvelopeExpired } from './scheduling-policy';

const BBOX_EPSILON = 1e-6;
export const MAX_REVISION_COMMENTS_PER_ENVELOPE = 200;

export const ZRevisionCommentBBoxSchema = z
  .object({
    x: z.number().min(0).max(1),
    y: z.number().min(0).max(1),
    w: z.number().gt(0).max(1),
    h: z.number().gt(0).max(1),
  })
  .superRefine((bbox, ctx) => {
    if (bbox.x + bbox.w > 1 + BBOX_EPSILON) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['w'],
        message: 'Bounding box x + w must not exceed 1',
      });
    }

    if (bbox.y + bbox.h > 1 + BBOX_EPSILON) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['h'],
        message: 'Bounding box y + h must not exceed 1',
      });
    }
  });

export const ZRevisionCommentInputSchema = z.object({
  envelopeItemId: z.string().min(1).nullable().optional(),
  parentCommentId: z.string().min(1).nullable().optional(),
  page: z.number().int().min(1),
  bbox: ZRevisionCommentBBoxSchema,
  text: z.string().trim().min(1).max(2000),
});

export const ZSubmitRevisionCommentsInputSchema = z.object({
  token: z.string().min(1),
  comments: z.array(ZRevisionCommentInputSchema).min(1).max(50),
});

export type RevisionCommentInput = z.infer<typeof ZRevisionCommentInputSchema>;

export type RevisionRequestedWebhookPayload =
  TWebhookV2EventData[typeof WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED];

export const buildRevisionRequestedWebhookPayload = ({
  envelopeId,
  recipientId,
  supersededByEnvelopeId,
  comments,
}: {
  envelopeId: string;
  recipientId: number;
  supersededByEnvelopeId: string | null;
  comments: ReadonlyArray<{
    id: string;
    envelopeItemId: string | null;
    parentCommentId?: string | null;
    status?: RevisionCommentStatus;
    page: number;
    x: number;
    y: number;
    w: number;
    h: number;
    text: string;
  }>;
}): RevisionRequestedWebhookPayload => {
  return {
    envelopeId,
    recipientId,
    supersededByEnvelopeId,
    comments: comments.map((comment) => ({
      id: comment.id,
      envelopeItemId: comment.envelopeItemId,
      parentCommentId: comment.parentCommentId ?? null,
      status: comment.status ?? RevisionCommentStatus.OPEN,
      page: comment.page,
      bbox: {
        x: comment.x,
        y: comment.y,
        w: comment.w,
        h: comment.h,
      },
      text: comment.text,
    })),
  };
};

export const assertNegotiationAllowed = (allowNegotiation: boolean): void => {
  if (!allowNegotiation) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Inline negotiation comments are disabled for this envelope',
      statusCode: 403,
    });
  }
};

export type SubmitEnvelopeRevisionCommentsOptions = {
  token: string;
  comments: RevisionCommentInput[];
  requestMetadata?: RequestMetadata;
  sendWebhookEvent?: (options: {
    webhook: { id: string; webhookUrl: string; secret: string | null };
    data: RevisionRequestedWebhookPayload;
  }) => Promise<SendWebhookSyncResult>;
};

export const submitEnvelopeRevisionComments = async ({
  token,
  comments,
  requestMetadata,
  sendWebhookEvent,
}: SubmitEnvelopeRevisionCommentsOptions) => {
  const recipient = await prisma.recipient.findFirst({
    where: {
      token,
    },
    select: {
      id: true,
      name: true,
      email: true,
      signingStatus: true,
      expiresAt: true,
      envelope: {
        select: {
          id: true,
          userId: true,
          type: true,
          status: true,
          expiresAt: true,
          deletedAt: true,
          shreddedAt: true,
          teamId: true,
          allowNegotiation: true,
          supersededByEnvelopeId: true,
          documentMeta: {
            select: {
              signingOrder: true,
            },
          },
          team: {
            select: {
              organisationId: true,
            },
          },
          envelopeItems: {
            select: {
              id: true,
            },
          },
        },
      },
    },
  });

  if (
    !recipient ||
    recipient.envelope.type !== EnvelopeType.DOCUMENT ||
    recipient.envelope.deletedAt !== null ||
    recipient.envelope.shreddedAt !== null
  ) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
      statusCode: 404,
    });
  }

  await assertSenderNotDisabled({ userId: recipient.envelope.userId });

  assertNegotiationAllowed(recipient.envelope.allowNegotiation);

  if (
    recipient.envelope.status !== DocumentStatus.PENDING ||
    recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
    isEnvelopeExpired(recipient.envelope) ||
    isRecipientExpired(recipient)
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Envelope is no longer accepting revision comments',
      statusCode: 403,
    });
  }

  if (recipient.envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
    const isRecipientsTurn = await getIsRecipientsTurnToSign({
      token,
    });

    if (!isRecipientsTurn) {
      throw new AppError(AppErrorCode.RECIPIENT_OUT_OF_TURN, {
        message: 'It is not yet your turn to comment on this envelope',
        statusCode: 403,
      });
    }
  }

  const validItemIds = new Set(recipient.envelope.envelopeItems.map((item) => item.id));

  for (const comment of comments) {
    if (comment.envelopeItemId && !validItemIds.has(comment.envelopeItemId)) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: `Envelope item ${comment.envelopeItemId} does not belong to this envelope`,
        statusCode: 400,
      });
    }
  }

  const createdComments = await prisma.$transaction(async (tx) => {
    const lockedEnvelope = await lockEnvelope(tx, recipient.envelope.id);

    const [freshEnvelope, lockedRecipient] = await Promise.all([
      tx.envelope.findUnique({
        where: {
          id: recipient.envelope.id,
        },
        select: {
          allowNegotiation: true,
        },
      }),
      tx.recipient.findFirst({
        where: {
          id: recipient.id,
          envelopeId: recipient.envelope.id,
          token,
        },
        select: {
          id: true,
          name: true,
          email: true,
          signingStatus: true,
          expiresAt: true,
        },
      }),
    ]);

    if (
      !lockedRecipient ||
      lockedEnvelope.deletedAt !== null ||
      lockedEnvelope.shreddedAt !== null ||
      lockedEnvelope.status !== DocumentStatus.PENDING ||
      isEnvelopeExpired(lockedEnvelope) ||
      !freshEnvelope?.allowNegotiation ||
      lockedRecipient.signingStatus !== SigningStatus.NOT_SIGNED ||
      isRecipientExpired(lockedRecipient)
    ) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Envelope is no longer accepting revision comments',
        statusCode: 403,
      });
    }

    const existingCount = await tx.envelopeRevisionComment.count({
      where: {
        envelopeId: recipient.envelope.id,
      },
    });

    if (existingCount + comments.length > MAX_REVISION_COMMENTS_PER_ENVELOPE) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: `Maximum of ${MAX_REVISION_COMMENTS_PER_ENVELOPE} revision comments per envelope exceeded`,
        statusCode: 400,
      });
    }

    const parentIds = Array.from(
      new Set(
        comments
          .map((comment) => comment.parentCommentId)
          .filter((parentId): parentId is string => typeof parentId === 'string' && parentId.length > 0),
      ),
    );

    if (parentIds.length > 0) {
      const existingParents = await tx.envelopeRevisionComment.findMany({
        where: {
          envelopeId: recipient.envelope.id,
          id: {
            in: parentIds,
          },
        },
        select: {
          id: true,
        },
      });

      if (existingParents.length !== parentIds.length) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: 'One or more parentCommentId references do not belong to this envelope',
          statusCode: 400,
        });
      }
    }

    const inserted = await tx.envelopeRevisionComment.createManyAndReturn({
      data: comments.map((comment) => ({
        envelopeId: recipient.envelope.id,
        recipientId: lockedRecipient.id,
        envelopeItemId: comment.envelopeItemId ?? null,
        parentCommentId: comment.parentCommentId ?? null,
        page: comment.page,
        x: comment.bbox.x,
        y: comment.bbox.y,
        w: comment.bbox.w,
        h: comment.bbox.h,
        text: comment.text,
      })),
    });

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_REVISION_REQUESTED,
        envelopeId: recipient.envelope.id,
        user: {
          email: lockedRecipient.email,
          name: lockedRecipient.name,
        },
        requestMetadata,
        data: {
          recipientId: lockedRecipient.id,
          recipientEmail: lockedRecipient.email,
          recipientName: lockedRecipient.name,
          commentCount: inserted.length,
          comments: inserted.map((item) => ({
            id: item.id,
            page: item.page,
            bbox: {
              x: item.x,
              y: item.y,
              w: item.w,
              h: item.h,
            },
          })),
        },
      }),
    });

    return inserted;
  });

  const payload = buildRevisionRequestedWebhookPayload({
    envelopeId: recipient.envelope.id,
    recipientId: recipient.id,
    supersededByEnvelopeId: recipient.envelope.supersededByEnvelopeId,
    comments: createdComments,
  });

  const receivers = await prisma.webhook.findMany({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED,
      },
      OR: [
        {
          scope: WebhookScope.TEAM,
          teamId: recipient.envelope.teamId,
        },
        {
          scope: WebhookScope.ORGANISATION,
          organisationId: recipient.envelope.team.organisationId,
        },
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
    select: {
      id: true,
      webhookUrl: true,
      secret: true,
    },
  });

  const dispatch =
    sendWebhookEvent ??
    (async ({ webhook, data }) =>
      await Webhook.sendSync({
        webhook,
        type: WEBHOOK_V2_EVENT_TYPE.ENVELOPE_REVISION_REQUESTED,
        data,
        timeoutMs: 5000,
      }));

  const deliveryResults = await Promise.allSettled(
    receivers.map((webhook) =>
      dispatch({
        webhook,
        data: payload,
      }),
    ),
  );

  const webhooksDelivered = deliveryResults.filter(
    (result) => result.status === 'fulfilled' && result.value.success,
  ).length;

  return {
    envelopeId: recipient.envelope.id,
    recipientId: recipient.id,
    webhooksDelivered,
    comments: payload.comments,
  };
};
