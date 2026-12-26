import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, SigningStatus, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import { type TWebhookV2EventData, WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import type { RequestMetadata } from '../../universal/extract-request-metadata';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { isRecipientExpired } from '../../utils/recipients';
import { type SendWebhookSyncResult, Webhook } from '../webhooks/v2/webhook';

const BBOX_EPSILON = 1e-6;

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
          type: true,
          status: true,
          teamId: true,
          allowNegotiation: true,
          supersededByEnvelopeId: true,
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

  if (!recipient || recipient.envelope.type !== EnvelopeType.DOCUMENT) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
      statusCode: 404,
    });
  }

  assertNegotiationAllowed(recipient.envelope.allowNegotiation);

  if (
    recipient.envelope.status !== DocumentStatus.PENDING ||
    recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
    isRecipientExpired(recipient)
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Envelope is no longer accepting revision comments',
      statusCode: 403,
    });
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
    const inserted = [];

    for (const comment of comments) {
      const row = await tx.envelopeRevisionComment.create({
        data: {
          envelopeId: recipient.envelope.id,
          recipientId: recipient.id,
          envelopeItemId: comment.envelopeItemId ?? null,
          page: comment.page,
          x: comment.bbox.x,
          y: comment.bbox.y,
          w: comment.bbox.w,
          h: comment.bbox.h,
          text: comment.text,
        },
      });
      inserted.push(row);
    }

    await tx.documentAuditLog.create({
      data: createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_REVISION_REQUESTED,
        envelopeId: recipient.envelope.id,
        user: {
          email: recipient.email,
          name: recipient.name,
        },
        requestMetadata,
        data: {
          recipientId: recipient.id,
          recipientEmail: recipient.email,
          recipientName: recipient.name,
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
