import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { ApiRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import type { CreateDocumentAuditLogDataResponse } from '@documenso/lib/utils/document-audit-logs';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { prisma } from '@documenso/prisma';
import type {
  DocumentMeta,
  DocumentVisibility,
  ReassignmentPolicy,
  TemplateType,
  ValidationFailMode,
} from '@prisma/client';
import { DocumentStatus, EnvelopeType, FolderType, Prisma, WebhookTriggerEvents } from '@prisma/client';
import { isDeepEqual } from 'remeda';

import { TEAM_DOCUMENT_VISIBILITY_MAP } from '../../constants/teams';
import { AppError, AppErrorCode } from '../../errors/app-error';
import type { TDocumentAccessAuthTypes, TDocumentActionAuthTypes } from '../../types/document-auth';
import { assertValidEnvelopeMetadata, type EnvelopeMetadata } from '../../types/envelope-metadata';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import { type EnvelopeAccessPolicy, ZEnvelopeAccessPolicySchema } from '../../utils/access-policy';
import { createDocumentAuthOptions, extractDocumentAuthMethods } from '../../utils/document-auth';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { buildTeamWhereQuery, canAccessTeamDocument } from '../../utils/teams';
import { hashAccessPin } from '../auth/access-pin';
import { assertStepUpAuthCounselCleared } from '../auth/step-up-assertion';
import { type WatermarkConfig, ZWatermarkConfigSchema } from '../pdf/apply-presign-watermark';
import { recomputeNextReminderForEnvelope } from '../recipient/update-recipient-next-reminder';
import { assertCompatibleDictateNextSigner } from '../signature-level/assert-compatible-dictate-next-signer';
import { assertCompatibleSigningOrder } from '../signature-level/assert-compatible-signing-order';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';
import { type DistributionChannel, ZDistributionChannelsSchema } from '../webhooks/v2/dispatch-multi-channel-delivery';
import { assertValidationWebhookAccessible } from '../webhooks/v2/run-field-validation-hook';
import { assertEnvelopeMutable } from './assert-envelope-mutable';
import { getEnvelopeWhereInput } from './get-envelope-by-id';
import { assertValidScheduleWindow, type ReminderSchedule, ZReminderScheduleSchema } from './scheduling-policy';

export type UpdateEnvelopeOptions = {
  userId: number;
  teamId: number;
  id: EnvelopeIdOptions;
  data?: {
    title?: string;
    folderId?: string | null;
    externalId?: string | null;
    visibility?: DocumentVisibility;
    globalAccessAuth?: TDocumentAccessAuthTypes[];
    globalActionAuth?: TDocumentActionAuthTypes[];
    publicTitle?: string;
    publicDescription?: string;
    templateType?: TemplateType;
    useLegacyFieldInsertion?: boolean;
    metadata?: EnvelopeMetadata | null;
    manifestSha256?: string | null;
    allowNegotiation?: boolean;
    supersededByEnvelopeId?: string | null;
    validationWebhookId?: string | null;
    validationFailMode?: ValidationFailMode;
    requireFreshStepUp?: boolean;
    accessPin?: string | null;
    requireIdv?: boolean;
    accessPolicyJson?: EnvelopeAccessPolicy | null;
    retentionExpiresAt?: string | Date | null;
    reassignmentPolicy?: ReassignmentPolicy;
    scheduledSendAt?: string | Date | null;
    expiresAt?: string | Date | null;
    reminderScheduleJson?: ReminderSchedule | null;
    watermarkConfigJson?: WatermarkConfig | null;
    distributionChannels?: DistributionChannel[];
  };
  meta?: Partial<Omit<DocumentMeta, 'id'>>;
  requestMetadata: ApiRequestMetadata;
};

export const updateEnvelope = async ({
  userId,
  teamId,
  id,
  data = {},
  meta = {},
  requestMetadata,
}: UpdateEnvelopeOptions) => {
  const { envelopeWhereInput, team } = await getEnvelopeWhereInput({
    id,
    type: null, // Allow updating both documents and templates.
    userId,
    teamId,
  });

  const envelope = await prisma.envelope.findFirst({
    where: envelopeWhereInput,
    include: {
      documentMeta: true,
      team: {
        select: {
          organisationId: true,
          organisation: {
            select: {
              organisationClaim: true,
            },
          },
        },
      },
    },
  });

  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Envelope not found',
    });
  }

  assertEnvelopeMutable(envelope);

  if (meta.signingOrder !== undefined) {
    assertCompatibleSigningOrder({
      signatureLevel: envelope.signatureLevel,
      signingOrder: meta.signingOrder,
    });
  }

  if (meta.allowDictateNextSigner !== undefined) {
    assertCompatibleDictateNextSigner({
      signatureLevel: envelope.signatureLevel,
      allowDictateNextSigner: meta.allowDictateNextSigner,
    });
  }

  if (envelope.type !== EnvelopeType.TEMPLATE && (data.publicTitle || data.publicDescription || data.templateType)) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'You cannot update the template fields for document type envelopes',
    });
  }

  if (data.metadata !== undefined && data.metadata !== null) {
    assertValidEnvelopeMetadata(data.metadata);
  }

  if (data.supersededByEnvelopeId) {
    const supersedingEnvelope = await prisma.envelope.findFirst({
      where: {
        id: data.supersededByEnvelopeId,
        teamId: envelope.teamId,
      },
      select: {
        id: true,
      },
    });

    if (!supersedingEnvelope) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Superseding envelope not found',
        statusCode: 404,
      });
    }
  }

  if (data.requireFreshStepUp) {
    assertStepUpAuthCounselCleared();
  }

  const nextAccessPinHash =
    data.accessPin === undefined ? undefined : data.accessPin === null ? null : hashAccessPin(data.accessPin);

  const nextAccessPolicyJson =
    data.accessPolicyJson === undefined
      ? undefined
      : data.accessPolicyJson === null
        ? Prisma.DbNull
        : ZEnvelopeAccessPolicySchema.parse(data.accessPolicyJson);

  const nextRetentionExpiresAt =
    data.retentionExpiresAt === undefined
      ? undefined
      : data.retentionExpiresAt === null
        ? null
        : data.retentionExpiresAt instanceof Date
          ? data.retentionExpiresAt
          : new Date(data.retentionExpiresAt);

  const nextScheduledSendAt =
    data.scheduledSendAt === undefined
      ? undefined
      : data.scheduledSendAt === null
        ? null
        : data.scheduledSendAt instanceof Date
          ? data.scheduledSendAt
          : new Date(data.scheduledSendAt);

  const nextExpiresAt =
    data.expiresAt === undefined
      ? undefined
      : data.expiresAt === null
        ? null
        : data.expiresAt instanceof Date
          ? data.expiresAt
          : new Date(data.expiresAt);

  assertValidScheduleWindow({
    scheduledSendAt: nextScheduledSendAt === undefined ? envelope.scheduledSendAt : nextScheduledSendAt,
    expiresAt: nextExpiresAt === undefined ? envelope.expiresAt : nextExpiresAt,
  });

  const nextReminderScheduleJson =
    data.reminderScheduleJson === undefined
      ? undefined
      : data.reminderScheduleJson === null
        ? Prisma.DbNull
        : ZReminderScheduleSchema.parse(data.reminderScheduleJson);

  const nextWatermarkConfigJson =
    data.watermarkConfigJson === undefined
      ? undefined
      : data.watermarkConfigJson === null
        ? Prisma.DbNull
        : ZWatermarkConfigSchema.parse(data.watermarkConfigJson);

  const nextDistributionChannels =
    data.distributionChannels === undefined ? undefined : ZDistributionChannelsSchema.parse(data.distributionChannels);

  if (data.validationWebhookId) {
    await assertValidationWebhookAccessible({
      validationWebhookId: data.validationWebhookId,
      teamId: envelope.teamId,
      organisationId: envelope.team.organisationId,
    });
  }

  // If no data just return the document since this function is normally chained after a meta update.
  if (Object.values(data).length === 0 && Object.keys(meta).length === 0) {
    return envelope;
  }

  const isEnvelopeOwner = envelope.userId === userId;

  // Validate whether the new visibility setting is allowed for the current user.
  if (!isEnvelopeOwner && data?.visibility && !canAccessTeamDocument(team.currentTeamRole, data.visibility)) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'You do not have permission to update the envelope visibility',
    });
  }

  const { documentAuthOption } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
  });

  const documentGlobalAccessAuth = documentAuthOption?.globalAccessAuth ?? null;
  const documentGlobalActionAuth = documentAuthOption?.globalActionAuth ?? null;

  // If the new global auth values aren't passed in, fallback to the current document values.
  const newGlobalAccessAuth = data?.globalAccessAuth === undefined ? documentGlobalAccessAuth : data.globalAccessAuth;
  const newGlobalActionAuth = data?.globalActionAuth === undefined ? documentGlobalActionAuth : data.globalActionAuth;

  // Check if user has permission to set the global action auth.
  if (newGlobalActionAuth.length > 0 && !envelope.team.organisation.organisationClaim.flags.cfr21) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, {
      message: 'You do not have permission to set the action auth',
    });
  }

  const authOptions = createDocumentAuthOptions({
    globalAccessAuth: newGlobalAccessAuth,
    globalActionAuth: newGlobalActionAuth,
  });

  const emailId = meta.emailId;

  // Validate the emailId belongs to the organisation.
  if (emailId) {
    const email = await prisma.organisationEmail.findFirst({
      where: {
        id: emailId,
        organisationId: envelope.team.organisationId,
      },
    });

    if (!email) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Email not found',
      });
    }
  }

  let folderUpdateQuery: Prisma.FolderUpdateOneWithoutEnvelopesNestedInput | undefined;

  // Validate folder ID.
  if (data.folderId) {
    const folder = await prisma.folder.findFirst({
      where: {
        id: data.folderId,
        team: buildTeamWhereQuery({
          teamId,
          userId,
        }),
        type: envelope.type === EnvelopeType.TEMPLATE ? FolderType.TEMPLATE : FolderType.DOCUMENT,
        visibility: {
          in: TEAM_DOCUMENT_VISIBILITY_MAP[team.currentTeamRole],
        },
      },
    });

    if (!folder) {
      throw new AppError(AppErrorCode.NOT_FOUND, {
        message: 'Folder not found',
      });
    }

    folderUpdateQuery = {
      connect: {
        id: data.folderId,
      },
    };
  }

  // Move to root folder if folderId is null.
  if (data.folderId === null) {
    folderUpdateQuery = {
      disconnect: true,
    };
  }

  const isTitleSame = data.title === undefined || data.title === envelope.title;
  const isExternalIdSame = data.externalId === undefined || data.externalId === envelope.externalId;
  const isGlobalAccessSame =
    documentGlobalAccessAuth === undefined || isDeepEqual(documentGlobalAccessAuth, newGlobalAccessAuth);
  const isGlobalActionSame =
    documentGlobalActionAuth === undefined || isDeepEqual(documentGlobalActionAuth, newGlobalActionAuth);
  const isDocumentVisibilitySame = data.visibility === undefined || data.visibility === envelope.visibility;
  const isFolderSame = data.folderId === undefined || data.folderId === envelope.folderId;
  const isTemplateTypeSame = data.templateType === undefined || data.templateType === envelope.templateType;
  const isPublicDescriptionSame =
    data.publicDescription === undefined || data.publicDescription === envelope.publicDescription;
  const isPublicTitleSame = data.publicTitle === undefined || data.publicTitle === envelope.publicTitle;

  const auditLogs: CreateDocumentAuditLogDataResponse[] = [];

  if (!isTitleSame && envelope.status !== DocumentStatus.DRAFT && envelope.status !== DocumentStatus.PENDING) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'Envelope title can only be updated while in draft or pending status',
    });
  }

  if (!isTitleSame) {
    auditLogs.push(
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_TITLE_UPDATED,
        envelopeId: envelope.id,
        metadata: requestMetadata,
        data: {
          from: envelope.title,
          to: data.title || '',
        },
      }),
    );
  }

  if (!isExternalIdSame) {
    auditLogs.push(
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_EXTERNAL_ID_UPDATED,
        envelopeId: envelope.id,
        metadata: requestMetadata,
        data: {
          from: envelope.externalId,
          to: data.externalId || '',
        },
      }),
    );
  }

  if (!isGlobalAccessSame) {
    auditLogs.push(
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_GLOBAL_AUTH_ACCESS_UPDATED,
        envelopeId: envelope.id,
        metadata: requestMetadata,
        data: {
          from: documentGlobalAccessAuth,
          to: newGlobalAccessAuth,
        },
      }),
    );
  }

  if (!isGlobalActionSame) {
    auditLogs.push(
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_GLOBAL_AUTH_ACTION_UPDATED,
        envelopeId: envelope.id,
        metadata: requestMetadata,
        data: {
          from: documentGlobalActionAuth,
          to: newGlobalActionAuth,
        },
      }),
    );
  }

  if (!isDocumentVisibilitySame) {
    auditLogs.push(
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VISIBILITY_UPDATED,
        envelopeId: envelope.id,
        metadata: requestMetadata,
        data: {
          from: envelope.visibility,
          to: data.visibility || '',
        },
      }),
    );
  }

  // Todo: Decide if we want to log moving the document around.
  // if (!isFolderSame) {
  //   auditLogs.push(
  //     createDocumentAuditLogData({
  //       type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FOLDER_UPDATED,
  //       envelopeId: envelope.id,
  //       metadata: requestMetadata,
  //       data: {
  //         from: envelope.folderId,
  //         to: data.folderId || '',
  //       },
  //     }),
  //   );
  // }

  // Todo: Determine if changes are made
  // Commented out since we didn't detect the changes to sequence.
  // const isMetaSame = isDeepEqual(envelope.documentMeta, meta);
  // Early return if nothing is required.
  // if (
  //   auditLogs.length === 0 &&
  //   data.useLegacyFieldInsertion === undefined &&
  //   isFolderSame &&
  //   isTemplateTypeSame &&
  //   isPublicDescriptionSame &&
  //   isPublicTitleSame
  // ) {
  //   return envelope;
  // }

  const updatedEnvelope = await prisma.$transaction(async (tx) => {
    await assertEnvelopeMutable(envelope, tx);

    const currentSchedule = await tx.envelope.findUnique({
      where: {
        id: envelope.id,
      },
      select: {
        status: true,
        shreddedAt: true,
        scheduledSendAt: true,
        expiresAt: true,
      },
    });

    if (!currentSchedule || currentSchedule.shreddedAt !== null) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Envelope has been shredded and cannot be modified',
        statusCode: 403,
      });
    }

    if (nextScheduledSendAt !== undefined && currentSchedule.status !== DocumentStatus.DRAFT) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'scheduledSendAt can only be modified while the envelope is in DRAFT status',
        statusCode: 400,
      });
    }

    if (nextExpiresAt !== undefined && currentSchedule.status === DocumentStatus.COMPLETED) {
      throw new AppError(AppErrorCode.INVALID_REQUEST, {
        message: 'expiresAt cannot be modified on a completed envelope',
        statusCode: 400,
      });
    }

    assertValidScheduleWindow({
      scheduledSendAt:
        nextScheduledSendAt === undefined ? (currentSchedule.scheduledSendAt ?? null) : nextScheduledSendAt,
      expiresAt: nextExpiresAt === undefined ? (currentSchedule.expiresAt ?? null) : nextExpiresAt,
    });

    const result = await tx.envelope.update({
      where: {
        id: envelope.id,
      },
      data: {
        title: data.title,
        externalId: data.externalId,
        visibility: data.visibility,
        templateType: data.templateType,
        publicDescription: data.publicDescription,
        publicTitle: data.publicTitle,
        useLegacyFieldInsertion: data.useLegacyFieldInsertion,
        metadata:
          data.metadata === undefined
            ? undefined
            : data.metadata === null
              ? Prisma.DbNull
              : assertValidEnvelopeMetadata(data.metadata),
        manifestSha256: data.manifestSha256,
        allowNegotiation: data.allowNegotiation,
        supersededByEnvelopeId: data.supersededByEnvelopeId,
        validationWebhookId: data.validationWebhookId,
        validationFailMode: data.validationFailMode,
        requireFreshStepUp: data.requireFreshStepUp,
        accessPinHash: nextAccessPinHash,
        requireIdv: data.requireIdv,
        accessPolicyJson: nextAccessPolicyJson,
        retentionExpiresAt: nextRetentionExpiresAt,
        reassignmentPolicy: data.reassignmentPolicy,
        scheduledSendAt: nextScheduledSendAt,
        expiresAt: nextExpiresAt,
        ...(nextExpiresAt !== undefined
          ? {
              expirationNotifiedAt: null,
            }
          : {}),
        reminderScheduleJson: nextReminderScheduleJson,
        watermarkConfigJson: nextWatermarkConfigJson,
        distributionChannels: nextDistributionChannels,
        authOptions,
        folder: folderUpdateQuery,
        documentMeta: {
          update: {
            ...meta,
            emailSettings: meta?.emailSettings || undefined,
          },
        },
      },
      include: {
        documentMeta: true,
        recipients: true,
      },
    });

    if (envelope.type === EnvelopeType.DOCUMENT) {
      await tx.documentAuditLog.createMany({
        data: auditLogs,
      });
    }

    // Recompute reminders inside the envelope lock so concurrent signing or sweeps cannot be overwritten.
    if (
      (meta && 'reminderSettings' in meta) ||
      data.reminderScheduleJson !== undefined ||
      nextExpiresAt !== undefined
    ) {
      await recomputeNextReminderForEnvelope(result.id, tx);
    }

    return result;
  });

  if (envelope.type === EnvelopeType.TEMPLATE) {
    await triggerWebhook({
      event: WebhookTriggerEvents.TEMPLATE_UPDATED,
      data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(updatedEnvelope)),
      teamId,
    });
  }

  // deconstruct to remove the recipients and documentMeta from the returned object since they aren't needed and can be large.
  const { recipients: _recipients, documentMeta: _documentMeta, ...finalEnvelope } = updatedEnvelope;

  return finalEnvelope;
};
