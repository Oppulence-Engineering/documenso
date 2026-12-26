import { randomUUID } from 'node:crypto';
import { prisma, registerAuditLogWriteListener } from '@documenso/prisma';
import { UserSecurityAuditLogType, WebhookScope } from '@prisma/client';
import { z } from 'zod';

import { jobs } from '../../jobs/client';
import { DOCUMENT_AUDIT_LOG_TYPE, type TDocumentAuditLogType } from '../../types/document-audit-logs';
import { WEBHOOK_V2_EVENT_TYPE, WEBHOOK_VERSION } from '../../types/webhook-v2';
import { sanitizeAuditLogPayload } from '../../utils/sanitize-audit-log-payload';
import { hashActorIdentifier, redactSiemPii } from './export-audit-logs';

export const ZSiemEventCategorySchema = z.enum(['auth', 'signing', 'admin', 'security']);
export type SiemEventCategory = z.infer<typeof ZSiemEventCategorySchema>;

export const ZSiemAuditEventPayloadSchema = z.object({
  schemaVersion: z.literal('1.0'),
  eventId: z.string().min(1),
  organisationId: z.string().nullable(),
  teamId: z.number().int().nullable(),
  envelopeId: z.string().nullable(),
  category: ZSiemEventCategorySchema,
  eventType: z.string().min(1),
  actorType: z.enum(['USER', 'RECIPIENT', 'SYSTEM']),
  actorIdHash: z.string().nullable(),
  occurredAt: z.string().datetime(),
  sanitizedMetadata: z.record(z.unknown()),
});

export type SiemAuditEventPayload = z.infer<typeof ZSiemAuditEventPayloadSchema>;

/**
 * Exhaustive compile-time mapping of every DocumentAuditLog event type to its SIEM category.
 */
export const DOCUMENT_AUDIT_LOG_SIEM_CATEGORY_MAP: Record<TDocumentAuditLogType, SiemEventCategory> = {
  [DOCUMENT_AUDIT_LOG_TYPE.EMAIL_SENT]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.CONTENT_CREATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.CONTENT_DELETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.CONTENT_UPDATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.FIELD_CREATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.FIELD_DELETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.FIELD_UPDATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_CREATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_DELETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_CREATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_DELETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_UPDATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.ENVELOPE_ITEM_PDF_REPLACED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_COMPLETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_CREATED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_DELETED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_CANCELLED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELDS_AUTO_INSERTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_UNINSERTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_PREFILLED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VISIBILITY_UPDATED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_GLOBAL_AUTH_ACCESS_UPDATED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_GLOBAL_AUTH_ACTION_UPDATED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_META_UPDATED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_OPENED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_VIEWED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_REJECTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_REVISION_REQUESTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_COMPLETED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_EXPIRED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_SKIPPED_BY_CONDITION]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_SENT]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_TITLE_UPDATED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_EXTERNAL_ID_UPDATED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_MOVED_TO_TEAM]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_DELEGATED_OWNER_CREATED]: 'admin',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_REQUESTED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_VALIDATED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_AUTH_2FA_FAILED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_SENT]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.SMS_OTP_VERIFIED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_VERIFIED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_FAILED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_PIN_VERIFIED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_PIN_FAILED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_SESSION_CREATED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_VERIFIED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_IDV_FAILED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_POLICY_BLOCKED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_ENABLED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_RELEASED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_LEGAL_HOLD_BLOCKED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.SHRED_EXECUTED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_AUTHENTICATED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_AUTHENTICATION_FAILED]: 'security',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_SIGN_REQUESTED]: 'signing',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_AUTHORIZED]: 'auth',
  [DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_CSC_SIGNED]: 'signing',
};

/**
 * Exhaustive compile-time mapping of all 18 UserSecurityAuditLogType values to SIEM categories.
 */
export const USER_SECURITY_AUDIT_LOG_SIEM_CATEGORY_MAP: Record<UserSecurityAuditLogType, SiemEventCategory> = {
  [UserSecurityAuditLogType.ACCOUNT_PROFILE_UPDATE]: 'admin',
  [UserSecurityAuditLogType.ACCOUNT_SSO_LINK]: 'auth',
  [UserSecurityAuditLogType.ACCOUNT_SSO_UNLINK]: 'security',
  [UserSecurityAuditLogType.ORGANISATION_SSO_LINK]: 'admin',
  [UserSecurityAuditLogType.ORGANISATION_SSO_UNLINK]: 'security',
  [UserSecurityAuditLogType.AUTH_2FA_DISABLE]: 'security',
  [UserSecurityAuditLogType.AUTH_2FA_ENABLE]: 'security',
  [UserSecurityAuditLogType.PASSKEY_CREATED]: 'auth',
  [UserSecurityAuditLogType.PASSKEY_DELETED]: 'security',
  [UserSecurityAuditLogType.PASSKEY_UPDATED]: 'auth',
  [UserSecurityAuditLogType.PASSWORD_RESET]: 'security',
  [UserSecurityAuditLogType.PASSWORD_UPDATE]: 'security',
  [UserSecurityAuditLogType.SESSION_REVOKED]: 'security',
  [UserSecurityAuditLogType.SIGN_OUT]: 'auth',
  [UserSecurityAuditLogType.SIGN_IN]: 'auth',
  [UserSecurityAuditLogType.SIGN_IN_FAIL]: 'security',
  [UserSecurityAuditLogType.SIGN_IN_2FA_FAIL]: 'security',
  [UserSecurityAuditLogType.SIGN_IN_PASSKEY_FAIL]: 'security',
};

export const matchesSiemCategoryFilter = (
  category: SiemEventCategory,
  subscribedCategories: readonly string[] | null | undefined,
): boolean => {
  if (!subscribedCategories || subscribedCategories.length === 0) {
    return true;
  }

  return subscribedCategories.includes(category);
};

export const buildDocumentSiemAuditEvent = ({
  eventId = `siem_${randomUUID()}`,
  organisationId,
  teamId,
  envelopeId,
  eventType,
  actorType,
  actorIdentifier,
  occurredAt = new Date(),
  rawMetadata = {},
}: {
  eventId?: string;
  organisationId: string | null;
  teamId: number | null;
  envelopeId: string | null;
  eventType: TDocumentAuditLogType;
  actorType: 'USER' | 'RECIPIENT' | 'SYSTEM';
  actorIdentifier?: string | number | null;
  occurredAt?: Date;
  rawMetadata?: Record<string, unknown>;
}): SiemAuditEventPayload => {
  const sanitized = sanitizeAuditLogPayload(eventType, rawMetadata);
  const piiRedacted = redactSiemPii(sanitized);

  return {
    schemaVersion: '1.0',
    eventId,
    organisationId,
    teamId,
    envelopeId,
    category: DOCUMENT_AUDIT_LOG_SIEM_CATEGORY_MAP[eventType],
    eventType,
    actorType,
    actorIdHash: hashActorIdentifier(actorIdentifier),
    occurredAt: occurredAt.toISOString(),
    sanitizedMetadata:
      typeof piiRedacted === 'object' && piiRedacted !== null ? (piiRedacted as Record<string, unknown>) : {},
  };
};

export const buildUserSecuritySiemAuditEvent = ({
  eventId = `siem_${randomUUID()}`,
  organisationId,
  eventType,
  userId,
  occurredAt = new Date(),
  rawMetadata = {},
}: {
  eventId?: string;
  organisationId: string | null;
  eventType: UserSecurityAuditLogType;
  userId: number;
  occurredAt?: Date;
  rawMetadata?: Record<string, unknown>;
}): SiemAuditEventPayload => {
  const sanitized = sanitizeAuditLogPayload(DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_META_UPDATED, rawMetadata);
  const piiRedacted = redactSiemPii(sanitized);

  return {
    schemaVersion: '1.0',
    eventId,
    organisationId,
    teamId: null,
    envelopeId: null,
    category: USER_SECURITY_AUDIT_LOG_SIEM_CATEGORY_MAP[eventType],
    eventType,
    actorType: 'USER',
    actorIdHash: hashActorIdentifier(`user:${userId}`),
    occurredAt: occurredAt.toISOString(),
    sanitizedMetadata:
      typeof piiRedacted === 'object' && piiRedacted !== null ? (piiRedacted as Record<string, unknown>) : {},
  };
};

/**
 * Enqueues a normalized SIEM event onto the dedicated low-priority BullMQ SIEM queue
 * completely asynchronously so SIEM endpoint outages never add latency to signing routes.
 */
export const dispatchSiemAuditEventNonBlocking = (
  event: SiemAuditEventPayload,
  targetScope?: 'ORGANISATION' | 'INSTANCE',
): void => {
  void jobs
    .triggerJob({
      name: 'internal.deliver-siem-event',
      payload: {
        event,
        ...(targetScope ? { targetScope } : {}),
      },
    })
    .catch((err) => {
      console.error('[SIEM]: Non-blocking SIEM dispatch enqueue failed', err);
    });
};

let isSiemBridgeRegistered = false;

const hasEnabledSiemSubscriber = async (organisationId: string | null): Promise<boolean> => {
  const count = await prisma.webhook.count({
    where: {
      enabled: true,
      version: WEBHOOK_VERSION.V2,
      events: {
        has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
      },
      OR: [
        ...(organisationId
          ? [
              {
                scope: WebhookScope.ORGANISATION,
                organisationId,
              },
            ]
          : []),
        {
          scope: WebhookScope.INSTANCE,
        },
      ],
    },
  });

  return count > 0;
};

/**
 * Registers an idempotent non-blocking bridge that streams every committed
 * `DocumentAuditLog` and `UserSecurityAuditLog` row onto the dedicated SIEM queue.
 */
export const registerSiemAuditLogBridge = (): void => {
  if (isSiemBridgeRegistered) {
    return;
  }

  isSiemBridgeRegistered = true;

  registerAuditLogWriteListener((writeEvent) => {
    void (async () => {
      if (writeEvent.source === 'DOCUMENT_AUDIT_LOG') {
        for (const row of writeEvent.rows) {
          const eventType = row.type as TDocumentAuditLogType | undefined;

          if (!eventType || !(eventType in DOCUMENT_AUDIT_LOG_SIEM_CATEGORY_MAP)) {
            continue;
          }

          const envelopeId = typeof row.envelopeId === 'string' ? row.envelopeId : null;
          let organisationId: string | null = null;
          let teamId: number | null = null;

          if (envelopeId) {
            const envelope = await prisma.envelope.findUnique({
              where: {
                id: envelopeId,
              },
              select: {
                teamId: true,
                team: {
                  select: {
                    organisationId: true,
                  },
                },
              },
            });

            if (envelope) {
              teamId = envelope.teamId;
              organisationId = envelope.team.organisationId;
            }
          }

          if (!(await hasEnabledSiemSubscriber(organisationId))) {
            continue;
          }

          const rowId = typeof row.id === 'string' ? row.id : undefined;
          const userId = typeof row.userId === 'number' ? row.userId : null;
          const email = typeof row.email === 'string' ? row.email : null;
          const actorType: 'USER' | 'RECIPIENT' | 'SYSTEM' = userId !== null ? 'USER' : email ? 'RECIPIENT' : 'SYSTEM';
          const actorIdentifier =
            userId !== null ? `user:${userId}` : email ? `email:${email.trim().toLowerCase()}` : null;

          const event = buildDocumentSiemAuditEvent({
            eventId: rowId ? `dal_${rowId}` : undefined,
            organisationId,
            teamId,
            envelopeId,
            eventType,
            actorType,
            actorIdentifier,
            occurredAt: row.createdAt instanceof Date ? row.createdAt : new Date(),
            rawMetadata: typeof row.data === 'object' && row.data !== null ? (row.data as Record<string, unknown>) : {},
          });

          dispatchSiemAuditEventNonBlocking(event);
        }

        return;
      }

      if (writeEvent.source === 'USER_SECURITY_AUDIT_LOG') {
        for (const row of writeEvent.rows) {
          const eventType = row.type as UserSecurityAuditLogType | undefined;
          const userId = typeof row.userId === 'number' ? row.userId : null;

          if (!eventType || !(eventType in USER_SECURITY_AUDIT_LOG_SIEM_CATEGORY_MAP) || userId === null) {
            continue;
          }

          const memberships = await prisma.organisationMember.findMany({
            where: {
              userId,
            },
            select: {
              organisationId: true,
            },
          });

          const orgIds = Array.from(new Set(memberships.map((m) => m.organisationId)));

          const matchingWebhooks = await prisma.webhook.findMany({
            where: {
              enabled: true,
              version: WEBHOOK_VERSION.V2,
              events: {
                has: WEBHOOK_V2_EVENT_TYPE.SIEM_AUDIT_EVENT,
              },
              OR: [
                ...(orgIds.length > 0
                  ? [
                      {
                        scope: WebhookScope.ORGANISATION,
                        organisationId: {
                          in: orgIds,
                        },
                      },
                    ]
                  : []),
                {
                  scope: WebhookScope.INSTANCE,
                },
              ],
            },
            select: {
              scope: true,
              organisationId: true,
            },
          });

          if (matchingWebhooks.length === 0) {
            continue;
          }

          const rowId = typeof row.id === 'number' ? row.id : undefined;
          const occurredAt = row.createdAt instanceof Date ? row.createdAt : new Date();

          const subscribedOrgIds = Array.from(
            new Set(
              matchingWebhooks
                .filter((wh) => wh.scope === WebhookScope.ORGANISATION && wh.organisationId !== null)
                .map((wh) => wh.organisationId as string),
            ),
          );

          for (const orgId of subscribedOrgIds) {
            const orgEvent = buildUserSecuritySiemAuditEvent({
              eventId: rowId !== undefined ? `usal_${rowId}_${orgId}` : undefined,
              organisationId: orgId,
              eventType,
              userId,
              occurredAt,
            });

            dispatchSiemAuditEventNonBlocking(orgEvent, 'ORGANISATION');
          }

          const hasInstanceSubscriber = matchingWebhooks.some((wh) => wh.scope === WebhookScope.INSTANCE);

          if (hasInstanceSubscriber) {
            const instanceEvent = buildUserSecuritySiemAuditEvent({
              eventId: rowId !== undefined ? `usal_${rowId}` : undefined,
              organisationId: null,
              eventType,
              userId,
              occurredAt,
            });

            dispatchSiemAuditEventNonBlocking(instanceEvent, 'INSTANCE');
          }
        }
      }
    })().catch((err) => {
      console.error('[SIEM]: Audit log bridge processing error', err);
    });
  });
};
