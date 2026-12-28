import { prisma } from '@documenso/prisma';
import type { Prisma } from '@prisma/client';

import { WEBHOOK_VERSION } from '../../types/webhook-v2';
import { env } from '../../utils/env';
import { executeWebhookCall } from '../webhooks/execute-webhook-call';
import { getCertificateStatus, type SigningCertificateStatus } from './cert-status';

export const CERT_EXPIRY_ALERT_THRESHOLDS = [60, 30, 14] as const;
export type CertExpiryThreshold = (typeof CERT_EXPIRY_ALERT_THRESHOLDS)[number];

const CERT_ALERT_SITE_SETTING_ID = 'signing-cert-expiry-alerts';

export type CertExpiryAlertDedupeStore = {
  hasSent: (dedupeKey: string) => Promise<boolean>;
  markSent: (dedupeKey: string, sentAtIso: string) => Promise<void>;
};

export type CertExpiryAlertPayload = {
  event: 'signing_cert.expiry_threshold';
  thresholdDays: CertExpiryThreshold;
  provider: string;
  slot: string;
  status: string;
  subject: string | null;
  thumbprintSha256: string;
  notAfter: string | null;
  daysToExpiry: number;
  checkedAt: string;
};

/**
 * Resolves the tightest alert threshold crossed (`<= 14`, `<= 30`, or `<= 60` days).
 */
export const resolveCrossedCertExpiryThreshold = (daysToExpiry: number | null): CertExpiryThreshold | null => {
  if (daysToExpiry === null) {
    return null;
  }

  if (daysToExpiry <= 14) {
    return 14;
  }

  if (daysToExpiry <= 30) {
    return 30;
  }

  if (daysToExpiry <= 60) {
    return 60;
  }

  return null;
};

export const buildCertAlertDedupeKey = (thumbprintSha256: string, threshold: CertExpiryThreshold): string => {
  return `${thumbprintSha256}:${threshold}`;
};

const createPrismaDedupeStore = (): CertExpiryAlertDedupeStore => {
  const loadMap = async (): Promise<Record<string, string>> => {
    const setting = await prisma.siteSettings.findUnique({
      where: {
        id: CERT_ALERT_SITE_SETTING_ID,
      },
    });

    const data = setting?.data as { sent?: Record<string, string> } | null;
    return data?.sent ?? {};
  };

  return {
    async hasSent(dedupeKey: string) {
      const sent = await loadMap();
      return Boolean(sent[dedupeKey]);
    },
    async markSent(dedupeKey: string, sentAtIso: string) {
      const sent = await loadMap();
      const updated: Record<string, string> = {
        ...sent,
        [dedupeKey]: sentAtIso,
      };

      const payload: Prisma.InputJsonValue = {
        sent: updated,
      };

      await prisma.siteSettings.upsert({
        where: {
          id: CERT_ALERT_SITE_SETTING_ID,
        },
        create: {
          id: CERT_ALERT_SITE_SETTING_ID,
          enabled: true,
          data: payload,
        },
        update: {
          data: payload,
        },
      });
    },
  };
};

export type CheckCertExpiryAlertsOptions = {
  now?: Date;
  webhookUrl?: string;
  webhookSecret?: string | null;
  getStatus?: (options: { now: Date }) => Promise<SigningCertificateStatus>;
  dedupeStore?: CertExpiryAlertDedupeStore;
  dispatchWebhook?: (options: {
    url: string;
    secret: string | null;
    payload: CertExpiryAlertPayload;
    eventId: string;
  }) => Promise<{ success: boolean }>;
};

export type CheckCertExpiryAlertsResult = {
  alerted: boolean;
  thresholdDays: CertExpiryThreshold | null;
  dedupeKey: string | null;
  status: SigningCertificateStatus;
};

/**
 * Checks signing certificate remaining validity and fires a signed operational
 * webhook once per `(thumbprint, threshold)` at <=60, <=30, and <=14 days.
 */
export const checkAndDispatchCertExpiryAlerts = async ({
  now = new Date(),
  webhookUrl = env('NEXT_PRIVATE_CERT_EXPIRY_ALERT_WEBHOOK_URL'),
  webhookSecret = env('NEXT_PRIVATE_CERT_EXPIRY_ALERT_WEBHOOK_SECRET') ?? null,
  getStatus = ({ now: checkNow }) => getCertificateStatus({ slot: 'active', now: checkNow }),
  dedupeStore = createPrismaDedupeStore(),
  dispatchWebhook = async ({ url, secret, payload, eventId }) => {
    const version = secret?.startsWith('whsec_') ? WEBHOOK_VERSION.V2 : WEBHOOK_VERSION.V1;
    const result = await executeWebhookCall({
      team: 'alerts',
      url,
      body: payload,
      secret,
      version,
      eventId,
    });
    return { success: result.success };
  },
}: CheckCertExpiryAlertsOptions = {}): Promise<CheckCertExpiryAlertsResult> => {
  const status = await getStatus({ now });
  const threshold = resolveCrossedCertExpiryThreshold(status.daysToExpiry);

  if (threshold === null || !status.thumbprintSha256 || status.daysToExpiry === null) {
    return {
      alerted: false,
      thresholdDays: threshold,
      dedupeKey: null,
      status,
    };
  }

  const dedupeKey = buildCertAlertDedupeKey(status.thumbprintSha256, threshold);

  if (await dedupeStore.hasSent(dedupeKey)) {
    return {
      alerted: false,
      thresholdDays: threshold,
      dedupeKey,
      status,
    };
  }

  if (!webhookUrl) {
    return {
      alerted: false,
      thresholdDays: threshold,
      dedupeKey,
      status,
    };
  }

  const payload: CertExpiryAlertPayload = {
    event: 'signing_cert.expiry_threshold',
    thresholdDays: threshold,
    provider: status.provider,
    slot: status.slot,
    status: status.status,
    subject: status.subject,
    thumbprintSha256: status.thumbprintSha256,
    notAfter: status.notAfter,
    daysToExpiry: status.daysToExpiry,
    checkedAt: now.toISOString(),
  };

  const eventId = `cert_expiry_${status.thumbprintSha256.slice(0, 16)}_${threshold}d`;
  const delivery = await dispatchWebhook({
    url: webhookUrl,
    secret: webhookSecret,
    payload,
    eventId,
  });

  if (delivery.success) {
    await dedupeStore.markSent(dedupeKey, now.toISOString());
  }

  return {
    alerted: delivery.success,
    thresholdDays: threshold,
    dedupeKey,
    status,
  };
};
