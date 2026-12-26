import { prisma } from '@documenso/prisma';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import {
  evaluateAccessPolicy,
  extractTrustedClientNetworkContext,
  type TAccessPolicy,
  ZAccessPolicySchema,
} from '../../utils/access-policy';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { env } from '../../utils/env';

const parsePolicySafe = (raw: unknown): TAccessPolicy | null => {
  if (!raw || typeof raw !== 'object') {
    return null;
  }

  const parsed = ZAccessPolicySchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
};

const getTrustedProxyConfig = () => {
  const rawCidrs = env('NEXT_PRIVATE_TRUSTED_PROXY_CIDRS') ?? '';
  const trustedProxyCidrs = rawCidrs
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);
  const trustProxyHeaders = env('NEXT_PRIVATE_TRUST_PROXY_HEADERS') === 'true';

  return {
    trustedProxyCidrs,
    trustProxyHeaders,
  };
};

export const assertEnvelopeAccessPolicy = async ({
  envelopeId,
  orgAccessPolicy,
  envelopeAccessPolicy,
  getHeader,
  remoteAddress,
  recipient,
}: {
  envelopeId: string;
  orgAccessPolicy: unknown;
  envelopeAccessPolicy: unknown;
  getHeader: (name: string) => string | null | undefined;
  remoteAddress?: string | null;
  recipient?: { id: number; email: string; name: string } | null;
}): Promise<void> => {
  const parsedOrgPolicy = parsePolicySafe(orgAccessPolicy);
  const parsedEnvelopePolicy = parsePolicySafe(envelopeAccessPolicy);

  if (!parsedOrgPolicy && !parsedEnvelopePolicy) {
    return;
  }

  const { trustedProxyCidrs, trustProxyHeaders } = getTrustedProxyConfig();
  const { ipAddress, countryCode } = extractTrustedClientNetworkContext({
    getHeader,
    remoteAddress,
    trustedProxyCidrs,
    trustProxyHeaders,
  });

  const checks: Array<{ scope: 'ORGANISATION' | 'ENVELOPE'; policy: TAccessPolicy | null }> = [
    { scope: 'ORGANISATION', policy: parsedOrgPolicy },
    { scope: 'ENVELOPE', policy: parsedEnvelopePolicy },
  ];

  for (const check of checks) {
    if (!check.policy) {
      continue;
    }

    const result = evaluateAccessPolicy({
      policy: check.policy,
      ipAddress,
      countryCode,
    });

    if (!result.allowed) {
      await prisma.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_ACCESS_POLICY_BLOCKED,
          envelopeId,
          user: recipient
            ? {
                email: recipient.email,
                name: recipient.name,
              }
            : undefined,
          requestMetadata: {
            ipAddress: ipAddress ?? undefined,
          },
          data: {
            scope: check.scope,
            reason: result.reason,
            countryCode,
            recipientId: recipient?.id ?? null,
          },
        }),
      });

      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Access denied by organisation or document network/geographic access policy',
        statusCode: 403,
      });
    }
  }
};
