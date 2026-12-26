import { prisma } from '@documenso/prisma';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { DOCUMENT_AUDIT_LOG_TYPE } from '../../types/document-audit-logs';
import {
  evaluateAccessPolicy,
  extractTrustedClientNetworkContext,
  isValidCidr,
  type TAccessPolicy,
  ZAccessPolicySchema,
} from '../../utils/access-policy';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import { env } from '../../utils/env';

const parsePolicyFailClosed = (raw: unknown, scope: 'ORGANISATION' | 'ENVELOPE'): TAccessPolicy | null => {
  if (raw === null || raw === undefined) {
    return null;
  }

  const parsed = ZAccessPolicySchema.safeParse(raw);

  if (!parsed.success) {
    console.error(`[ACCESS-POLICY]: Malformed ${scope} accessPolicyJson; failing closed`, parsed.error.issues);
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Access denied due to invalid network/geographic access policy configuration',
      statusCode: 403,
    });
  }

  return parsed.data;
};

const getTrustedProxyConfig = () => {
  const rawCidrs = env('NEXT_PRIVATE_TRUSTED_PROXY_CIDRS') ?? '';
  const trustedProxyCidrs = rawCidrs
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => {
      if (!entry) {
        return false;
      }

      if (!isValidCidr(entry)) {
        console.warn(`[ACCESS-POLICY]: Ignoring invalid CIDR in NEXT_PRIVATE_TRUSTED_PROXY_CIDRS: ${entry}`);
        return false;
      }

      return true;
    });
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
  const parsedOrgPolicy = parsePolicyFailClosed(orgAccessPolicy, 'ORGANISATION');
  const parsedEnvelopePolicy = parsePolicyFailClosed(envelopeAccessPolicy, 'ENVELOPE');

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
      try {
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
      } catch (auditErr) {
        console.error(`[ACCESS-POLICY]: Failed to persist block audit event for envelope ${envelopeId}`, auditErr);
      }

      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Access denied by organisation or document network/geographic access policy',
        statusCode: 403,
      });
    }
  }
};
