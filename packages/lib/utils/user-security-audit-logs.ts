import type { UserSecurityAuditLogType } from '@prisma/client';

import { sanitizeUserAgent } from './sanitize-audit-log-payload';

export type CreateUserSecurityAuditLogDataOptions = {
  userId: number;
  type: UserSecurityAuditLogType;
  ipAddress?: string | null;
  userAgent?: string | null;
};

/**
 * Centralized sanitizer for `UserSecurityAuditLog` rows so every security audit
 * write strips leaked bearer tokens/secrets and enforces bounded userAgent length.
 */
export const createUserSecurityAuditLogData = ({
  userId,
  type,
  ipAddress,
  userAgent,
}: CreateUserSecurityAuditLogDataOptions) => {
  return {
    userId,
    type,
    ipAddress: ipAddress ?? null,
    userAgent: sanitizeUserAgent(userAgent),
  };
};
