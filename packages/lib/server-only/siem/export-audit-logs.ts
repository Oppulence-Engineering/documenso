import { createHmac, hkdfSync } from 'node:crypto';
import type { UserSecurityAuditLogType } from '@prisma/client';

import type { TDocumentAuditLog } from '../../types/document-audit-logs';
import { env } from '../../utils/env';
import {
  sanitizeAuditLogPayload,
  sanitizeAuditString,
  sanitizeUserAgent,
} from '../../utils/sanitize-audit-log-payload';

export type SiemExportRecord = {
  schemaVersion: '1.0';
  source: 'DOCUMENT_AUDIT_LOG' | 'USER_SECURITY_AUDIT_LOG';
  eventId: string;
  occurredAt: string;
  organisationId: string | null;
  teamId: number | null;
  envelopeId: string | null;
  eventType: string;
  actorIdHash: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  metadata: Record<string, unknown>;
};

const SIEM_PII_KEYS = new Set([
  'email',
  'name',
  'recipientemail',
  'recipientname',
  'fieldrecipientemail',
  'directrecipientemail',
  'onbehalfofuseremail',
  'onbehalfofusername',
  'delegatedowneremail',
  'delegatedownername',
  'phone',
  'phonenumber',
  'inviteremail',
  'invitername',
  'senderemail',
  'sendername',
  'previousemail',
  'previousname',
  'newemail',
  'newname',
]);

const SIEM_PII_DIFF_TYPES = new Set(['EMAIL', 'NAME', 'EMAIL_REPLY_TO', 'MESSAGE', 'SUBJECT']);

const deriveActorHmacKey = (): Buffer => {
  const master =
    env('NEXT_PRIVATE_ENCRYPTION_KEY') ||
    env('NEXTAUTH_SECRET') ||
    (process.env.NODE_ENV === 'test' ? 'test-siem-actor-hmac-key-only' : '');

  if (!master) {
    throw new Error('Server encryption secret is required to derive SIEM actor pseudonymization key');
  }

  return Buffer.from(
    hkdfSync(
      'sha256',
      Buffer.from(master, 'utf8'),
      Buffer.from('documenso-siem-actor-hash-v1', 'utf8'),
      Buffer.from('hmac-sha256', 'utf8'),
      32,
    ),
  );
};

/**
 * Pseudonymizes an actor identifier with HKDF-keyed HMAC-SHA256 so SIEM records
 * are linkable across tables without exposing raw email addresses or allowing
 * offline dictionary reversal.
 */
export const hashActorIdentifier = (actor: string | number | null | undefined): string | null => {
  if (actor === null || actor === undefined || actor === '') {
    return null;
  }

  const normalized =
    typeof actor === 'number'
      ? `user:${actor}`
      : String(actor).includes(':')
        ? String(actor).trim().toLowerCase()
        : `email:${String(actor).trim().toLowerCase()}`;

  return createHmac('sha256', deriveActorHmacKey()).update(normalized, 'utf8').digest('hex').slice(0, 32);
};

export const redactSiemPii = (value: unknown, depth = 0): unknown => {
  if (value === null || value === undefined) {
    return value;
  }

  if (depth > 8) {
    return '[redacted]';
  }

  if (typeof value === 'string') {
    return sanitizeAuditString(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => redactSiemPii(item, depth + 1));
  }

  if (typeof value !== 'object' || value instanceof Date) {
    return value;
  }

  const record = value as Record<string, unknown>;
  const isPiiDiffEntry = typeof record.type === 'string' && SIEM_PII_DIFF_TYPES.has(record.type.toUpperCase());

  const out: Record<string, unknown> = {};

  for (const [key, entry] of Object.entries(record)) {
    const collapsed = key.toLowerCase().replace(/[_-]/g, '');

    if (SIEM_PII_KEYS.has(collapsed)) {
      out[key] = '[redacted]';
      continue;
    }

    if (isPiiDiffEntry && (collapsed === 'from' || collapsed === 'to')) {
      out[key] = '[redacted]';
      continue;
    }

    out[key] = redactSiemPii(entry, depth + 1);
  }

  return out;
};

export const normalizeDocumentAuditLogForSiemExport = (row: {
  id: string;
  createdAt: Date;
  type: string;
  envelopeId: string | null;
  organisationId: string | null;
  teamId: number | null;
  userId: number | null;
  email: string | null;
  ipAddress: string | null;
  userAgent: string | null;
  data: unknown;
}): SiemExportRecord => {
  const sanitized = sanitizeAuditLogPayload(
    row.type as TDocumentAuditLog['type'],
    (row.data ?? {}) as Record<string, unknown>,
  );
  const piiRedacted = redactSiemPii(sanitized);

  const actorSource =
    row.userId !== null && row.userId !== undefined
      ? `user:${row.userId}`
      : row.email
        ? `email:${row.email.trim().toLowerCase()}`
        : null;

  return {
    schemaVersion: '1.0',
    source: 'DOCUMENT_AUDIT_LOG',
    eventId: row.id,
    occurredAt: row.createdAt.toISOString(),
    organisationId: row.organisationId,
    teamId: row.teamId,
    envelopeId: row.envelopeId,
    eventType: row.type,
    actorIdHash: hashActorIdentifier(actorSource),
    ipAddress: row.ipAddress ? sanitizeAuditString(row.ipAddress) : null,
    userAgent: sanitizeUserAgent(row.userAgent),
    metadata: typeof piiRedacted === 'object' && piiRedacted !== null ? (piiRedacted as Record<string, unknown>) : {},
  };
};

export const normalizeUserSecurityAuditLogForSiemExport = (row: {
  id: number;
  createdAt: Date;
  type: UserSecurityAuditLogType;
  userId: number;
  organisationId: string | null;
  ipAddress: string | null;
  userAgent: string | null;
}): SiemExportRecord => {
  return {
    schemaVersion: '1.0',
    source: 'USER_SECURITY_AUDIT_LOG',
    eventId: `usal_${row.id}`,
    occurredAt: row.createdAt.toISOString(),
    organisationId: row.organisationId,
    teamId: null,
    envelopeId: null,
    eventType: row.type,
    actorIdHash: hashActorIdentifier(`user:${row.userId}`),
    ipAddress: row.ipAddress ? sanitizeAuditString(row.ipAddress) : null,
    userAgent: sanitizeUserAgent(row.userAgent),
    metadata: {},
  };
};

export const formatSiemExportJsonlLine = (record: SiemExportRecord): string => {
  return `${JSON.stringify(record)}\n`;
};

const CSV_FORMULA_PREFIX_RE = /^[=+\-@\t\r]/;

const escapeCsvCell = (raw: string | number | null | undefined): string => {
  if (raw === null || raw === undefined) {
    return '';
  }

  let value = String(raw);

  // Neutralize CSV formula injection (CWE-1236) in Excel / Sheets.
  if (CSV_FORMULA_PREFIX_RE.test(value)) {
    value = `'${value}`;
  }

  if (/[",\r\n]/.test(value)) {
    return `"${value.replace(/"/g, '""')}"`;
  }

  return value;
};

export const SIEM_EXPORT_CSV_HEADER =
  'schemaVersion,source,eventId,occurredAt,organisationId,teamId,envelopeId,eventType,actorIdHash,ipAddress,userAgent,metadata\n';

export const formatSiemExportCsvRow = (record: SiemExportRecord): string => {
  const cells = [
    record.schemaVersion,
    record.source,
    record.eventId,
    record.occurredAt,
    record.organisationId,
    record.teamId,
    record.envelopeId,
    record.eventType,
    record.actorIdHash,
    record.ipAddress,
    record.userAgent,
    JSON.stringify(record.metadata),
  ];

  return `${cells.map(escapeCsvCell).join(',')}\n`;
};
