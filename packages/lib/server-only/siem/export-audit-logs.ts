import { createHash } from 'node:crypto';
import type { UserSecurityAuditLogType } from '@prisma/client';

import type { TDocumentAuditLog } from '../../types/document-audit-logs';
import {
  DISALLOWED_AUDIT_LOG_KEYS,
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

export const hashActorIdentifier = (actor: string | number | null | undefined): string | null => {
  if (actor === null || actor === undefined || actor === '') {
    return null;
  }

  return createHash('sha256').update(String(actor).trim().toLowerCase(), 'utf8').digest('hex').slice(0, 32);
};

const deepRedactUnknown = (value: unknown, depth = 0): unknown => {
  if (depth > 8 || value === null || value === undefined) {
    return value;
  }

  if (typeof value === 'string') {
    return sanitizeAuditString(value);
  }

  if (Array.isArray(value)) {
    return value.map((item) => deepRedactUnknown(item, depth + 1));
  }

  if (typeof value !== 'object' || value instanceof Date) {
    return value;
  }

  const out: Record<string, unknown> = {};

  for (const [key, entry] of Object.entries(value as Record<string, unknown>)) {
    if (DISALLOWED_AUDIT_LOG_KEYS.has(key.toLowerCase())) {
      out[key] = '[redacted]';
      continue;
    }

    out[key] = deepRedactUnknown(entry, depth + 1);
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
    deepRedactUnknown(row.data ?? {}) as Record<string, unknown>,
  );

  return {
    schemaVersion: '1.0',
    source: 'DOCUMENT_AUDIT_LOG',
    eventId: row.id,
    occurredAt: row.createdAt.toISOString(),
    organisationId: row.organisationId,
    teamId: row.teamId,
    envelopeId: row.envelopeId,
    eventType: row.type,
    actorIdHash: hashActorIdentifier(row.email || row.userId),
    ipAddress: row.ipAddress ? sanitizeAuditString(row.ipAddress) : null,
    userAgent: sanitizeUserAgent(row.userAgent),
    metadata: typeof sanitized === 'object' && sanitized !== null ? (sanitized as Record<string, unknown>) : {},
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
    actorIdHash: hashActorIdentifier(row.userId),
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
