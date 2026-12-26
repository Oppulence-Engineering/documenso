import { createHash, timingSafeEqual } from 'node:crypto';

export const AUDIT_CHAIN_GENESIS_SHA256 = '0'.repeat(64);
export const GDPR_AUDIT_SHRED_SESSION_FLAG = 'documenso.allow_gdpr_audit_shred';

const SHA256_HEX_REGEX = /^[a-f0-9]{64}$/;

const formatPlainDecimalNumber = (num: number): string => {
  if (!Number.isFinite(num)) {
    return 'null';
  }

  if (Object.is(num, -0) || num === 0) {
    return '0';
  }

  const raw = String(num);

  if (!/[eE]/.test(raw)) {
    return raw;
  }

  const negative = raw.startsWith('-');
  const unsigned = negative ? raw.slice(1) : raw;
  const [mantissa, exponentPart] = unsigned.split(/[eE]/);
  const exponent = Number.parseInt(exponentPart, 10);
  const [intPart, fracPart = ''] = mantissa.split('.');
  const digits = `${intPart}${fracPart}`;
  const decimalPos = intPart.length + exponent;

  let expanded: string;

  if (decimalPos <= 0) {
    expanded = `0.${'0'.repeat(-decimalPos)}${digits}`;
  } else if (decimalPos >= digits.length) {
    expanded = `${digits}${'0'.repeat(decimalPos - digits.length)}`;
  } else {
    expanded = `${digits.slice(0, decimalPos)}.${digits.slice(decimalPos)}`;
  }

  expanded = expanded.replace(/(\.\d*?[1-9])0+$/, '$1').replace(/\.0+$/, '');

  return negative ? `-${expanded}` : expanded;
};

/**
 * Produces deterministic canonical JSON with UTF-8 byte-sorted object keys and
 * plain decimal numbers, matching PostgreSQL `documenso_canonical_json(jsonb)`.
 */
export const canonicalizeAuditJson = (value: unknown): string => {
  if (value === null || value === undefined) {
    return 'null';
  }

  if (typeof value === 'boolean') {
    return JSON.stringify(value);
  }

  if (typeof value === 'number') {
    return formatPlainDecimalNumber(value);
  }

  if (typeof value === 'string') {
    return JSON.stringify(value);
  }

  if (value instanceof Date) {
    return JSON.stringify(value.toISOString());
  }

  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeAuditJson(item)).join(',')}]`;
  }

  if (typeof value === 'object') {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, val]) => val !== undefined)
      .sort(([keyA], [keyB]) => Buffer.compare(Buffer.from(keyA, 'utf8'), Buffer.from(keyB, 'utf8')));

    return `{${entries.map(([key, val]) => `${JSON.stringify(key)}:${canonicalizeAuditJson(val)}`).join(',')}}`;
  }

  return 'null';
};

export type AuditLogChainInput = {
  envelopeId: string;
  sequenceNumber: number;
  type: string;
  createdAt: Date | string;
  data: unknown;
  prevEventSha256: string;
};

export const computeAuditLogEventSha256 = ({
  envelopeId,
  sequenceNumber,
  type,
  createdAt,
  data,
  prevEventSha256,
}: AuditLogChainInput): string => {
  const createdAtIso = createdAt instanceof Date ? createdAt.toISOString() : new Date(createdAt).toISOString();
  const canonicalData = canonicalizeAuditJson(data === undefined ? {} : data);
  const payload = `${envelopeId}|${sequenceNumber}|${type}|${createdAtIso}|${canonicalData}|${prevEventSha256}`;

  return createHash('sha256').update(payload, 'utf8').digest('hex');
};

export type ChainedAuditLogEvent = {
  id?: string;
  envelopeId: string | null;
  sequenceNumber: number | null;
  type: string;
  createdAt: Date | string;
  data: unknown;
  prevEventSha256: string | null;
  eventSha256: string | null;
};

export type VerifyAuditLogChainResult = {
  valid: boolean;
  eventCount: number;
  headSha256: string | null;
  brokenAtSequence?: number;
  reason?: string;
};

const safeHexEquals = (a: string, b: string): boolean => {
  if (!SHA256_HEX_REGEX.test(a) || !SHA256_HEX_REGEX.test(b)) {
    return false;
  }

  return timingSafeEqual(Buffer.from(a, 'hex'), Buffer.from(b, 'hex'));
};

/**
 * Verifies a per-envelope sequence of `DocumentAuditLog` rows forms a contiguous,
 * cryptographically intact SHA-256 hash chain starting at sequence 1 with genesis
 * `prevEventSha256 = '0'.repeat(64)`.
 */
export const verifyAuditLogChain = (events: readonly ChainedAuditLogEvent[]): VerifyAuditLogChainResult => {
  if (events.length === 0) {
    return {
      valid: true,
      eventCount: 0,
      headSha256: null,
    };
  }

  let expectedPrevHash = AUDIT_CHAIN_GENESIS_SHA256;
  let lastValidHead: string | null = null;

  for (let index = 0; index < events.length; index += 1) {
    const expectedSequence = index + 1;
    const event = events[index];

    if (!event.envelopeId) {
      return {
        valid: false,
        eventCount: events.length,
        headSha256: lastValidHead,
        brokenAtSequence: expectedSequence,
        reason: 'Missing envelopeId on audit log event',
      };
    }

    if (event.sequenceNumber !== expectedSequence) {
      return {
        valid: false,
        eventCount: events.length,
        headSha256: lastValidHead,
        brokenAtSequence: expectedSequence,
        reason: `Expected sequenceNumber ${expectedSequence}, got ${String(event.sequenceNumber)}`,
      };
    }

    if (!event.prevEventSha256 || !event.eventSha256) {
      return {
        valid: false,
        eventCount: events.length,
        headSha256: lastValidHead,
        brokenAtSequence: expectedSequence,
        reason: 'Missing hash chain digest on audit log event',
      };
    }

    if (!safeHexEquals(event.prevEventSha256, expectedPrevHash)) {
      return {
        valid: false,
        eventCount: events.length,
        headSha256: lastValidHead,
        brokenAtSequence: expectedSequence,
        reason: 'Previous event hash mismatch',
      };
    }

    const expectedHash = computeAuditLogEventSha256({
      envelopeId: event.envelopeId,
      sequenceNumber: event.sequenceNumber,
      type: event.type,
      createdAt: event.createdAt,
      data: event.data,
      prevEventSha256: event.prevEventSha256,
    });

    if (!safeHexEquals(event.eventSha256, expectedHash)) {
      return {
        valid: false,
        eventCount: events.length,
        headSha256: lastValidHead,
        brokenAtSequence: expectedSequence,
        reason: 'Event payload hash mismatch (tampering detected)',
      };
    }

    expectedPrevHash = event.eventSha256;
    lastValidHead = event.eventSha256;
  }

  return {
    valid: true,
    eventCount: events.length,
    headSha256: lastValidHead,
  };
};

/**
 * Pure helper to build a valid chained sequence of audit events for tests and offline tools.
 */
export const buildChainedAuditLogSequence = (
  envelopeId: string,
  entries: ReadonlyArray<{ type: string; createdAt: Date | string; data: unknown }>,
): ChainedAuditLogEvent[] => {
  const result: ChainedAuditLogEvent[] = [];
  let prevEventSha256 = AUDIT_CHAIN_GENESIS_SHA256;

  for (let index = 0; index < entries.length; index += 1) {
    const entry = entries[index];
    const sequenceNumber = index + 1;
    const eventSha256 = computeAuditLogEventSha256({
      envelopeId,
      sequenceNumber,
      type: entry.type,
      createdAt: entry.createdAt,
      data: entry.data,
      prevEventSha256,
    });

    result.push({
      envelopeId,
      sequenceNumber,
      type: entry.type,
      createdAt: entry.createdAt,
      data: entry.data,
      prevEventSha256,
      eventSha256,
    });

    prevEventSha256 = eventSha256;
  }

  return result;
};
