import { describe, expect, it } from 'vitest';

import {
  AUDIT_CHAIN_GENESIS_SHA256,
  buildChainedAuditLogSequence,
  canonicalizeAuditJson,
  computeAuditLogEventSha256,
  verifyAuditLogChain,
} from './audit-log-chain';

describe('audit-log-chain (F105 / #38)', () => {
  it('canonicalizes nested JSON objects deterministically regardless of key order', () => {
    const a = canonicalizeAuditJson({ b: 1, a: { z: true, m: [3, { y: 'hi', x: null }] }, skip: undefined });
    const b = canonicalizeAuditJson({ a: { m: [3, { x: null, y: 'hi' }], z: true }, b: 1 });

    expect(a).toBe('{"a":{"m":[3,{"x":null,"y":"hi"}],"z":true},"b":1}');
    expect(a).toBe(b);
  });

  it('matches PostgreSQL trim_scale number formatting, null payloads, and UTF-8 byte-order key sorting', () => {
    expect(canonicalizeAuditJson({ tiny: 1e-7, huge: 1e21, negZero: -0, exact: 12.5 })).toBe(
      '{"exact":12.5,"huge":1000000000000000000000,"negZero":0,"tiny":0.0000001}',
    );
    expect(canonicalizeAuditJson(null)).toBe('null');

    // In UTF-16 code units, U+FF01 (0xFF01) > U+1F600 (surrogate 0xD83D),
    // while in UTF-8 bytes (and PostgreSQL ORDER BY k COLLATE "C"), U+FF01 (EF BC 81) < U+1F600 (F0 9F 98 80).
    const nonBmpKeys = canonicalizeAuditJson({
      '\u{1F600}': 'emoji',
      '\uFF01': 'fullwidth',
    });
    expect(nonBmpKeys).toBe('{"\uFF01":"fullwidth","\u{1F600}":"emoji"}');
  });

  it('verifies empty and contiguous multi-event SHA-256 chains', () => {
    expect(verifyAuditLogChain([])).toEqual({
      valid: true,
      eventCount: 0,
      headSha256: null,
    });

    const events = buildChainedAuditLogSequence(
      'envelope_123',
      Array.from({ length: 20 }, (_, i) => ({
        type: i === 0 ? 'DOCUMENT_CREATED' : 'DOCUMENT_FIELD_INSERTED',
        createdAt: new Date(Date.UTC(2026, 11, 26, 10, 0, i, 123)),
        data: { fieldId: i + 1, recipientEmail: `signer-${i}@example.com` },
      })),
    );

    const verification = verifyAuditLogChain(events);

    expect(verification.valid).toBe(true);
    expect(verification.eventCount).toBe(20);
    expect(verification.headSha256).toBe(events[19].eventSha256);
    expect(events[0].prevEventSha256).toBe(AUDIT_CHAIN_GENESIS_SHA256);
  });

  it('detects payload tampering, deleted rows (sequence gaps), and broken prevEventSha256 links', () => {
    const events = buildChainedAuditLogSequence('envelope_tamper', [
      { type: 'DOCUMENT_CREATED', createdAt: '2026-12-26T10:00:00.000Z', data: { title: 'MSA' } },
      { type: 'DOCUMENT_SENT', createdAt: '2026-12-26T10:01:00.000Z', data: { recipientCount: 2 } },
      { type: 'DOCUMENT_COMPLETED', createdAt: '2026-12-26T10:02:00.000Z', data: { status: 'COMPLETED' } },
    ]);

    // 1. Mutated data payload on sequence 2
    const tamperedData = events.map((event, idx) => (idx === 1 ? { ...event, data: { recipientCount: 99 } } : event));
    const dataCheck = verifyAuditLogChain(tamperedData);
    expect(dataCheck.valid).toBe(false);
    expect(dataCheck.brokenAtSequence).toBe(2);

    // 2. Deleted middle event (sequence gap)
    const missingRow = [events[0], events[2]];
    const gapCheck = verifyAuditLogChain(missingRow);
    expect(gapCheck.valid).toBe(false);
    expect(gapCheck.brokenAtSequence).toBe(2);

    // 3. Recomputed event 2 with forged prev hash breaks chain continuity
    const forgedPrev = 'f'.repeat(64);
    const forgedEvent2 = {
      ...events[1],
      prevEventSha256: forgedPrev,
      eventSha256: computeAuditLogEventSha256({
        envelopeId: 'envelope_tamper',
        sequenceNumber: 2,
        type: events[1].type,
        createdAt: events[1].createdAt,
        data: events[1].data,
        prevEventSha256: forgedPrev,
      }),
    };
    const linkCheck = verifyAuditLogChain([events[0], forgedEvent2, events[2]]);
    expect(linkCheck.valid).toBe(false);
    expect(linkCheck.brokenAtSequence).toBe(2);
  });
});
