import { FieldType } from '@prisma/client';
import { describe, expect, it } from 'vitest';
import { AUDIT_LOG_REDACTED_PLACEHOLDER } from '../utils/redact-audit-field';
import {
  assertValidEnvelopeMetadata,
  decodeEnvelopeChangesCursor,
  ENVELOPE_METADATA_MAX_BYTES,
  encodeEnvelopeChangesCursor,
  extractStructuredFieldValues,
  ZEnvelopeManifestSha256Schema,
  ZEnvelopeMetadataSchema,
} from './envelope-metadata';

describe('envelope-metadata, structured values & delta sync cursor (F101/F102/F106 / #20)', () => {
  it('accepts metadata <= 16 KB and rejects payloads > 16 KB with 400', () => {
    const valid = ZEnvelopeMetadataSchema.safeParse({
      dealId: 'deal_42',
      nested: { region: 'us-east-1', flags: [true, false] },
    });
    expect(valid.success).toBe(true);

    const oversized = {
      blob: 'x'.repeat(ENVELOPE_METADATA_MAX_BYTES + 10),
    };
    expect(ZEnvelopeMetadataSchema.safeParse(oversized).success).toBe(false);
    expect(() => assertValidEnvelopeMetadata(oversized)).toThrow(/16 KB|exceed/i);
  });

  it('validates 64-character lowercase SHA-256 manifest digests', () => {
    expect(ZEnvelopeManifestSha256Schema.safeParse('a'.repeat(64)).success).toBe(true);
    expect(ZEnvelopeManifestSha256Schema.safeParse('not-a-hash').success).toBe(false);
    expect(ZEnvelopeManifestSha256Schema.safeParse('A'.repeat(64)).success).toBe(false);
  });

  it('encodes and decodes opaque (updatedAt, id) delta sync cursors deterministically', () => {
    const ts = new Date('2026-12-26T10:00:00.000Z');
    const cursor = encodeEnvelopeChangesCursor({ updatedAt: ts, id: 'envelope_002' });

    expect(decodeEnvelopeChangesCursor(cursor)).toEqual({
      updatedAt: '2026-12-26T10:00:00.000Z',
      id: 'envelope_002',
    });

    expect(() => decodeEnvelopeChangesCursor('!!!invalid-cursor!!!')).toThrow(/Invalid changes cursor/);
  });

  it('extracts normalized structured field values and respects PII/signature redaction', () => {
    const signedAt = new Date('2026-12-26T10:15:00.000Z');

    const values = extractStructuredFieldValues([
      {
        secondaryId: 'field_text_1',
        externalId: 'company_name',
        groupId: null,
        type: FieldType.TEXT,
        customText: 'Acme Corp',
        inserted: true,
        fieldMeta: {},
        recipientId: 101,
        recipient: { signedAt },
      },
      {
        secondaryId: 'field_ssn_2',
        externalId: 'tax_id',
        groupId: 'tax_group',
        type: FieldType.TEXT,
        customText: '123-45-6789',
        inserted: true,
        fieldMeta: { redactPii: true },
        recipientId: 101,
        recipient: { signedAt },
      },
      {
        secondaryId: 'field_sig_3',
        externalId: 'primary_sig',
        groupId: null,
        type: FieldType.SIGNATURE,
        customText: '',
        inserted: true,
        fieldMeta: {},
        recipientId: 101,
        signature: {
          created: signedAt,
          typedSignature: null,
          signatureImageAsBase64: 'data:image/png;base64,AAAA',
        },
      },
    ]);

    expect(values[0]).toMatchObject({
      fieldId: 'field_text_1',
      externalId: 'company_name',
      value: 'Acme Corp',
      redacted: false,
      recipientId: 101,
      signedAt: '2026-12-26T10:15:00.000Z',
    });

    expect(values[1]).toMatchObject({
      fieldId: 'field_ssn_2',
      externalId: 'tax_id',
      groupId: 'tax_group',
      value: AUDIT_LOG_REDACTED_PLACEHOLDER,
      redacted: true,
    });
    expect(values[1].valueSha256).toMatch(/^[a-f0-9]{64}$/);

    expect(values[2]).toMatchObject({
      fieldId: 'field_sig_3',
      value: AUDIT_LOG_REDACTED_PLACEHOLDER,
      redacted: true,
    });
    expect(values[2].valueSha256).toMatch(/^[a-f0-9]{64}$/);
  });
});
