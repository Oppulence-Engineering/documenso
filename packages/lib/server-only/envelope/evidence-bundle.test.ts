import { inflateRawSync } from 'node:zlib';
import { describe, expect, it } from 'vitest';

import { buildDeterministicZip, buildEvidenceBundleZip, computeCrc32 } from './evidence-bundle';

const readZipEntries = (zip: Buffer): Map<string, Buffer> => {
  const entries = new Map<string, Buffer>();
  let offset = 0;

  while (offset + 30 <= zip.length && zip.readUInt32LE(offset) === 0x04034b50) {
    const crc = zip.readUInt32LE(offset + 14);
    const compressedSize = zip.readUInt32LE(offset + 18);
    const nameLen = zip.readUInt16LE(offset + 26);
    const extraLen = zip.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const name = zip.subarray(nameStart, nameStart + nameLen).toString('utf8');
    const dataStart = nameStart + nameLen + extraLen;
    const compressed = zip.subarray(dataStart, dataStart + compressedSize);
    const raw = inflateRawSync(compressed);

    expect(computeCrc32(raw)).toBe(crc);
    entries.set(name, raw);

    offset = dataStart + compressedSize;
  }

  return entries;
};

describe('evidence-bundle deterministic PKZIP exporter', () => {
  it('builds a valid byte-deterministic ZIP with Bates index, manifest.sha256, and PII redaction', () => {
    const input = {
      envelope: {
        id: 'envelope_ev_1',
        externalId: 'deal_77',
        title: 'Master Services Agreement',
        status: 'COMPLETED',
        completedAt: new Date('2026-12-26T12:00:00.000Z'),
        legalHold: true,
        legalHoldReason: 'Audit retention',
      },
      documents: [{ title: 'MSA.pdf', bytes: Buffer.from('%PDF-1.7 sealed msa bytes') }],
      completionCertificatePdf: Buffer.from('%PDF-1.7 cert bytes'),
      sealProof: { schemaVersion: '1.0', postSealSha256: 'a'.repeat(64) },
      auditChainVerification: {
        valid: true,
        verifiedCount: 2,
        brokenAtSequence: null,
        chainHeadSha256: 'b'.repeat(64),
      },
      auditLogs: [
        {
          id: 'log_1',
          sequenceNumber: 1,
          type: 'DOCUMENT_COMPLETED',
          createdAt: new Date('2026-12-26T12:00:00.000Z'),
          email: 'signer@acme.test',
          name: 'Jane Signer',
          ipAddress: '203.0.113.10',
          prevEventSha256: null,
          eventSha256: 'b'.repeat(64),
        },
      ],
      batesPrefix: 'OPPU',
      redactPii: true,
    };

    const first = buildEvidenceBundleZip(input);
    const second = buildEvidenceBundleZip(input);

    expect(first.zipSha256).toBe(second.zipSha256);
    expect(first.zipBuffer.subarray(0, 4).toString('hex')).toBe('504b0304');
    expect(first.fileCount).toBe(6);
    expect(first.batesIndex[0]?.batesNumber).toBe('OPPU-000001');

    const extracted = readZipEntries(first.zipBuffer);
    expect(extracted.has('manifest.sha256')).toBe(true);
    expect(extracted.has('05-bates-index.json')).toBe(true);

    const auditJson = JSON.parse(extracted.get('04-audit-chain-verification.json')!.toString('utf8'));
    expect(auditJson.events[0].actorEmail).toBe('[REDACTED]');
    expect(auditJson.events[0].ipAddress).toBe('[REDACTED]');
  });

  it('rejects path-traversal entry paths in buildDeterministicZip', () => {
    expect(() => buildDeterministicZip([{ path: '../escape.txt', data: Buffer.from('nope') }])).toThrow(
      /Unsafe ZIP entry path/i,
    );
  });
});
