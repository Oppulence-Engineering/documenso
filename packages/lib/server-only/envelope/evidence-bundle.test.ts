import { createHash } from 'node:crypto';
import { inflateRawSync, crc32 as zlibCrc32 } from 'node:zlib';
import { describe, expect, it } from 'vitest';

import {
  buildDeterministicZip,
  buildEvidenceBundleZip,
  computeCrc32,
  normalizeDeterministicPdfTrailerId,
} from './evidence-bundle';

const parseZipAndVerifyCentralDirectory = (zip: Buffer): Map<string, Buffer> => {
  const entries = new Map<string, Buffer>();
  const localOffsets = new Map<string, number>();
  let offset = 0;

  while (offset + 30 <= zip.length && zip.readUInt32LE(offset) === 0x04034b50) {
    const crc = zip.readUInt32LE(offset + 14);
    const compressedSize = zip.readUInt32LE(offset + 18);
    const uncompressedSize = zip.readUInt32LE(offset + 22);
    const nameLen = zip.readUInt16LE(offset + 26);
    const extraLen = zip.readUInt16LE(offset + 28);
    const nameStart = offset + 30;
    const name = zip.subarray(nameStart, nameStart + nameLen).toString('utf8');
    const dataStart = nameStart + nameLen + extraLen;
    const compressed = zip.subarray(dataStart, dataStart + compressedSize);
    const raw = inflateRawSync(compressed);

    expect(raw.byteLength).toBe(uncompressedSize);
    expect(zlibCrc32(raw) >>> 0).toBe(crc);

    localOffsets.set(name, offset);
    entries.set(name, raw);

    offset = dataStart + compressedSize;
  }

  const centralDirStart = offset;
  let cdCount = 0;

  while (offset + 46 <= zip.length && zip.readUInt32LE(offset) === 0x02014b50) {
    const nameLen = zip.readUInt16LE(offset + 28);
    const extraLen = zip.readUInt16LE(offset + 30);
    const commentLen = zip.readUInt16LE(offset + 32);
    const localHeaderOffset = zip.readUInt32LE(offset + 42);
    const name = zip.subarray(offset + 46, offset + 46 + nameLen).toString('utf8');

    expect(localOffsets.get(name)).toBe(localHeaderOffset);
    cdCount += 1;
    offset += 46 + nameLen + extraLen + commentLen;
  }

  const centralDirSize = offset - centralDirStart;
  expect(zip.readUInt32LE(offset)).toBe(0x06054b50);
  expect(zip.readUInt16LE(offset + 8)).toBe(cdCount);
  expect(zip.readUInt16LE(offset + 10)).toBe(cdCount);
  expect(zip.readUInt32LE(offset + 12)).toBe(centralDirSize);
  expect(zip.readUInt32LE(offset + 16)).toBe(centralDirStart);
  expect(cdCount).toBe(entries.size);

  return entries;
};

describe('evidence-bundle deterministic PKZIP exporter', () => {
  it('matches IEEE 802.3 CRC32 vector and builds a valid byte-deterministic ZIP with manifest verification and PII redaction', () => {
    expect(computeCrc32(Buffer.from('123456789', 'ascii'))).toBe(0xcbf43926);

    const largePdfBytes = Buffer.concat([Buffer.from('%PDF-1.7 '), Buffer.alloc(80_000, 0x41)]);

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
      documents: [{ title: 'MSA.pdf', bytes: largePdfBytes }],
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

    const extracted = parseZipAndVerifyCentralDirectory(first.zipBuffer);
    const manifestBuf = extracted.get('manifest.sha256');
    const auditBuf = extracted.get('04-audit-chain-verification.json');

    expect(manifestBuf).toBeDefined();
    expect(auditBuf).toBeDefined();

    if (manifestBuf) {
      const manifestLines = manifestBuf.toString('utf8').trim().split('\n');
      expect(manifestLines).toHaveLength(5);

      for (const line of manifestLines) {
        const [expectedHash, entryPath] = line.split('  ');
        const entryData = extracted.get(entryPath);
        expect(entryData).toBeDefined();
        if (entryData) {
          expect(createHash('sha256').update(entryData).digest('hex')).toBe(expectedHash);
        }
      }
    }

    if (auditBuf) {
      const auditJson = JSON.parse(auditBuf.toString('utf8'));
      expect(auditJson.events[0].actorEmail).toBe('[REDACTED]');
      expect(auditJson.events[0].actorName).toBe('[REDACTED]');
      expect(auditJson.events[0].ipAddress).toBe('[REDACTED]');
    }

    const unredacted = buildEvidenceBundleZip({ ...input, redactPii: false });
    const unredactedAuditBuf = parseZipAndVerifyCentralDirectory(unredacted.zipBuffer).get(
      '04-audit-chain-verification.json',
    );
    expect(unredactedAuditBuf).toBeDefined();
    if (unredactedAuditBuf) {
      const unredactedJson = JSON.parse(unredactedAuditBuf.toString('utf8'));
      expect(unredactedJson.events[0].actorEmail).toBe('signer@acme.test');
      expect(unredactedJson.events[0].actorName).toBe('Jane Signer');
      expect(unredactedJson.events[0].ipAddress).toBe('203.0.113.10');
    }
  });

  it('rejects path-traversal, drive-letter, control-character, and duplicate paths in buildDeterministicZip', () => {
    const unsafePaths = [
      '../escape.txt',
      '..\\escape.txt',
      '/etc/passwd',
      'C:\\Windows\\evil.txt',
      'C:evil.txt',
      'a\0b.txt',
      'a\nb.txt',
      'a/./b.txt',
    ];

    for (const badPath of unsafePaths) {
      expect(() => buildDeterministicZip([{ path: badPath, data: Buffer.from('nope') }])).toThrow(
        /Unsafe ZIP entry path/i,
      );
    }

    expect(() =>
      buildDeterministicZip([
        { path: 'dir/file.txt', data: Buffer.from('one') },
        { path: 'dir\\file.txt', data: Buffer.from('two') },
      ]),
    ).toThrow(/Duplicate ZIP entry path/i);
  });

  it('normalizes random PDF trailer /ID hex strings deterministically without altering byte length', () => {
    const pdfA = Buffer.from(
      '%PDF-1.7\n1 0 obj <<>> endobj\ntrailer << /Size 2 /ID [<0123456789ABCDEF0123456789ABCDEF> <FEDCBA9876543210FEDCBA9876543210>] >>\n%%EOF\n',
      'latin1',
    );
    const pdfB = Buffer.from(
      '%PDF-1.7\n1 0 obj <<>> endobj\ntrailer << /Size 2 /ID [<AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA> <BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB>] >>\n%%EOF\n',
      'latin1',
    );

    const normA = normalizeDeterministicPdfTrailerId(pdfA, 'env_123:2026-01-01');
    const normB = normalizeDeterministicPdfTrailerId(pdfB, 'env_123:2026-01-01');

    expect(normA.byteLength).toBe(pdfA.byteLength);
    expect(normB.byteLength).toBe(pdfB.byteLength);
    expect(normA.equals(normB)).toBe(true);
    expect(normA.equals(pdfA)).toBe(false);

    // Must never touch body objects/streams when the final trailer omits /ID.
    const pdfWithoutTrailerId = Buffer.from(
      '%PDF-1.7\n1 0 obj << /IDTree 2 0 R >> stream\nBT [<001F> -10 <002A>] TJ ET\nendstream endobj\ntrailer << /Size 2 /Root 1 0 R >>\nstartxref\n100\n%%EOF\n',
      'latin1',
    );
    const untouched = normalizeDeterministicPdfTrailerId(pdfWithoutTrailerId, 'env_123:2026-01-01');
    expect(untouched.equals(pdfWithoutTrailerId)).toBe(true);
  });
});
