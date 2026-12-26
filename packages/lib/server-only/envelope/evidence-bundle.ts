import { createHash } from 'node:crypto';
import { deflateRawSync } from 'node:zlib';

export type ZipEntryInput = {
  path: string;
  data: Buffer;
};

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);

  for (let i = 0; i < 256; i += 1) {
    let c = i;

    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }

    table[i] = c >>> 0;
  }

  return table;
})();

export const computeCrc32 = (buffer: Buffer): number => {
  let crc = 0xffffffff;

  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }

  return (crc ^ 0xffffffff) >>> 0;
};

const compareUtf8 = (a: string, b: string): number => {
  return Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8'));
};

const hasControlChar = (value: string): boolean => {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 32 || code === 127) {
      return true;
    }
  }

  return false;
};

const sanitizeZipPath = (rawPath: string): string => {
  if (!rawPath || rawPath.startsWith('/') || rawPath.startsWith('\\') || hasControlChar(rawPath)) {
    throw new Error(`Unsafe ZIP entry path: "${rawPath}"`);
  }

  const normalized = rawPath.replace(/\\/g, '/');

  if (/^[A-Za-z]:/.test(normalized) || normalized.split('/').some((seg) => seg === '' || seg === '.' || seg === '..')) {
    throw new Error(`Unsafe ZIP entry path: "${rawPath}"`);
  }

  return normalized;
};

// Exclude PKZIP ZIP64 sentinel values (0xffff / 0xffffffff) so pure ZIP32 archives stay compliant.
const MAX_ZIP32_ENTRIES = 0xfffe;
const MAX_ZIP32_UINT16 = 0xffff;
const MAX_ZIP32_UINT32 = 0xfffffffe;

/**
 * Builds a deterministic standard PKZIP archive (DEFLATE via `node:zlib` with fixed
 * 1980-01-01 DOS timestamp so identical inputs always yield byte-identical ZIPs).
 */
export const buildDeterministicZip = (entries: readonly ZipEntryInput[]): Buffer => {
  if (entries.length > MAX_ZIP32_ENTRIES) {
    throw new Error(`ZIP entry count (${entries.length}) exceeds ZIP32 limit (${MAX_ZIP32_ENTRIES})`);
  }

  const localParts: Buffer[] = [];
  const centralParts: Buffer[] = [];
  let offset = 0;

  const seenPaths = new Set<string>();
  const sortedEntries = [...entries]
    .map((entry) => {
      const safePath = sanitizeZipPath(entry.path);

      if (seenPaths.has(safePath)) {
        throw new Error(`Duplicate ZIP entry path: "${safePath}"`);
      }

      seenPaths.add(safePath);

      return {
        path: safePath,
        data: entry.data,
      };
    })
    .sort((a, b) => compareUtf8(a.path, b.path));

  for (const entry of sortedEntries) {
    const nameBytes = Buffer.from(entry.path, 'utf8');
    const crc = computeCrc32(entry.data);
    const compressed = deflateRawSync(entry.data, { level: 6 });

    if (
      nameBytes.length > MAX_ZIP32_UINT16 ||
      entry.data.length > MAX_ZIP32_UINT32 ||
      compressed.length > MAX_ZIP32_UINT32 ||
      offset > MAX_ZIP32_UINT32
    ) {
      throw new Error(`ZIP entry "${entry.path}" exceeds ZIP32 bounds`);
    }

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); // version needed: 2.0
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    localHeader.writeUInt16LE(8, 8); // compression method: DEFLATE
    localHeader.writeUInt16LE(0, 10); // mod time (00:00:00)
    localHeader.writeUInt16LE(0x0021, 12); // mod date (1980-01-01)
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18);
    localHeader.writeUInt32LE(entry.data.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBytes, compressed);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0x0021, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(entry.data.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBytes);
    offset += localHeader.length + nameBytes.length + compressed.length;
  }

  const centralDirectory = Buffer.concat(centralParts);

  if (centralDirectory.length > MAX_ZIP32_UINT32 || offset > MAX_ZIP32_UINT32) {
    throw new Error('ZIP archive exceeds ZIP32 central directory bounds');
  }

  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(sortedEntries.length, 8);
  eocd.writeUInt16LE(sortedEntries.length, 10);
  eocd.writeUInt32LE(centralDirectory.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralDirectory, eocd]);
};

/**
 * Replaces any random PDF trailer `/ID [<hex> <hex>]` entry in-place with an
 * equal-length deterministic hex ID derived from `seed`, preserving exact xref
 * byte offsets while guaranteeing byte-identical certificates across calls.
 *
 * Strictly anchored inside the final `trailer` dictionary (before `startxref`)
 * so PDF body objects and compressed streams are never modified when a PDF
 * omits `/ID`.
 */
export const normalizeDeterministicPdfTrailerId = (pdfBytes: Buffer, seed: string): Buffer => {
  const out = Buffer.from(pdfBytes);
  const scanStart = Math.max(0, out.length - 4096);
  const tail = out.subarray(scanStart).toString('latin1');
  const trailerIdx = tail.lastIndexOf('trailer');

  if (trailerIdx === -1) {
    return out;
  }

  const startXrefIdx = tail.indexOf('startxref', trailerIdx + 7);
  const trailerSliceEnd = startXrefIdx === -1 ? tail.length : startXrefIdx;
  const trailerSlice = tail.slice(trailerIdx, trailerSliceEnd);

  const idMatch = /\/ID\s*\[([^\]]{0,256})\]/.exec(trailerSlice);

  if (!idMatch) {
    return out;
  }

  const inner = idMatch[1];
  const innerOffsetInTail = trailerIdx + idMatch.index + idMatch[0].indexOf('[') + 1;
  const deterministicHex = createHash('sha256').update(seed, 'utf8').digest('hex').toUpperCase();

  const tokenMatches: Array<{ start: number; length: number }> = [];
  let pos = 0;

  while (pos < inner.length && tokenMatches.length < 2) {
    const lt = inner.indexOf('<', pos);

    if (lt === -1) {
      break;
    }

    const gt = inner.indexOf('>', lt + 1);

    if (gt === -1) {
      break;
    }

    const hexCandidate = inner.slice(lt + 1, gt);

    if (!/^[0-9a-fA-F]{2,64}$/.test(hexCandidate)) {
      return out;
    }

    tokenMatches.push({
      start: innerOffsetInTail + lt + 1,
      length: hexCandidate.length,
    });
    pos = gt + 1;
  }

  if (tokenMatches.length === 0) {
    return out;
  }

  for (const token of tokenMatches) {
    const replacement = deterministicHex
      .repeat(Math.ceil(token.length / deterministicHex.length))
      .slice(0, token.length);
    out.write(replacement, scanStart + token.start, token.length, 'latin1');
  }

  return out;
};

export type EvidenceBundleBatesEntry = {
  batesNumber: string;
  path: string;
  sha256: string;
  byteLength: number;
};

export type BuildEvidenceBundleInput = {
  envelope: {
    id: string;
    externalId: string | null;
    title: string;
    status: string;
    completedAt: Date | null;
    legalHold: boolean;
    legalHoldReason: string | null;
  };
  documents: Array<{
    title: string;
    bytes: Buffer;
  }>;
  completionCertificatePdf?: Buffer | null;
  sealProof: Record<string, unknown> | null;
  auditChainVerification: {
    valid: boolean;
    verifiedCount: number;
    brokenAtSequence: number | null;
    chainHeadSha256: string | null;
  };
  auditLogs: Array<{
    id: string;
    sequenceNumber: number | null;
    type: string;
    createdAt: Date;
    email: string | null;
    name: string | null;
    ipAddress: string | null;
    eventSha256: string | null;
    prevEventSha256: string | null;
  }>;
  batesPrefix?: string;
  redactPii?: boolean;
};

const sanitizeFilenameSegment = (raw: string): string => {
  const cleaned = raw.trim().replace(/[^a-zA-Z0-9._-]+/g, '_');
  let start = 0;
  let end = cleaned.length;

  while (start < end && cleaned.charCodeAt(start) === 95) {
    start += 1;
  }

  while (end > start && cleaned.charCodeAt(end - 1) === 95) {
    end -= 1;
  }

  return cleaned.slice(start, end) || 'document';
};

export const buildEvidenceBundleZip = ({
  envelope,
  documents,
  completionCertificatePdf,
  sealProof,
  auditChainVerification,
  auditLogs,
  batesPrefix = 'DOC',
  redactPii = false,
}: BuildEvidenceBundleInput): {
  zipBuffer: Buffer;
  zipSha256: string;
  manifestSha256: string;
  fileCount: number;
  batesIndex: EvidenceBundleBatesEntry[];
} => {
  const safePrefix = sanitizeFilenameSegment(batesPrefix).toUpperCase().slice(0, 16) || 'DOC';
  const rawEntries: ZipEntryInput[] = [];
  const batesIndex: EvidenceBundleBatesEntry[] = [];
  let batesSeq = 1;

  const addEntry = (entryPath: string, data: Buffer, assignBates: boolean) => {
    const sha256 = createHash('sha256').update(data).digest('hex');
    rawEntries.push({ path: entryPath, data });

    if (assignBates) {
      const batesNumber = `${safePrefix}-${String(batesSeq).padStart(6, '0')}`;
      batesSeq += 1;
      batesIndex.push({
        batesNumber,
        path: entryPath,
        sha256,
        byteLength: data.byteLength,
      });
    }
  };

  documents.forEach((doc, idx) => {
    const batesTag = `${safePrefix}-${String(batesSeq).padStart(6, '0')}`;
    const safeTitle = sanitizeFilenameSegment(doc.title.replace(/\.pdf$/i, ''));
    const entryPath = `01-documents/${String(idx + 1).padStart(2, '0')}-${batesTag}-${safeTitle}.pdf`;
    addEntry(entryPath, doc.bytes, true);
  });

  if (completionCertificatePdf) {
    addEntry('02-completion-certificate.pdf', completionCertificatePdf, true);
  }

  addEntry(
    '03-seal-proof.json',
    Buffer.from(
      JSON.stringify(
        {
          envelopeId: envelope.id,
          externalId: envelope.externalId,
          status: envelope.status,
          completedAt: envelope.completedAt?.toISOString() ?? null,
          legalHold: envelope.legalHold,
          legalHoldReason: envelope.legalHoldReason,
          sealProof,
        },
        null,
        2,
      ),
      'utf8',
    ),
    true,
  );

  addEntry(
    '04-audit-chain-verification.json',
    Buffer.from(
      JSON.stringify(
        {
          envelopeId: envelope.id,
          redactedPii: redactPii,
          verification: auditChainVerification,
          events: auditLogs.map((log) => ({
            id: log.id,
            sequenceNumber: log.sequenceNumber,
            type: log.type,
            createdAt: log.createdAt.toISOString(),
            actorEmail: redactPii ? (log.email ? '[REDACTED]' : null) : log.email,
            actorName: redactPii ? (log.name ? '[REDACTED]' : null) : log.name,
            ipAddress: redactPii ? (log.ipAddress ? '[REDACTED]' : null) : log.ipAddress,
            prevEventSha256: log.prevEventSha256,
            eventSha256: log.eventSha256,
          })),
        },
        null,
        2,
      ),
      'utf8',
    ),
    true,
  );

  addEntry('05-bates-index.json', Buffer.from(JSON.stringify(batesIndex, null, 2), 'utf8'), false);

  const manifestLines = [...rawEntries]
    .sort((a, b) => compareUtf8(a.path, b.path))
    .map((entry) => `${createHash('sha256').update(entry.data).digest('hex')}  ${entry.path}`);

  const manifestBuffer = Buffer.from(`${manifestLines.join('\n')}\n`, 'utf8');
  const manifestSha256 = createHash('sha256').update(manifestBuffer).digest('hex');

  rawEntries.push({
    path: 'manifest.sha256',
    data: manifestBuffer,
  });

  const zipBuffer = buildDeterministicZip(rawEntries);
  const zipSha256 = createHash('sha256').update(zipBuffer).digest('hex');

  return {
    zipBuffer,
    zipSha256,
    manifestSha256,
    fileCount: rawEntries.length,
    batesIndex,
  };
};
