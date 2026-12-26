import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { signPdfWithMetadata } from '@documenso/signing';
import type { SigningKeySlot } from '@documenso/signing/transports/google-cloud';
import { PDF } from '@libpdf/core';

export type DryRunSigningCertResult = {
  verified: boolean;
  slot: SigningKeySlot;
  certSubject: string | null;
  certThumbprintSha256: string | null;
  tsaUrl: string | null;
  sealedAt: string;
  pdfsigChecked: boolean;
  pdfsigOutput: string | null;
};

/**
 * Signs a synthetic 1-page PDF using the requested key slot (`staged` by default)
 * without touching or disrupting the live `active` signer cache, then verifies
 * the resulting signature with `pdfsig` when installed.
 */
export const dryRunSigningCertificate = async ({
  slot = 'staged',
}: {
  slot?: SigningKeySlot;
} = {}): Promise<DryRunSigningCertResult> => {
  const pdf = PDF.create();
  pdf.addPage({ size: 'a4' });

  const signed = await signPdfWithMetadata({
    pdf,
    slot,
    forceReload: true,
  });

  let pdfsigChecked = false;
  let pdfsigOutput: string | null = null;
  let verified = signed.bytes.byteLength > 0;

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'signing-cert-dry-run-'));
  const pdfPath = path.join(tmpDir, 'synthetic-signed.pdf');

  try {
    fs.writeFileSync(pdfPath, signed.bytes);

    try {
      const stdout = execFileSync('pdfsig', ['-nocert', pdfPath], {
        encoding: 'utf8',
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      pdfsigChecked = true;
      pdfsigOutput = stdout.trim();
      verified = /Signature is Valid\./i.test(stdout);
    } catch (error) {
      const err = error as NodeJS.ErrnoException & { stdout?: string; stderr?: string };
      if (err.code !== 'ENOENT') {
        pdfsigChecked = true;
        pdfsigOutput = `${err.stdout ?? ''}${err.stderr ?? ''}`.trim();
        verified = false;
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }

  return {
    verified,
    slot,
    certSubject: signed.certSubject,
    certThumbprintSha256: signed.certThumbprintSha256,
    tsaUrl: signed.tsaUrl,
    sealedAt: signed.sealedAt,
    pdfsigChecked,
    pdfsigOutput,
  };
};
