import { execFile } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { signPdfWithMetadata } from '@documenso/signing';
import type { SigningKeySlot } from '@documenso/signing/transports/google-cloud';
import { PDF } from '@libpdf/core';

import { NEXT_PRIVATE_SIGNING_TRANSPORT } from '../../constants/app';
import { AppError, AppErrorCode } from '../../errors/app-error';

const execFileAsync = promisify(execFile);
const PDFSIG_TIMEOUT_MS = 15_000;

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
 * the resulting signature with `pdfsig` asynchronously when installed.
 */
export const dryRunSigningCertificate = async ({
  slot = 'staged',
}: {
  slot?: SigningKeySlot;
} = {}): Promise<DryRunSigningCertResult> => {
  if (slot === 'staged' && NEXT_PRIVATE_SIGNING_TRANSPORT() !== 'gcloud-hsm') {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Staged signing dry-run requires NEXT_PRIVATE_SIGNING_TRANSPORT=gcloud-hsm',
      statusCode: 400,
    });
  }

  const pdf = PDF.create();
  pdf.addPage({ size: 'a4' });

  const signed = await signPdfWithMetadata({
    pdf,
    slot,
    forceReload: true,
  });

  let pdfsigChecked = false;
  let pdfsigOutput: string | null = null;
  let verified = false;

  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'signing-cert-dry-run-'));
  const pdfPath = path.join(tmpDir, 'synthetic-signed.pdf');

  try {
    await fs.writeFile(pdfPath, signed.bytes);

    try {
      const { stdout } = await execFileAsync('pdfsig', ['-nocert', pdfPath], {
        encoding: 'utf8',
        timeout: PDFSIG_TIMEOUT_MS,
      });
      pdfsigChecked = true;
      pdfsigOutput = stdout.trim();
      const validationLines = stdout.split(/\r?\n/).filter((line) => /-\s*Signature Validation:/i.test(line));
      verified = validationLines.length > 0 && validationLines.every((line) => /Signature is Valid\./i.test(line));
    } catch (error) {
      const err = error as NodeJS.ErrnoException & { stdout?: string; stderr?: string };
      verified = false;
      if (err.code === 'ENOENT') {
        pdfsigChecked = false;
        pdfsigOutput = 'pdfsig binary is not installed; signature verification could not be completed';
      } else {
        pdfsigChecked = true;
        pdfsigOutput = `${err.stdout ?? ''}${err.stderr ?? ''}`.trim();
      }
    }
  } finally {
    await fs.rm(tmpDir, { recursive: true, force: true });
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
