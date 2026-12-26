import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { reloadSigner, signPdfWithMetadata } from '@documenso/signing';
import { PDF } from '@libpdf/core';
import { expect, test } from '@playwright/test';

const runPdfsig = (pdfPath: string): { exitCode: number; output: string } => {
  try {
    const stdout = execFileSync('pdfsig', ['-nocert', pdfPath], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { exitCode: 0, output: stdout };
  } catch (error) {
    const err = error as { status?: number; stdout?: string; stderr?: string };
    return {
      exitCode: err.status ?? 1,
      output: `${err.stdout ?? ''}${err.stderr ?? ''}`,
    };
  }
};

test.describe('Drill 6 — PAdES-B-LTA Cryptographic Tamper Detection (F002/F003)', () => {
  test('signed PDF verifies via pdfsig and fails immediately after a 1-byte body mutation', async () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'drill-6-pades-'));
    const keyPath = path.join(tmpDir, 'key.pem');
    const certPath = path.join(tmpDir, 'cert.pem');
    const p12Path = path.join(tmpDir, 'cert.p12');
    const signedPath = path.join(tmpDir, 'signed.pdf');
    const tamperedPath = path.join(tmpDir, 'tampered.pdf');

    const prevEnv = {
      NODE_ENV: process.env.NODE_ENV,
      NEXT_PRIVATE_SIGNING_TRANSPORT: process.env.NEXT_PRIVATE_SIGNING_TRANSPORT,
      NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS: process.env.NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS,
      NEXT_PRIVATE_SIGNING_PASSPHRASE: process.env.NEXT_PRIVATE_SIGNING_PASSPHRASE,
      NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY: process.env.NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY,
      NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA: process.env.NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA,
    };

    try {
      execFileSync(
        'openssl',
        [
          'req',
          '-x509',
          '-newkey',
          'rsa:2048',
          '-keyout',
          keyPath,
          '-out',
          certPath,
          '-days',
          '365',
          '-nodes',
          '-subj',
          '/CN=Oppulence Drill 6 PAdES/O=Oppulence Engineering',
        ],
        { stdio: 'ignore' },
      );

      execFileSync(
        'openssl',
        ['pkcs12', '-export', '-out', p12Path, '-inkey', keyPath, '-in', certPath, '-passout', 'pass:drill6-secret'],
        { stdio: 'ignore' },
      );

      process.env.NEXT_PRIVATE_SIGNING_TRANSPORT = 'local';
      process.env.NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS = fs.readFileSync(p12Path).toString('base64');
      process.env.NEXT_PRIVATE_SIGNING_PASSPHRASE = 'drill6-secret';
      process.env.NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY = '';
      process.env.NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA = 'true';
      reloadSigner();

      const pdf = PDF.create();
      pdf.addPage({ size: 'a4' });

      const signed = await signPdfWithMetadata({ pdf });
      fs.writeFileSync(signedPath, signed.bytes);

      const validCheck = runPdfsig(signedPath);
      expect(validCheck.output).toMatch(/Signature is Valid\./i);

      const tampered = Uint8Array.from(signed.bytes);
      const bodyStart = Buffer.from(tampered).indexOf('obj');
      const flipOffset = bodyStart > 0 ? bodyStart + 4 : 20;
      tampered[flipOffset] = tampered[flipOffset] ^ 0x01;
      fs.writeFileSync(tamperedPath, tampered);

      const tamperedCheck = runPdfsig(tamperedPath);
      expect(tamperedCheck.output).not.toMatch(/Signature is Valid\./i);
      expect(tamperedCheck.output).toMatch(/Digest Mismatch|Signature is Invalid|Invalid/i);
    } finally {
      for (const [key, value] of Object.entries(prevEnv)) {
        if (value === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = value;
        }
      }
      reloadSigner();
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
