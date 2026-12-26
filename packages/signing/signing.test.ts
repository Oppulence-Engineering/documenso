import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PDF } from '@libpdf/core';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { assertProductionTsaConfigured, createFailoverTimestampAuthority } from './helpers/tsa';
import { reloadSigner, signPdfWithMetadata } from './index';

const hasPdfsig = (): boolean => {
  try {
    execFileSync('which', ['pdfsig'], { stdio: 'ignore' });
    return true;
  } catch {
    return false;
  }
};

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

const generateTestP12 = (passphrase: string): string => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'documenso-signing-test-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');
  const p12Path = path.join(tmpDir, 'cert.p12');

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
      '/CN=Oppulence PDF Signing Test/O=Oppulence Engineering',
    ],
    { stdio: 'ignore' },
  );

  execFileSync(
    'openssl',
    ['pkcs12', '-export', '-out', p12Path, '-inkey', keyPath, '-in', certPath, '-passout', `pass:${passphrase}`],
    { stdio: 'ignore' },
  );

  const b64 = fs.readFileSync(p12Path).toString('base64');
  fs.rmSync(tmpDir, { recursive: true, force: true });
  return b64;
};

describe('signing hardening (TSA fail-closed, failover, reload & pdfsig tamper detection)', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
    reloadSigner();
  });

  it('fails closed in production when NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY is missing', () => {
    vi.stubEnv('NODE_ENV', 'production');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY', '');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA', '');

    expect(() => assertProductionTsaConfigured()).toThrow(/NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY/);
  });

  it('fails over automatically from timed-out primary TSA to secondary TSA', async () => {
    const expectedToken = new Uint8Array([0x30, 0x82, 0x01, 0x02]);
    let primaryAttempts = 0;
    let secondaryAttempts = 0;

    const failoverTsa = createFailoverTimestampAuthority({
      timeoutMs: 30,
      maxAttemptsPerAuthority: 1,
      authorities: [
        {
          url: 'https://primary-tsa.invalid',
          client: {
            async timestamp() {
              primaryAttempts += 1;
              return await new Promise<Uint8Array>(() => {
                // Intentionally hangs to trigger timeout failover.
              });
            },
          },
        },
        {
          url: 'https://secondary-tsa.example',
          client: {
            async timestamp() {
              secondaryAttempts += 1;
              return expectedToken;
            },
          },
        },
      ],
    });

    const token = await failoverTsa.timestamp(new Uint8Array([1, 2, 3, 4]), 'SHA-256');
    expect(token).toEqual(expectedToken);
    expect(primaryAttempts).toBe(1);
    expect(secondaryAttempts).toBe(1);
    expect(failoverTsa.getLastUsedUrl()).toBe('https://secondary-tsa.example');
  });

  it('signs a PDF verified cleanly by pdfsig and invalidates immediately on 1-byte body mutation', async () => {
    const passphrase = 'test-signing-passphrase';
    const p12Base64 = generateTestP12(passphrase);

    vi.stubEnv('NODE_ENV', 'test');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_TRANSPORT', 'local');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS', p12Base64);
    vi.stubEnv('NEXT_PRIVATE_SIGNING_PASSPHRASE', passphrase);
    vi.stubEnv('NEXT_PRIVATE_SIGNING_TIMESTAMP_AUTHORITY', '');

    reloadSigner();

    const pdf = PDF.create();
    pdf.addPage({ size: 'a4' });

    const signed = await signPdfWithMetadata({ pdf });

    expect(signed.bytes.byteLength).toBeGreaterThan(1000);
    expect(signed.certThumbprintSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(signed.certSubject).toContain('Oppulence PDF Signing Test');

    if (!hasPdfsig()) {
      if (process.env.CI === 'true') {
        throw new Error('pdfsig binary is required in CI to verify PAdES signature integrity');
      }
      return;
    }

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pdfsig-verify-'));
    const signedPath = path.join(tmpDir, 'signed.pdf');
    const tamperedPath = path.join(tmpDir, 'tampered.pdf');

    try {
      fs.writeFileSync(signedPath, signed.bytes);

      const validCheck = runPdfsig(signedPath);
      expect(validCheck.output).toMatch(/Signature is Valid\./i);

      // Flip 1 byte near the start of the PDF body (inside the signed byte range).
      const tampered = Uint8Array.from(signed.bytes);
      const headerEnd = Buffer.from(tampered).indexOf('obj');
      const flipIndex = headerEnd > 0 ? headerEnd + 4 : 20;
      tampered[flipIndex] = tampered[flipIndex] ^ 0x01;
      fs.writeFileSync(tamperedPath, tampered);

      const tamperedCheck = runPdfsig(tamperedPath);
      expect(tamperedCheck.output).not.toMatch(/Signature is Valid\./i);
      expect(tamperedCheck.output).toMatch(/Digest Mismatch|Signature is Invalid|Invalid/i);
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
