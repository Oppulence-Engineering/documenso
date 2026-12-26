import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { evaluateX509CertificateStatus, getCertificateStatus } from './cert-status';

const generateSelfSignedCertPem = (days: number): string => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'cert-status-test-'));
  const keyPath = path.join(tmpDir, 'key.pem');
  const certPath = path.join(tmpDir, 'cert.pem');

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
      String(days),
      '-nodes',
      '-subj',
      '/CN=Oppulence AATL Test/O=Oppulence Engineering',
    ],
    { stdio: 'ignore' },
  );

  const pem = fs.readFileSync(certPath, 'utf8');
  fs.rmSync(tmpDir, { recursive: true, force: true });
  return pem;
};

describe('getCertificateStatus & evaluateX509CertificateStatus', () => {
  afterEach(() => {
    vi.unstubAllEnvs();
  });

  it('inspects gcloud-hsm base64 PEM cert and classifies ok, warning (<60d), critical (<14d), and expired (<=0d)', async () => {
    const pem = generateSelfSignedCertPem(365);
    const pemB64 = Buffer.from(pem, 'utf8').toString('base64');

    vi.stubEnv('NEXT_PRIVATE_SIGNING_TRANSPORT', 'gcloud-hsm');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS', pemB64);

    const healthy = await getCertificateStatus();
    expect(healthy.isAvailable).toBe(true);
    expect(healthy.provider).toBe('gcloud-hsm');
    expect(healthy.status).toBe('ok');
    expect(healthy.subject).toContain('Oppulence AATL Test');
    expect(healthy.thumbprintSha256).toMatch(/^[a-f0-9]{64}$/);
    expect(healthy.daysToExpiry).toBeGreaterThan(300);

    // Simulate clock 320 days in the future (~45 days left -> warning).
    const warning = await getCertificateStatus({
      now: new Date(Date.now() + 320 * 24 * 60 * 60 * 1000),
    });
    expect(warning.isAvailable).toBe(true);
    expect(warning.status).toBe('warning');

    // Simulate clock 355 days in the future (~10 days left -> critical).
    const critical = await getCertificateStatus({
      now: new Date(Date.now() + 355 * 24 * 60 * 60 * 1000),
    });
    expect(critical.isAvailable).toBe(true);
    expect(critical.status).toBe('critical');

    // Simulate clock past expiry (400 days in future -> unavailable, daysToExpiry <= 0).
    const expired = await getCertificateStatus({
      now: new Date(Date.now() + 400 * 24 * 60 * 60 * 1000),
    });
    expect(expired.isAvailable).toBe(false);
    expect(expired.status).toBe('unavailable');
    expect(expired.daysToExpiry).toBeLessThanOrEqual(0);
  });

  it('never hardcodes gcloud-hsm healthy when cert env vars are missing or corrupt', async () => {
    vi.stubEnv('NEXT_PRIVATE_SIGNING_TRANSPORT', 'gcloud-hsm');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS', '');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_FILE_PATH', '');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_CONTENTS', '');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_PATH', '');
    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_SECRET_MANAGER_CERT_PATH', '');

    const missing = await getCertificateStatus();
    expect(missing.isAvailable).toBe(false);
    expect(missing.status).toBe('unavailable');

    vi.stubEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS', Buffer.from('not-a-cert').toString('base64'));
    const corrupt = await getCertificateStatus();
    expect(corrupt.isAvailable).toBe(false);
    expect(corrupt.status).toBe('unavailable');
  });

  it('evaluates DER certificate directly with evaluateX509CertificateStatus', () => {
    const pem = generateSelfSignedCertPem(10);
    const der = Buffer.from(
      pem
        .replace(/-----BEGIN CERTIFICATE-----/g, '')
        .replace(/-----END CERTIFICATE-----/g, '')
        .replace(/\s+/g, ''),
      'base64',
    );

    const status = evaluateX509CertificateStatus({
      certificateDer: der,
      provider: 'gcloud-hsm',
    });

    expect(status.isAvailable).toBe(true);
    expect(status.status).toBe('critical');
    expect(status.daysToExpiry).toBeLessThan(14);
  });
});
