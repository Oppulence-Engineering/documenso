import { createHash, randomBytes, scryptSync, X509Certificate } from 'node:crypto';
import { getAwsKmsConfigFingerprint, loadAwsKmsCertificates } from '@documenso/signing/transports/aws-kms';
import {
  getGoogleCloudConfigFingerprint,
  loadGoogleCloudCertificates,
  type SigningKeySlot,
} from '@documenso/signing/transports/google-cloud';
import { createLocalSigner } from '@documenso/signing/transports/local';

import { NEXT_PRIVATE_SIGNING_TRANSPORT } from '../../constants/app';
import { env } from '../../utils/env';

export type CertificateHealthLevel = 'ok' | 'warning' | 'critical' | 'unavailable';

export type SigningCertificateStatus = {
  isAvailable: boolean;
  provider: string;
  slot: SigningKeySlot;
  status: CertificateHealthLevel;
  subject: string | null;
  issuer: string | null;
  thumbprintSha256: string | null;
  notBefore: string | null;
  notAfter: string | null;
  daysToExpiry: number | null;
  error?: string;
};

const MS_PER_DAY = 24 * 60 * 60 * 1000;
const CERT_STATUS_CACHE_TTL_MS = 60_000;

const certStatusCache = new Map<
  string,
  { fingerprint: string; status: SigningCertificateStatus; cachedAtMs: number }
>();
const certEnvFingerprintSalt = randomBytes(16);
const certEnvFingerprintCache = new Map<string, { value: string; digest: string }>();

const fingerprintSecretEnv = (key: string, value?: string): string => {
  if (!value) {
    return '';
  }

  const cached = certEnvFingerprintCache.get(key);

  if (cached && cached.value === value) {
    return cached.digest;
  }

  const digest = scryptSync(value, certEnvFingerprintSalt, 32).toString('hex');
  certEnvFingerprintCache.set(key, { value, digest });

  return digest;
};

export const clearCertificateStatusCache = (): void => {
  certStatusCache.clear();
};

export const evaluateX509CertificateStatus = ({
  certificateDer,
  provider,
  slot = 'active',
  now = new Date(),
}: {
  certificateDer: Uint8Array;
  provider: string;
  slot?: SigningKeySlot;
  now?: Date;
}): SigningCertificateStatus => {
  const derBuffer = Buffer.from(certificateDer);
  const certificate = new X509Certificate(derBuffer);

  const notBeforeDate = new Date(certificate.validFrom);
  const notAfterDate = new Date(certificate.validTo);
  const daysToExpiry = Math.floor((notAfterDate.getTime() - now.getTime()) / MS_PER_DAY);
  const isNotYetValid = now.getTime() < notBeforeDate.getTime();
  const isExpired = now.getTime() >= notAfterDate.getTime();
  const isAvailable = !isNotYetValid && !isExpired;

  let status: CertificateHealthLevel = 'ok';

  if (!isAvailable) {
    status = 'unavailable';
  } else if (daysToExpiry < 14) {
    status = 'critical';
  } else if (daysToExpiry < 60) {
    status = 'warning';
  }

  return {
    isAvailable,
    provider,
    slot,
    status,
    subject: certificate.subject,
    issuer: certificate.issuer,
    thumbprintSha256: createHash('sha256').update(derBuffer).digest('hex'),
    notBefore: notBeforeDate.toISOString(),
    notAfter: notAfterDate.toISOString(),
    daysToExpiry,
  };
};

const unavailableStatus = (provider: string, slot: SigningKeySlot, error?: string): SigningCertificateStatus => ({
  isAvailable: false,
  provider,
  slot,
  status: 'unavailable',
  subject: null,
  issuer: null,
  thumbprintSha256: null,
  notBefore: null,
  notAfter: null,
  daysToExpiry: null,
  error,
});

/**
 * Inspects the configured signing certificate for local and managed signing
 * transports and reports validity, subject, SHA-256 thumbprint, and remaining
 * days to expiry (degraded <60d, critical <14d, unavailable when expired).
 * Cached for 60s so Prometheus scrapes do not hammer Secret Manager or P12 decryption.
 */
export const getCertificateStatus = async (options?: {
  slot?: SigningKeySlot;
  now?: Date;
  bypassCache?: boolean;
}): Promise<SigningCertificateStatus> => {
  const slot = options?.slot ?? 'active';
  const now = options?.now ?? new Date();
  const transport = NEXT_PRIVATE_SIGNING_TRANSPORT();
  const configFingerprint =
    transport === 'aws-kms'
      ? getAwsKmsConfigFingerprint(slot)
      : transport === 'gcloud-hsm'
        ? getGoogleCloudConfigFingerprint(slot)
        : [
            env('NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH') ?? '',
            fingerprintSecretEnv(
              'NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS',
              env('NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS'),
            ),
            fingerprintSecretEnv('NEXT_PRIVATE_SIGNING_PASSPHRASE', env('NEXT_PRIVATE_SIGNING_PASSPHRASE')),
          ].join(':');
  const cacheKey = `${transport}:${slot}`;
  const useCache = !options?.bypassCache && !options?.now;

  if (useCache) {
    const cached = certStatusCache.get(cacheKey);
    if (
      cached &&
      cached.fingerprint === configFingerprint &&
      now.getTime() - cached.cachedAtMs < CERT_STATUS_CACHE_TTL_MS
    ) {
      return cached.status;
    }
  }

  let status: SigningCertificateStatus;

  if (transport === 'gcloud-hsm' || transport === 'aws-kms') {
    try {
      const certs = transport === 'aws-kms' ? loadAwsKmsCertificates(slot) : await loadGoogleCloudCertificates(slot);

      if (certs.length === 0) {
        status = unavailableStatus(transport, slot, 'No signing certificate found');
      } else {
        status = evaluateX509CertificateStatus({
          certificateDer: certs[0],
          provider: transport,
          slot,
          now,
        });
      }
    } catch (error) {
      status = unavailableStatus(
        transport,
        slot,
        error instanceof Error ? error.message : 'Unable to load certificate',
      );
    }
  } else if (transport === 'local') {
    if (slot === 'staged') {
      status = unavailableStatus(transport, slot, 'Staged slot requires a managed signing transport');
    } else {
      try {
        const signer = await createLocalSigner({ buildChain: false });

        status = evaluateX509CertificateStatus({
          certificateDer: signer.certificate,
          provider: transport,
          slot,
          now,
        });
      } catch (error) {
        status = unavailableStatus(
          transport,
          slot,
          error instanceof Error ? error.message : 'Unable to load certificate',
        );
      }
    }
  } else {
    status = unavailableStatus(transport, slot, `Unsupported signing transport: ${transport}`);
  }

  if (useCache) {
    certStatusCache.set(cacheKey, {
      fingerprint: configFingerprint,
      status,
      cachedAtMs: now.getTime(),
    });
  }

  return status;
};
