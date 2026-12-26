import { createHash, X509Certificate } from 'node:crypto';
import { loadGoogleCloudCertificates, type SigningKeySlot } from '@documenso/signing/transports/google-cloud';
import { createLocalSigner } from '@documenso/signing/transports/local';

import { NEXT_PRIVATE_SIGNING_TRANSPORT } from '../../constants/app';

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
  const isNotYetValid = now < notBeforeDate;
  const isExpired = now >= notAfterDate || daysToExpiry <= 0;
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
 * Inspects the configured signing certificate for both `local` and `gcloud-hsm`
 * transports and reports validity, subject, SHA-256 thumbprint, and remaining
 * days to expiry (degraded <60d, critical <14d, unavailable <=0d).
 */
export const getCertificateStatus = async (options?: {
  slot?: SigningKeySlot;
  now?: Date;
}): Promise<SigningCertificateStatus> => {
  const slot = options?.slot ?? 'active';
  const now = options?.now ?? new Date();
  const transport = NEXT_PRIVATE_SIGNING_TRANSPORT();

  if (transport === 'gcloud-hsm') {
    try {
      const certs = await loadGoogleCloudCertificates(slot);

      if (certs.length === 0) {
        return unavailableStatus(transport, slot, 'No certificate found for gcloud-hsm');
      }

      return evaluateX509CertificateStatus({
        certificateDer: certs[0],
        provider: transport,
        slot,
        now,
      });
    } catch (error) {
      return unavailableStatus(transport, slot, error instanceof Error ? error.message : 'Unable to load certificate');
    }
  }

  if (transport === 'local') {
    try {
      const signer = await createLocalSigner({ buildChain: false });

      return evaluateX509CertificateStatus({
        certificateDer: signer.certificate,
        provider: transport,
        slot,
        now,
      });
    } catch (error) {
      return unavailableStatus(transport, slot, error instanceof Error ? error.message : 'Unable to load certificate');
    }
  }

  return unavailableStatus(transport, slot, `Unsupported signing transport: ${transport}`);
};
