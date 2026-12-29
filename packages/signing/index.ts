import { createHash, randomBytes, scryptSync, X509Certificate } from 'node:crypto';
import {
  NEXT_PRIVATE_SIGNING_REASON,
  NEXT_PRIVATE_SIGNING_TRANSPORT,
  NEXT_PRIVATE_USE_LEGACY_SIGNING_SUBFILTER,
  NEXT_PUBLIC_SIGNING_CONTACT_INFO,
  NEXT_PUBLIC_WEBAPP_URL,
} from '@documenso/lib/constants/app';
import { env } from '@documenso/lib/utils/env';
import type { PDF, Signer } from '@libpdf/core';
import { match } from 'ts-pattern';

import { createOfflineTsa } from './helpers/offline-tsa';
import { assertProductionTsaConfigured, getTimestampAuthority } from './helpers/tsa';
import { createAwsKmsSigner, getAwsKmsConfigFingerprint } from './transports/aws-kms';
import {
  createGoogleCloudSigner,
  getGoogleCloudConfigFingerprint,
  type SigningKeySlot,
} from './transports/google-cloud';
import { createLocalSigner } from './transports/local';

export type SignOptions = {
  pdf: PDF;
  slot?: SigningKeySlot;
  forceReload?: boolean;
};

export type SignPdfResultWithMetadata = {
  bytes: Uint8Array;
  certThumbprintSha256: string | null;
  certSubject: string | null;
  tsaUrl: string | null;
  sealedAt: string;
};

const DEFAULT_SIGNER_CACHE_TTL_MS = 5 * 60 * 1000;

type CachedSignerEntry = {
  signer: Signer;
  fingerprint: string;
  loadedAt: number;
};

const signerCache = new Map<SigningKeySlot, CachedSignerEntry>();
const envFingerprintSalt = randomBytes(16);
const envFingerprintCache = new Map<string, { value: string; digest: string }>();

const fingerprintSecretEnv = (key: string, value?: string): string => {
  if (!value) {
    return '';
  }

  const cached = envFingerprintCache.get(key);

  if (cached && cached.value === value) {
    return cached.digest;
  }

  // Per-process salted scrypt avoids storing plaintext secrets or fast hashes in cache keys.
  const digest = scryptSync(value, envFingerprintSalt, 32).toString('hex');
  envFingerprintCache.set(key, { value, digest });

  return digest;
};

const getTransportFingerprint = (transport: string, slot: SigningKeySlot): string => {
  if (transport === 'aws-kms') {
    return `aws-kms:${getAwsKmsConfigFingerprint(slot)}`;
  }

  if (transport === 'gcloud-hsm') {
    return `gcloud-hsm:${getGoogleCloudConfigFingerprint(slot)}`;
  }

  return [
    transport,
    slot,
    env('NEXT_PRIVATE_SIGNING_LOCAL_FILE_PATH') ?? '',
    fingerprintSecretEnv('NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS', env('NEXT_PRIVATE_SIGNING_LOCAL_FILE_CONTENTS')),
    fingerprintSecretEnv('NEXT_PRIVATE_SIGNING_PASSPHRASE', env('NEXT_PRIVATE_SIGNING_PASSPHRASE')),
  ].join('|');
};

/**
 * Clears cached signer instances so rotated HSM key versions or certificates
 * take effect immediately with zero process restart downtime.
 */
export const reloadSigner = (slot?: SigningKeySlot): void => {
  if (slot) {
    signerCache.delete(slot);
    return;
  }

  signerCache.clear();
};

export const getSigner = async ({
  slot = 'active',
  forceReload = false,
}: {
  slot?: SigningKeySlot;
  forceReload?: boolean;
} = {}): Promise<Signer> => {
  const transport = NEXT_PRIVATE_SIGNING_TRANSPORT();
  const fingerprint = getTransportFingerprint(transport, slot);
  const rawTtl = env('NEXT_PRIVATE_SIGNING_KEY_CACHE_TTL_MS');
  const parsedTtl = rawTtl !== undefined && rawTtl !== '' ? Number(rawTtl) : Number.NaN;
  const ttlMs = Number.isFinite(parsedTtl) && parsedTtl >= 0 ? parsedTtl : DEFAULT_SIGNER_CACHE_TTL_MS;
  const cached = signerCache.get(slot);

  if (!forceReload && cached && cached.fingerprint === fingerprint && Date.now() - cached.loadedAt < ttlMs) {
    return cached.signer;
  }

  const nextSigner = await match(transport)
    .with('local', async () => await createLocalSigner())
    .with('aws-kms', async () => await createAwsKmsSigner(slot))
    .with('gcloud-hsm', async () => await createGoogleCloudSigner({ slot }))
    .otherwise(() => {
      throw new Error(`Unsupported signing transport: ${transport}`);
    });

  signerCache.set(slot, {
    signer: nextSigner,
    fingerprint,
    loadedAt: Date.now(),
  });

  return nextSigner;
};

const extractSignerCertificateMetadata = (signer: Signer) => {
  try {
    const certDer = Buffer.from(signer.certificate);
    const x509 = new X509Certificate(certDer);
    const thumbprintSha256 = createHash('sha256').update(certDer).digest('hex');

    return {
      certThumbprintSha256: thumbprintSha256,
      certSubject: x509.subject,
    };
  } catch {
    return {
      certThumbprintSha256: null,
      certSubject: null,
    };
  }
};

export const signPdfWithMetadata = async ({
  pdf,
  slot = 'active',
  forceReload = false,
}: SignOptions): Promise<SignPdfResultWithMetadata> => {
  assertProductionTsaConfigured();

  const signer = await getSigner({ slot, forceReload });
  const tsa = getTimestampAuthority();

  const crlPem = env('NEXT_PRIVATE_SIGNING_TSA_CRL_PEM');
  const offline = crlPem === undefined ? undefined : await createOfflineTsa(signer, tsa, crlPem);

  const { bytes, warnings } = await pdf.sign({
    signer,
    reason: NEXT_PRIVATE_SIGNING_REASON(),
    location: NEXT_PUBLIC_WEBAPP_URL(),
    contactInfo: NEXT_PUBLIC_SIGNING_CONTACT_INFO(),
    subFilter: NEXT_PRIVATE_USE_LEGACY_SIGNING_SUBFILTER() ? 'adbe.pkcs7.detached' : 'ETSI.CAdES.detached',
    timestampAuthority: offline?.timestampAuthority ?? tsa ?? undefined,
    revocationProvider: offline?.revocationProvider,
    longTermValidation: !!tsa,
    archivalTimestamp: !!tsa,
    // A B-LTA signature (signer chain + RFC 3161 timestamp token + LTV
    // revocation data) can exceed the 12288-byte default placeholder,
    // depending on the signing certificate chain and the TSA responder.
    // The unused portion is zero-padding, so over-reserving is cheap.
    estimatedSize: tsa ? 32768 : undefined,
  });

  offline?.assertComplete(warnings);
  const certMeta = extractSignerCertificateMetadata(signer);

  return {
    bytes,
    certThumbprintSha256: certMeta.certThumbprintSha256,
    certSubject: certMeta.certSubject,
    tsaUrl: tsa?.getLastUsedUrl() ?? null,
    sealedAt: new Date().toISOString(),
  };
};

export const signPdf = async (options: SignOptions): Promise<Uint8Array> => {
  const { bytes } = await signPdfWithMetadata(options);
  return bytes;
};
