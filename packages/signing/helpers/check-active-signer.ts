import { createHash, X509Certificate } from 'node:crypto';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { env, requireEnv } from '@documenso/lib/utils/env';
import { PDF } from '@libpdf/core';
import { getSigner, signPdfWithMetadata } from '../index';
import { awsKeyVersion } from '../transports/aws-kms';
import { parseTimestampAuthorityUrls } from './tsa';
import { verifySyntheticSeal } from './verify-synthetic-seal';

export const verifyActiveIdentity = async () => {
  const keyVersion = requireEnv('PREFLIGHT_KEY_VERSION');
  const transport = requireEnv('NEXT_PRIVATE_SIGNING_TRANSPORT');
  const keyMatches =
    transport === 'aws-kms'
      ? awsKeyVersion(requireEnv('NEXT_PRIVATE_SIGNING_AWS_KMS_KEY_ARN'), requireEnv('AWS_REGION')) === keyVersion
      : transport === 'gcloud-hsm' &&
        /^[1-9]\d*$/.test(keyVersion) &&
        requireEnv('NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH').endsWith(`/cryptoKeyVersions/${keyVersion}`);
  const expected = requireEnv('PREFLIGHT_CERT_SHA256');
  const signerCA = requireEnv('PREFLIGHT_SIGNER_CA_PEM');
  const tsaCA = requireEnv('PREFLIGHT_TSA_CA_PEM');
  const urls = parseTimestampAuthorityUrls();

  if (
    !keyMatches ||
    !/^[a-f0-9]{64}$/.test(expected) ||
    env('NEXT_PRIVATE_SIGNING_ALLOW_NO_TSA') === 'true' ||
    urls.length === 0 ||
    urls.some((url) => new URL(url).protocol !== 'https:') ||
    !new X509Certificate(signerCA).ca ||
    !new X509Certificate(tsaCA).ca
  ) {
    throw new AppError(AppErrorCode.INVALID_REQUEST);
  }

  const signer = await getSigner({ slot: 'active', forceReload: true });
  if (createHash('sha256').update(signer.certificate).digest('hex') !== expected) {
    throw new AppError(AppErrorCode.INVALID_REQUEST);
  }

  return { expected, signerCA, tsaCA };
};

export const checkActiveSigner = async () => {
  const { expected, signerCA, tsaCA } = await verifyActiveIdentity();
  const pdf = PDF.create();
  pdf.addPage({ size: 'a4' });
  const signed = await signPdfWithMetadata({ pdf, slot: 'active' });
  if (!signed.tsaUrl || signed.certThumbprintSha256 !== expected) {
    throw new AppError(AppErrorCode.INVALID_REQUEST);
  }

  const pdfsigOutput = await verifySyntheticSeal({ bytes: signed.bytes, expected, signerCA, tsaCA });

  return {
    verified: true,
    slot: 'active' as const,
    certSubject: signed.certSubject,
    certThumbprintSha256: signed.certThumbprintSha256,
    tsaUrl: new URL(signed.tsaUrl).origin,
    sealedAt: signed.sealedAt,
    pdfsigChecked: true,
    pdfsigOutput,
  };
};
