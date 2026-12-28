import { createHash, verify, X509Certificate } from 'node:crypto';
import { GetPublicKeyCommand, KMSClient, SignCommand } from '@aws-sdk/client-kms';
import { defaultProvider } from '@aws-sdk/credential-provider-node';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { env, requireEnv } from '@documenso/lib/utils/env';
import { parsePem, type Signer } from '@libpdf/core';
import { KeyUsageFlags, KeyUsagesExtension, X509Certificate as ParsedCertificate } from '@peculiar/x509';

import { withTimeout } from '../helpers/with-timeout';
import type { SigningKeySlot } from './google-cloud';

const algorithm = 'RSASSA_PKCS1_V1_5_SHA_256';
const keys = (slot: SigningKeySlot) => {
  const prefix = slot === 'active' ? 'NEXT_PRIVATE_SIGNING_AWS_KMS_' : 'NEXT_PRIVATE_SIGNING_AWS_KMS_STAGED_';
  return { arn: `${prefix}KEY_ARN`, chain: `${prefix}CERT_CHAIN_CONTENTS` };
};

export const awsKeyVersion = (arn: string, region: string) => {
  const match =
    /^arn:aws:kms:([a-z]{2}-[a-z]+-\d+):\d{12}:key\/(?:[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$/.exec(
      arn,
    );
  if (!match || match[1] !== region) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'Invalid AWS signing key or region' });
  }

  return createHash('sha256').update(arn).digest('hex');
};

export const getAwsKmsConfigFingerprint = (slot: SigningKeySlot) => {
  const { arn, chain } = keys(slot);
  return createHash('sha256')
    .update(JSON.stringify([env('AWS_REGION'), env(arn), env(chain)]))
    .digest('hex');
};

export const loadAwsKmsCertificates = (slot: SigningKeySlot) => {
  const pem = Buffer.from(requireEnv(keys(slot).chain), 'base64').toString('utf8');
  const blocks = parsePem(pem);
  if (!blocks.length || blocks.some((block) => block.label !== 'CERTIFICATE')) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'Expected a PEM certificate chain' });
  }

  return blocks.map((block) => block.der);
};

export const validateAwsSigningCertificate = (der: Uint8Array, publicKey: Uint8Array) => {
  const leaf = new X509Certificate(der);
  // Node's X509Certificate.keyUsage reports extended usage, not the digitalSignature bit.
  const usage = new ParsedCertificate(leaf.raw).getExtension(KeyUsagesExtension);
  const now = Date.now();
  if (
    leaf.ca ||
    !usage ||
    !(usage.usages & KeyUsageFlags.digitalSignature) ||
    leaf.publicKey.asymmetricKeyType !== 'rsa' ||
    now < Date.parse(leaf.validFrom) ||
    now >= Date.parse(leaf.validTo) ||
    !leaf.publicKey.export({ type: 'spki', format: 'der' }).equals(publicKey)
  ) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'AWS signing certificate mismatch' });
  }

  return leaf;
};

export const createAwsKmsSigner = async (slot: SigningKeySlot): Promise<Signer> => {
  const region = requireEnv('AWS_REGION');
  const arn = requireEnv(keys(slot).arn);
  const version = awsKeyVersion(arn, region);
  if (slot === 'active' && env('PREFLIGHT_KEY_VERSION') && version !== env('PREFLIGHT_KEY_VERSION')) {
    throw new AppError(AppErrorCode.INVALID_REQUEST);
  }

  const [certificate, ...certificateChain] = loadAwsKmsCertificates(slot);
  const clientConfig = {
    region,
    maxAttempts: 1,
    requestHandler: { connectionTimeout: 1000, requestTimeout: 3000, throwOnRequestTimeout: true },
  };
  // STS uses a nested client. A KMS abort signal alone does not bound credential resolution.
  const credentials = defaultProvider({ clientConfig, timeout: 1000, maxRetries: 0 });
  const client = new KMSClient({
    ...clientConfig,
    endpoint: `https://kms.${region}.amazonaws.com`,
    credentials: () => withTimeout(credentials(), 4000, 'AWS credential lookup'),
  });
  const key = await client.send(new GetPublicKeyCommand({ KeyId: arn }), { abortSignal: AbortSignal.timeout(8000) });
  if (
    key.KeyId !== arn ||
    key.KeyUsage !== 'SIGN_VERIFY' ||
    !key.SigningAlgorithms?.includes(algorithm) ||
    !key.PublicKey
  ) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'Incompatible AWS signing key' });
  }
  const leaf = validateAwsSigningCertificate(certificate, key.PublicKey);

  return {
    certificate,
    certificateChain,
    keyType: 'RSA',
    signatureAlgorithm: 'RSASSA-PKCS1-v1_5',
    sign: async (data, digest) => {
      if (digest !== 'SHA-256' || Date.now() >= Date.parse(leaf.validTo)) {
        throw new AppError(AppErrorCode.INVALID_REQUEST);
      }

      const result = await client.send(
        new SignCommand({
          KeyId: arn,
          SigningAlgorithm: algorithm,
          MessageType: 'DIGEST',
          Message: createHash('sha256').update(data).digest(),
        }),
        { abortSignal: AbortSignal.timeout(8000) },
      );
      if (
        result.KeyId !== arn ||
        result.SigningAlgorithm !== algorithm ||
        !result.Signature ||
        !verify('sha256', data, leaf.publicKey, result.Signature)
      ) {
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, { message: 'AWS signature verification failed' });
      }

      return result.Signature;
    },
  };
};
