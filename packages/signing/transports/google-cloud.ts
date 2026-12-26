import { createHash } from 'node:crypto';
import fs from 'node:fs';
import { env } from '@documenso/lib/utils/env';
import { GoogleKmsSigner, parsePem } from '@libpdf/core';

export type SigningKeySlot = 'active' | 'staged';

export type GoogleCloudSignerOptions = {
  slot?: SigningKeySlot;
  buildChain?: boolean;
};

const getSlotEnvKeys = (slot: SigningKeySlot) => {
  if (slot === 'staged') {
    return {
      keyPath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_KEY_PATH',
      chainContents: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_CERT_CHAIN_CONTENTS',
      chainFilePath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_CERT_CHAIN_FILE_PATH',
      certContents: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_PUBLIC_CRT_FILE_CONTENTS',
      certFilePath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_PUBLIC_CRT_FILE_PATH',
      secretManagerPath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_STAGED_SECRET_MANAGER_CERT_PATH',
    } as const;
  }

  return {
    keyPath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_KEY_PATH',
    chainContents: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_CONTENTS',
    chainFilePath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_CERT_CHAIN_FILE_PATH',
    certContents: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_CONTENTS',
    certFilePath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_PUBLIC_CRT_FILE_PATH',
    secretManagerPath: 'NEXT_PRIVATE_SIGNING_GCLOUD_HSM_SECRET_MANAGER_CERT_PATH',
  } as const;
};

const hashValue = (value?: string): string => {
  if (!value) {
    return '';
  }

  return createHash('sha256').update(value, 'utf8').digest('hex');
};

export const getGoogleCloudConfigFingerprint = (slot: SigningKeySlot = 'active'): string => {
  const keys = getSlotEnvKeys(slot);

  return [
    slot,
    env(keys.keyPath) ?? '',
    hashValue(env(keys.chainContents)),
    env(keys.chainFilePath) ?? '',
    hashValue(env(keys.certContents)),
    env(keys.certFilePath) ?? '',
    env(keys.secretManagerPath) ?? '',
  ].join('|');
};

const ensureGoogleApplicationCredentialsFile = (): void => {
  const googleAuthCredentials = env('GOOGLE_APPLICATION_CREDENTIALS');
  const googleAuthCredentialContents = env('NEXT_PRIVATE_SIGNING_GCLOUD_APPLICATION_CREDENTIALS_CONTENTS');

  // To handle hosting in serverless/container environments we can supply the base64 encoded
  // application credentials as an environment variable and write it to a file if it doesn't exist.
  if (googleAuthCredentials && googleAuthCredentialContents && !fs.existsSync(googleAuthCredentials)) {
    const contents = new Uint8Array(Buffer.from(googleAuthCredentialContents, 'base64'));

    fs.writeFileSync(googleAuthCredentials, contents, { mode: 0o600 });
  }
};

export const loadGoogleCloudCertificates = async (slot: SigningKeySlot = 'active'): Promise<Uint8Array[]> => {
  ensureGoogleApplicationCredentialsFile();
  const keys = getSlotEnvKeys(slot);

  // Try chain first (takes precedence)
  const chainContents = env(keys.chainContents);
  const chainFilePath = env(keys.chainFilePath);

  if (chainContents) {
    return parsePem(Buffer.from(chainContents, 'base64').toString('utf-8')).map((block) => block.der);
  }

  if (chainFilePath) {
    return parsePem(fs.readFileSync(chainFilePath).toString('utf-8')).map((block) => block.der);
  }

  // Fall back to single certificate
  const certContents = env(keys.certContents);
  const certFilePath = env(keys.certFilePath);

  if (certContents) {
    return parsePem(Buffer.from(certContents, 'base64').toString('utf-8')).map((block) => block.der);
  }

  if (certFilePath) {
    return parsePem(fs.readFileSync(certFilePath).toString('utf-8')).map((block) => block.der);
  }

  const certPath = env(keys.secretManagerPath);

  if (certPath) {
    const { cert, chain } = await GoogleKmsSigner.getCertificateFromSecretManager(certPath);

    if (chain) {
      return [cert, ...chain];
    }

    return [cert];
  }

  throw new Error(`No certificate found for Google Cloud HSM signing (${slot} slot)`);
};

export const createGoogleCloudSigner = async (options: GoogleCloudSignerOptions = {}) => {
  const { slot = 'active', buildChain = true } = options;
  const keys = getSlotEnvKeys(slot);
  const keyPath = env(keys.keyPath);

  if (!keyPath) {
    throw new Error(`No key path provided for Google Cloud HSM signing (${slot} slot)`);
  }

  ensureGoogleApplicationCredentialsFile();

  const certs = await loadGoogleCloudCertificates(slot);

  if (certs.length === 0) {
    throw new Error(`No valid certificates found for Google Cloud HSM signing (${slot} slot)`);
  }

  return GoogleKmsSigner.create({
    keyVersionName: keyPath,
    certificate: certs[0],
    certificateChain: certs.length > 1 ? certs.slice(1) : undefined,
    buildChain,
  });
};
