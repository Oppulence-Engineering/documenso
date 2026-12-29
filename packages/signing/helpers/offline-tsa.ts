import { execFile } from 'node:child_process';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { requireEnv } from '@documenso/lib/utils/env';
import type { Signer, TimestampAuthority } from '@libpdf/core';
import {
  AuthorityInfoAccessExtension,
  BasicConstraintsExtension,
  CRLDistributionPointsExtension,
  PemConverter,
  X509Certificate,
  X509Crl,
} from '@peculiar/x509';

const execute = promisify(execFile);

const invalidTrust = () =>
  new AppError(AppErrorCode.INVALID_REQUEST, {
    message: 'Offline signing trust or revocation evidence is invalid',
  });

export const validateTsaCrl = async (root: X509Certificate, crl: X509Crl, now: Date) => {
  if (
    !root.getExtension(BasicConstraintsExtension)?.ca ||
    !(await root.isSelfSigned()) ||
    // A delta CRL cannot establish good standing without its matching base.
    crl.getExtension('2.5.29.27') ||
    crl.issuer !== root.subject ||
    !(crl.thisUpdate <= now && crl.nextUpdate && now < crl.nextUpdate) ||
    !(await crl.verify({ publicKey: root.publicKey }))
  ) {
    throw invalidTrust();
  }

  return async (raw: Uint8Array) => {
    const certificate = new X509Certificate(Buffer.from(raw));
    if (certificate.subject === root.subject || certificate.issuer !== root.subject) {
      return null;
    }
    if (crl.findRevoked(certificate) || !(await certificate.verify({ publicKey: root.publicKey }))) {
      throw invalidTrust();
    }
    return new Uint8Array(crl.rawData);
  };
};

const verifyWithOpenSSL = async (files: Record<string, string | Uint8Array>, args: string[]) => {
  const cwd = await mkdtemp(join(tmpdir(), 'signing-trust-'));
  try {
    await mkdir(join(cwd, 'empty-ca'));
    for (const [name, contents] of Object.entries(files)) {
      await writeFile(join(cwd, name), contents, { mode: 0o600 });
    }
    const env: NodeJS.ProcessEnv = Object.create(null);
    env.PATH = process.env.PATH;
    env.HOME = cwd;
    env.LANG = 'C';
    await execute('openssl', args, {
      cwd,
      timeout: 5000,
      env,
    });
  } catch {
    throw invalidTrust();
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
};

export const createOfflineTsa = async (signer: Signer, tsa: TimestampAuthority | null, crlPem: string) => {
  if (!tsa || requireEnv('NEXT_PRIVATE_SIGNING_TRANSPORT') !== 'aws-kms') {
    throw invalidTrust();
  }
  const root = new X509Certificate(requireEnv('PREFLIGHT_TSA_CA_PEM'));
  const crl = new X509Crl(crlPem);
  const getCRL = await validateTsaCrl(root, crl, new Date());
  const signerChain = [signer.certificate, ...(signer.certificateChain ?? [])].map(
    (der) => new X509Certificate(Buffer.from(der)),
  );
  const signerCertificates = new Set(signerChain.map((cert) => cert.toString('base64')));
  // The custom provider replaces online lookups for the entire PDF. Never bypass
  // an AWS document signer's own advertised status or issuer endpoints.
  if (
    signerChain.some(
      (cert) => cert.getExtension(AuthorityInfoAccessExtension) || cert.getExtension(CRLDistributionPointsExtension),
    )
  ) {
    throw invalidTrust();
  }
  const [leaf, ...chain] = signerChain;
  await verifyWithOpenSSL(
    {
      'signer.pem': leaf.toString('pem'),
      'chain.pem': chain.map((cert) => cert.toString('pem')).join('\n'),
      'root.pem': new X509Certificate(requireEnv('PREFLIGHT_SIGNER_CA_PEM')).toString('pem'),
    },
    ['verify', '-trusted', 'root.pem', ...(chain.length ? ['-untrusted', 'chain.pem'] : []), 'signer.pem'],
  );

  let verified = 0;
  let supplied = 0;
  const timestampAuthority: TimestampAuthority = {
    async timestamp(digest, algorithm) {
      if (algorithm !== 'SHA-256' || digest.length !== 32) {
        throw invalidTrust();
      }
      const token = await tsa.timestamp(digest, algorithm);
      // libpdf treats revocation failures as warnings. Verify each actual token
      // independently, including its message imprint, before it enters the PDF.
      await verifyWithOpenSSL(
        {
          // The library's PEM serializer labels this CRL instead of OpenSSL's X509 CRL.
          'trust.pem': `${root.toString('pem')}\n${PemConverter.encode(crl.rawData, 'X509 CRL')}`,
          'stamp.der': token,
        },
        [
          'ts',
          '-verify',
          '-token_in',
          '-in',
          'stamp.der',
          '-digest',
          Buffer.from(digest).toString('hex'),
          '-crl_check_all',
          '-CAfile',
          'trust.pem',
          '-CApath',
          'empty-ca',
          '-CAstore',
          'trust.pem',
        ],
      );
      verified++;
      return token;
    },
  };

  return {
    timestampAuthority,
    revocationProvider: {
      useEmbeddedChainOnly: true,
      async getCRL(raw: Uint8Array) {
        const der = await getCRL(raw);
        if (der && !signerCertificates.has(Buffer.from(raw).toString('base64'))) {
          supplied++;
        }
        return der;
      },
    },
    assertComplete(warnings: unknown[]) {
      if (warnings.length || verified !== 2 || supplied !== 2) {
        throw invalidTrust();
      }
    },
  };
};
