import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { X509Certificate } from 'node:crypto';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { setTimeout as wait } from 'node:timers/promises';
import { P12Signer, PDF, type SignOptions } from '@libpdf/core';

import { createOfflineTsa } from './helpers/offline-tsa';
import { verifySyntheticSeal } from './helpers/verify-synthetic-seal';
import { withTimeout } from './helpers/with-timeout';
import { validateAwsSigningCertificate } from './transports/aws-kms';

test('a slow credential lookup cannot outlive its signing deadline', async () => {
  await assert.rejects(withTimeout(wait(100), 5, 'AWS credential lookup'), /credential lookup timed out/);
});

test('independently verifies a sealed PDF, signer identity, and archival timestamp against separate roots', async (t) => {
  const cwd = mkdtempSync(join(tmpdir(), 'preflight-test-'));
  t.after(() => rmSync(cwd, { recursive: true, force: true }));
  const openssl = (...args: string[]) => execFileSync('openssl', args, { cwd, stdio: ['ignore', 'pipe', 'pipe'] });
  const write = (name: string, body: string) => writeFileSync(join(cwd, name), body);
  const read = (name: string) => readFileSync(join(cwd, name));

  const issueCertificate = (role: string) => {
    openssl(
      'x509',
      '-req',
      '-in',
      `${role}.csr`,
      '-CA',
      `${role}.ca`,
      '-CAkey',
      `${role}.ca.key`,
      '-days',
      '1',
      '-extfile',
      'extensions',
      '-out',
      `${role}.pem`,
    );
  };

  for (const role of ['signer', 'tsa']) {
    openssl(
      'req',
      '-x509',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-days',
      '1',
      '-subj',
      `/CN=${role} CA`,
      '-keyout',
      `${role}.ca.key`,
      '-out',
      `${role}.ca`,
      '-addext',
      'basicConstraints=critical,CA:TRUE',
    );
    openssl(
      'req',
      '-new',
      '-newkey',
      'rsa:2048',
      '-nodes',
      '-subj',
      `/CN=${role}`,
      '-keyout',
      `${role}.key`,
      '-out',
      `${role}.csr`,
    );
    write(
      'extensions',
      'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n' +
        (role === 'tsa' ? 'extendedKeyUsage=critical,timeStamping\n' : ''),
    );
    issueCertificate(role);
  }

  write('serial', '01\n');
  write(
    'tsa.cfg',
    [
      '[tsa]',
      'default_tsa=local',
      '[local]',
      'serial=serial',
      'signer_cert=tsa.pem',
      'signer_key=tsa.key',
      'signer_digest=sha256',
      'default_policy=1.2.3.4',
      'digests=sha256',
      'ess_cert_id_chain=no',
    ].join('\n'),
  );

  const p12 = openssl('pkcs12', '-export', '-inkey', 'signer.key', '-in', 'signer.pem', '-passout', 'pass:test');
  const signer = await P12Signer.create(p12, 'test', { buildChain: false });
  const publicKey = (role: string) =>
    new X509Certificate(read(`${role}.pem`)).publicKey.export({ format: 'der', type: 'spki' });
  const leaf = validateAwsSigningCertificate(signer.certificate, publicKey('signer'));
  assert.equal(leaf.fingerprint256, new X509Certificate(read('signer.pem')).fingerprint256);
  assert.throws(() => validateAwsSigningCertificate(signer.certificate, publicKey('tsa')));
  write('extensions', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,keyEncipherment\n');
  const encryptionOnly = openssl(
    'x509',
    '-req',
    '-in',
    'signer.csr',
    '-CA',
    'signer.ca',
    '-CAkey',
    'signer.ca.key',
    '-days',
    '1',
    '-extfile',
    'extensions',
    '-outform',
    'DER',
  );
  assert.throws(() => validateAwsSigningCertificate(encryptionOnly, publicKey('signer')), /certificate mismatch/);
  const pdf = PDF.create();
  pdf.addPage({ size: 'a4' });
  const signingOptions = {
    signer,
    longTermValidation: true,
    archivalTimestamp: true,
    estimatedSize: 32768,
    subFilter: 'ETSI.CAdES.detached',
    timestampAuthority: {
      timestamp: (digest) => {
        openssl('ts', '-query', '-cert', '-sha256', '-digest', Buffer.from(digest).toString('hex'), '-out', 'request');
        return Promise.resolve(openssl('ts', '-reply', '-config', 'tsa.cfg', '-queryfile', 'request', '-token_out'));
      },
    },
  } satisfies SignOptions;
  const { bytes } = await pdf.sign(signingOptions);
  const expected = new X509Certificate(read('signer.pem')).fingerprint256.replaceAll(':', '').toLowerCase();
  const seal = { bytes, expected, signerCA: read('signer.ca').toString(), tsaCA: read('tsa.ca').toString() };
  await verifySyntheticSeal(seal);
  await assert.rejects(verifySyntheticSeal({ ...seal, expected: '0'.repeat(64) }));
  await assert.rejects(verifySyntheticSeal({ ...seal, signerCA: seal.tsaCA }));
  const defaultDir = join(cwd, 'default-ca');
  mkdirSync(defaultDir);
  write('default-ca/tsa.crt', seal.tsaCA);
  openssl('rehash', defaultDir);
  const inheritedDir = process.env.SSL_CERT_DIR;
  process.env.SSL_CERT_DIR = defaultDir;
  try {
    assert.match(openssl('verify', '-CAfile', 'signer.ca', 'tsa.pem').toString(), /tsa.pem: OK/);
    await assert.rejects(verifySyntheticSeal({ ...seal, tsaCA: seal.signerCA }), /ts -verify/);
  } finally {
    if (inheritedDir === undefined) {
      delete process.env.SSL_CERT_DIR;
    } else {
      process.env.SSL_CERT_DIR = inheritedDir;
    }
  }
  const timestamped = Buffer.from(bytes);
  const timestampField = timestamped.indexOf('/ETSI.RFC3161');
  assert.ok(timestampField > 0);
  timestamped[timestampField + 1] ^= 1;
  await assert.rejects(verifySyntheticSeal({ ...seal, bytes: timestamped }), /ts -verify/);
  const corrupt = Buffer.from(bytes);
  corrupt[10] ^= 1;
  await assert.rejects(verifySyntheticSeal({ ...seal, bytes: corrupt }));

  await t.test('embeds offline status for both timestamps and rejects a revoked TSA before sealing', async (t) => {
    for (const [key, value] of Object.entries({
      NEXT_PRIVATE_SIGNING_TRANSPORT: 'aws-kms',
      PREFLIGHT_SIGNER_CA_PEM: seal.signerCA,
      PREFLIGHT_TSA_CA_PEM: seal.tsaCA,
    })) {
      const previous = process.env[key];
      process.env[key] = value;
      t.after(() => {
        if (previous === undefined) {
          delete process.env[key];
        } else {
          process.env[key] = previous;
        }
      });
    }

    // A non-fetchable issuer URI makes unintended issuer discovery fail without network access.
    write(
      'extensions',
      [
        'basicConstraints=critical,CA:FALSE',
        'keyUsage=critical,digitalSignature',
        'extendedKeyUsage=critical,timeStamping',
        'authorityInfoAccess=caIssuers;URI:urn:example:offline',
      ].join('\n'),
    );
    issueCertificate('tsa');
    write('index.txt', '');
    write(
      'tsa.cfg',
      read('tsa.cfg').toString() +
        [
          '',
          'certs=tsa.ca',
          '[ca]',
          'default_ca=issuer',
          '[issuer]',
          'certificate=tsa.ca',
          'private_key=tsa.ca.key',
          'database=index.txt',
          'default_md=sha256',
          'default_crl_days=1',
        ].join('\n'),
    );

    const signOffline = async () => {
      const list = openssl('ca', '-config', 'tsa.cfg', '-gencrl').toString();
      const offline = await createOfflineTsa(signer, signingOptions.timestampAuthority, list);
      const document = PDF.create();
      document.addPage({ size: 'a4' });
      const result = await document.sign({
        ...signingOptions,
        timestampAuthority: offline.timestampAuthority,
        revocationProvider: offline.revocationProvider,
      });
      offline.assertComplete(result.warnings);
      return result.bytes;
    };
    const signed = await signOffline();
    assert.ok(Buffer.from(signed).includes('/CRLs'));
    await verifySyntheticSeal({ ...seal, bytes: signed });
    openssl('ca', '-config', 'tsa.cfg', '-revoke', 'tsa.pem');
    await assert.rejects(signOffline(), /revocation evidence/);
  });
});
