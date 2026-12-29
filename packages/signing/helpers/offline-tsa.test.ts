import { BasicConstraintsExtension, X509CertificateGenerator, X509CrlGenerator } from '@peculiar/x509';
import { expect, it } from 'vitest';
import { validateTsaCrl } from './offline-tsa';

const generateKeys = () => crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);

const fixture = async () => {
  const keys = await generateKeys();
  const root = await X509CertificateGenerator.createSelfSigned({
    name: 'CN=Test TSA Root',
    keys,
    extensions: [new BasicConstraintsExtension(true)],
  });
  const leaf = await X509CertificateGenerator.create({
    subject: 'CN=Test TSA',
    issuer: root.subject,
    publicKey: (await generateKeys()).publicKey,
    signingKey: keys.privateKey,
  });
  const now = new Date();
  const options = {
    issuer: root.subject,
    thisUpdate: new Date(now.getTime() - 60_000),
    nextUpdate: new Date(now.getTime() + 60_000),
    signingKey: keys.privateKey,
    signingAlgorithm: { name: 'ECDSA', hash: 'SHA-256' },
  };
  return { root, leaf, options, now };
};

it('supplies only the current signed list for the leaf and rejects a revoked timestamp signer', async () => {
  const { root, leaf, options, now } = await fixture();
  const crl = await X509CrlGenerator.create(options);
  const getCRL = await validateTsaCrl(root, crl, now);
  await expect(getCRL(new Uint8Array(root.rawData))).resolves.toBeNull();
  await expect(getCRL(new Uint8Array(leaf.rawData))).resolves.toEqual(new Uint8Array(crl.rawData));

  // The CRL generator expects the DER sign byte that the certificate getter strips.
  const serialNumber = /^[89a-f]/i.test(leaf.serialNumber) ? '00' + leaf.serialNumber : leaf.serialNumber;
  const revoked = await X509CrlGenerator.create({ ...options, entries: [{ serialNumber }] });
  const checkRevoked = await validateTsaCrl(root, revoked, now);
  await expect(checkRevoked(new Uint8Array(leaf.rawData))).rejects.toThrow(/revocation evidence/);
});

it('verifies an RSA list whose digest differs from the issuer certificate', async () => {
  const algorithm = { name: 'RSASSA-PKCS1-v1_5', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) };
  const keys = await crypto.subtle.generateKey({ ...algorithm, hash: 'SHA-256' }, true, ['sign', 'verify']);
  const root = await X509CertificateGenerator.createSelfSigned({
    name: 'CN=Test RSA Root',
    keys,
    extensions: [new BasicConstraintsExtension(true)],
  });
  const key = await crypto.subtle.exportKey('pkcs8', keys.privateKey);
  const signingKey = await crypto.subtle.importKey('pkcs8', key, { ...algorithm, hash: 'SHA-384' }, false, ['sign']);
  const crl = await X509CrlGenerator.create({
    issuer: root.subject,
    signingKey,
    signingAlgorithm: { name: algorithm.name, hash: 'SHA-384' },
    thisUpdate: new Date(Date.now() - 60_000),
    nextUpdate: new Date(Date.now() + 60_000),
  });
  const lookup = await validateTsaCrl(root, crl, new Date());
  await expect(lookup(new Uint8Array(root.rawData))).resolves.toBeNull();
});

it('rejects stale, premature, unbounded and incorrectly signed lists', async () => {
  const { root, options, now } = await fixture();
  for (const override of [
    { nextUpdate: new Date(now.getTime() - 1000) },
    { thisUpdate: new Date(now.getTime() + 10_000) },
    { nextUpdate: undefined },
    { issuer: 'CN=Other TSA Root' },
    { signingKey: (await generateKeys()).privateKey },
  ]) {
    const crl = await X509CrlGenerator.create({ ...options, ...override });
    await expect(validateTsaCrl(root, crl, now)).rejects.toThrow(/revocation evidence/);
  }
});
