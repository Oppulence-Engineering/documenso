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

  const revoked = await X509CrlGenerator.create({ ...options, entries: [{ serialNumber: leaf.serialNumber }] });
  const checkRevoked = await validateTsaCrl(root, revoked, now);
  await expect(checkRevoked(new Uint8Array(leaf.rawData))).rejects.toThrow(/revocation evidence/);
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
