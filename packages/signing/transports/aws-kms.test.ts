import { createHash } from 'node:crypto';
import { expect, it } from 'vitest';

import { awsKeyVersion } from './aws-kms';

it('pins a regional KMS key and rejects mutable aliases and mismatched regions', () => {
  const arn = 'arn:aws:kms:us-east-1:000000000000:key/12345678-1234-1234-1234-123456789abc';
  const digest = createHash('sha256').update(arn).digest('hex');
  expect(awsKeyVersion(arn, 'us-east-1')).toBe(digest);
  expect(awsKeyVersion(arn.replace('9abc', '9def'), 'us-east-1')).not.toBe(digest);
  expect(() => awsKeyVersion(arn, 'us-west-2')).toThrow();
  expect(() => awsKeyVersion(arn.replace(/key\/.+/, 'alias/signing'), 'us-east-1')).toThrow();
  expect(() => awsKeyVersion(arn.slice(-36), 'us-east-1')).toThrow();
});
