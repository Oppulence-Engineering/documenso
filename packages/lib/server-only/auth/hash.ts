import crypto from 'node:crypto';
import { promisify } from 'node:util';
import { compareSync as bcryptCompareSync, hashSync as bcryptHashSync } from '@node-rs/bcrypt';

import { SALT_ROUNDS } from '../../constants/auth';

const scryptAsync = promisify(crypto.scrypt);
// Fixed domain-separation salt preserves deterministic indexed DB lookup for high-entropy API tokens.
const API_TOKEN_SCRYPT_SALT = 'documenso:api-token-v1';

/**
 * @deprecated Use the methods built into `bcrypt` instead
 */
export const hashSync = (password: string) => {
  return bcryptHashSync(password, SALT_ROUNDS);
};

export const compareSync = (password: string, hash: string) => {
  return bcryptCompareSync(password, hash);
};

export const hashApiToken = async (token: string): Promise<string> => {
  const derived = (await scryptAsync(token, API_TOKEN_SCRYPT_SALT, 64)) as Buffer;

  return derived.toString('hex');
};

export const hashString = (input: string) => {
  return crypto.createHash('sha512').update(input).digest('hex');
};
