import { domainToASCII } from 'node:url';

import { ReassignmentPolicy } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';

const STRICT_ASCII_DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const DISALLOWED_UNICODE_RE = /\p{C}|\p{Z}/u;

const hasWhitespaceOrControlChar = (value: string): boolean => {
  return DISALLOWED_UNICODE_RE.test(value);
};

export const extractEmailDomain = (email: string): string | null => {
  const trimmed = email.trim();

  if (!trimmed || hasWhitespaceOrControlChar(trimmed)) {
    return null;
  }

  const firstAt = trimmed.indexOf('@');
  const lastAt = trimmed.lastIndexOf('@');

  if (firstAt <= 0 || firstAt !== lastAt || lastAt === trimmed.length - 1) {
    return null;
  }

  const rawDomain = trimmed.slice(lastAt + 1);

  if (rawDomain.endsWith('.') || rawDomain.startsWith('.')) {
    return null;
  }

  const asciiDomain = domainToASCII(rawDomain).toLowerCase();

  if (!asciiDomain || asciiDomain.length > 253 || !STRICT_ASCII_DOMAIN_RE.test(asciiDomain)) {
    return null;
  }

  return asciiDomain;
};

export const normalizeReassignmentEmail = (email: string): string | null => {
  const trimmed = email.trim();
  const domain = extractEmailDomain(trimmed);

  if (!domain) {
    return null;
  }

  const localPart = trimmed.slice(0, trimmed.indexOf('@')).toLowerCase();

  if (!localPart) {
    return null;
  }

  return `${localPart}@${domain}`;
};

export const assertReassignmentAllowed = ({
  policy,
  currentEmail,
  newEmail,
}: {
  policy: ReassignmentPolicy;
  currentEmail: string;
  newEmail: string;
}): void => {
  if (policy === ReassignmentPolicy.DISABLED) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Signer reassignment is disabled for this envelope',
      statusCode: 403,
    });
  }

  const currentDomain = extractEmailDomain(currentEmail);
  const newDomain = extractEmailDomain(newEmail);

  if (!newDomain) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'New recipient email must be a valid email address',
      statusCode: 400,
    });
  }

  const currentLocal = currentEmail.trim().slice(0, currentEmail.trim().indexOf('@')).toLowerCase();
  const newLocal = newEmail.trim().slice(0, newEmail.trim().indexOf('@')).toLowerCase();

  if (currentDomain && currentLocal === newLocal && currentDomain === newDomain) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'New recipient email must differ from current recipient email',
      statusCode: 400,
    });
  }

  if (policy === ReassignmentPolicy.SAME_EMAIL_DOMAIN) {
    if (!currentDomain || currentDomain !== newDomain) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Reassignment is restricted to recipients on the same email domain',
        statusCode: 403,
      });
    }
  }
};
