import { ReassignmentPolicy } from '@prisma/client';

import { AppError, AppErrorCode } from '../../errors/app-error';

export const extractEmailDomain = (email: string): string | null => {
  const normalized = email.trim().toLowerCase();
  const atIndex = normalized.lastIndexOf('@');

  if (atIndex <= 0 || atIndex === normalized.length - 1) {
    return null;
  }

  const domain = normalized.slice(atIndex + 1);

  if (domain.includes(' ') || !domain.includes('.')) {
    return null;
  }

  return domain;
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

  const normalizedCurrent = currentEmail.trim().toLowerCase();
  const normalizedNew = newEmail.trim().toLowerCase();

  if (!normalizedNew || !extractEmailDomain(normalizedNew)) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'New recipient email must be a valid email address',
      statusCode: 400,
    });
  }

  if (normalizedCurrent === normalizedNew) {
    throw new AppError(AppErrorCode.INVALID_BODY, {
      message: 'New recipient email must differ from current recipient email',
      statusCode: 400,
    });
  }

  if (policy === ReassignmentPolicy.SAME_EMAIL_DOMAIN) {
    const currentDomain = extractEmailDomain(normalizedCurrent);
    const newDomain = extractEmailDomain(normalizedNew);

    if (!currentDomain || !newDomain || currentDomain !== newDomain) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Reassignment is restricted to recipients on the same email domain',
        statusCode: 403,
      });
    }
  }
};
