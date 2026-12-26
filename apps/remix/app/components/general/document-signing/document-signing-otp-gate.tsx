import { formatPath } from '@documenso/lib/constants/app';
import { DocumentAccessAuth, type TDocumentAccessAuthTypes } from '@documenso/lib/types/document-auth';
import { trpc } from '@documenso/trpc/react';
import { Button } from '@documenso/ui/primitives/button';
import { Input } from '@documenso/ui/primitives/input';
import { Label } from '@documenso/ui/primitives/label';
import { Trans } from '@lingui/react/macro';
import { ShieldCheckIcon } from 'lucide-react';
import { useState } from 'react';
import { useRevalidator } from 'react-router';

export type DocumentSigningOtpGateProps = {
  token: string;
  email: string;
  requiredAccessAuth: TDocumentAccessAuthTypes[];
  hasSmsOtpWebhook?: boolean;
};

/**
 * SafeLinks-safe pre-view OTP challenge gate.
 *
 * Never triggers OTP generation on GET mount; the recipient must explicitly
 * click to request a one-time code via POST and submit it via POST to unlock
 * document viewing and `/api/files/token/*` streaming.
 */
export const DocumentSigningOtpGate = ({
  token,
  email,
  requiredAccessAuth,
  hasSmsOtpWebhook = false,
}: DocumentSigningOtpGateProps) => {
  const revalidator = useRevalidator();
  const isExternal2FA = requiredAccessAuth.includes(DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH);

  const [code, setCode] = useState('');
  const [activeVerifyMethod, setActiveVerifyMethod] = useState<'email' | 'external' | 'sms'>(
    isExternal2FA ? 'external' : 'email',
  );
  const [hasRequestedCode, setHasRequestedCode] = useState(false);
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const { mutateAsync: requestEmailCode, isPending: isRequestingEmail } =
    trpc.document.accessAuth.request2FAEmail.useMutation();
  const { mutateAsync: requestExternalCode, isPending: isRequestingExternal } =
    trpc.document.accessAuth.requestExternal2FACode.useMutation();
  const { mutateAsync: requestSmsOtp, isPending: isRequestingSms } =
    trpc.document.accessAuth.requestSmsOtp.useMutation();

  const isRequesting = isRequestingEmail || isRequestingExternal || isRequestingSms;

  const handleRequestCode = async (channel: 'default' | 'sms' = 'default') => {
    setErrorMessage(null);

    try {
      if (channel === 'sms' && hasSmsOtpWebhook) {
        const result = await requestSmsOtp({ token });
        setActiveVerifyMethod(result.channel === 'email_fallback' ? 'email' : 'sms');
      } else if (isExternal2FA) {
        await requestExternalCode({ token });
        setActiveVerifyMethod('external');
      } else {
        await requestEmailCode({ token });
        setActiveVerifyMethod('email');
      }

      setHasRequestedCode(true);
    } catch {
      setErrorMessage('Unable to send verification code. Please try again.');
    }
  };

  const handleVerifySubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedCode = code.trim();
    if (!trimmedCode) {
      setErrorMessage('Please enter your verification code.');
      return;
    }

    setIsSubmitting(true);

    try {
      const response = await fetch(formatPath(`/api/files/token/${encodeURIComponent(token)}/verify-otp`), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        credentials: 'include',
        body: JSON.stringify({
          code: trimmedCode,
          method: activeVerifyMethod,
        }),
      });

      if (!response.ok) {
        const body = (await response.json().catch(() => null)) as { error?: string } | null;
        setErrorMessage(body?.error ?? 'Invalid or expired verification code.');
        return;
      }

      void revalidator.revalidate();
    } catch {
      setErrorMessage('Verification request failed. Please try again.');
    } finally {
      setIsSubmitting(false);
    }
  };

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-md flex-col items-center justify-center px-4 py-12">
      <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheckIcon className="h-6 w-6 text-primary" />
          <h1 className="font-semibold text-xl">
            <Trans>Verification required</Trans>
          </h1>
        </div>

        <p className="text-muted-foreground text-sm">
          <Trans>
            This document requires one-time verification for{' '}
            <span className="font-medium text-foreground">{email}</span> before it can be viewed.
          </Trans>
        </p>

        <div className="mt-5 flex flex-col gap-2">
          <Button
            type="button"
            variant="outline"
            className="min-h-11 w-full"
            disabled={isRequesting}
            loading={isRequestingEmail || isRequestingExternal}
            onClick={() => void handleRequestCode('default')}
          >
            {hasRequestedCode ? <Trans>Resend verification code</Trans> : <Trans>Send verification code</Trans>}
          </Button>

          {hasSmsOtpWebhook && (
            <Button
              type="button"
              variant="outline"
              className="min-h-11 w-full"
              disabled={isRequesting}
              loading={isRequestingSms}
              onClick={() => void handleRequestCode('sms')}
            >
              <Trans>Send verification code via SMS</Trans>
            </Button>
          )}
        </div>

        <form onSubmit={handleVerifySubmit} className="mt-5 space-y-4">
          <div className="space-y-2">
            <Label htmlFor="recipient-otp-code">
              <Trans>Verification code</Trans>
            </Label>
            <Input
              id="recipient-otp-code"
              name="code"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="123456"
              value={code}
              onChange={(event) => setCode(event.target.value)}
              disabled={isSubmitting}
            />
          </div>

          {errorMessage && (
            <p role="alert" className="text-destructive text-sm">
              {errorMessage}
            </p>
          )}

          <Button type="submit" className="w-full" disabled={isSubmitting} loading={isSubmitting}>
            <Trans>Verify and view document</Trans>
          </Button>
        </form>
      </div>
    </div>
  );
};
