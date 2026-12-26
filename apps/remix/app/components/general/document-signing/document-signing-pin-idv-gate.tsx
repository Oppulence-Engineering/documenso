import { formatPath } from '@documenso/lib/constants/app';
import { Button } from '@documenso/ui/primitives/button';
import { Input } from '@documenso/ui/primitives/input';
import { Label } from '@documenso/ui/primitives/label';
import { msg } from '@lingui/core/macro';
import { useLingui } from '@lingui/react';
import { Trans } from '@lingui/react/macro';
import { IdvVerificationStatus } from '@prisma/client';
import { KeyRoundIcon, ShieldCheckIcon } from 'lucide-react';
import { useState } from 'react';
import { useRevalidator } from 'react-router';

export type DocumentSigningPinIdvGateProps =
  | {
      mode: 'PIN';
      token: string;
      email: string;
    }
  | {
      mode: 'IDV';
      token: string;
      email: string;
      idvStatus: IdvVerificationStatus;
    };

export const DocumentSigningPinIdvGate = (props: DocumentSigningPinIdvGateProps) => {
  const { _ } = useLingui();
  const revalidator = useRevalidator();
  const [pin, setPin] = useState('');
  const [isSubmitting, setIsSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const handlePinSubmit = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedPin = pin.trim();

    if (!trimmedPin) {
      setErrorMessage(_(msg`Please enter the document access PIN.`));
      return;
    }

    setIsSubmitting(true);

    try {
      const response = await fetch(formatPath(`/api/files/token/${encodeURIComponent(props.token)}/verify-pin`), {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
        },
        credentials: 'include',
        body: JSON.stringify({
          pin: trimmedPin,
        }),
      });

      if (!response.ok) {
        const body = (await response.json().catch(() => null)) as { error?: string } | null;
        setErrorMessage(body?.error ?? _(msg`Invalid access PIN.`));
        return;
      }

      void revalidator.revalidate();
    } catch {
      setErrorMessage(_(msg`PIN verification request failed. Please try again.`));
    } finally {
      setIsSubmitting(false);
    }
  };

  const handleStartIdv = async () => {
    setErrorMessage(null);
    setIsSubmitting(true);

    try {
      const response = await fetch(formatPath(`/api/files/token/${encodeURIComponent(props.token)}/idv/start`), {
        method: 'POST',
        credentials: 'include',
      });

      const body = (await response.json().catch(() => null)) as {
        redirectUrl?: string;
        alreadyVerified?: boolean;
        error?: string;
      } | null;

      if (!response.ok) {
        setErrorMessage(body?.error ?? _(msg`Unable to start identity verification.`));
        return;
      }

      if (body?.alreadyVerified) {
        void revalidator.revalidate();
        return;
      }

      if (body?.redirectUrl) {
        window.location.assign(body.redirectUrl);
        return;
      }

      setErrorMessage(_(msg`Identity verification provider did not return a redirect URL.`));
    } catch {
      setErrorMessage(_(msg`Identity verification request failed. Please try again.`));
    } finally {
      setIsSubmitting(false);
    }
  };

  if (props.mode === 'PIN') {
    return (
      <div className="mx-auto flex min-h-[70vh] max-w-md flex-col items-center justify-center px-4 py-12">
        <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
          <div className="mb-4 flex items-center gap-2">
            <KeyRoundIcon className="h-6 w-6 text-primary" />
            <h1 className="font-semibold text-xl">
              <Trans>Access PIN required</Trans>
            </h1>
          </div>

          <p className="text-muted-foreground text-sm">
            <Trans>
              Enter the shared access PIN provided by the sender to view this document for{' '}
              <span className="font-medium text-foreground">{props.email}</span>.
            </Trans>
          </p>

          <form onSubmit={handlePinSubmit} className="mt-5 space-y-4">
            <div className="space-y-2">
              <Label htmlFor="recipient-access-pin">
                <Trans>Access PIN</Trans>
              </Label>
              <Input
                id="recipient-access-pin"
                name="pin"
                type="password"
                autoComplete="off"
                value={pin}
                onChange={(event) => setPin(event.target.value)}
                disabled={isSubmitting}
              />
            </div>

            {errorMessage && (
              <p role="alert" className="text-destructive text-sm">
                {errorMessage}
              </p>
            )}

            <Button type="submit" className="w-full" disabled={isSubmitting} loading={isSubmitting}>
              <Trans>Verify PIN and view document</Trans>
            </Button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-md flex-col items-center justify-center px-4 py-12">
      <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
        <div className="mb-4 flex items-center gap-2">
          <ShieldCheckIcon className="h-6 w-6 text-primary" />
          <h1 className="font-semibold text-xl">
            <Trans>Identity verification required</Trans>
          </h1>
        </div>

        <p className="text-muted-foreground text-sm">
          <Trans>
            This document requires biometric identity verification for{' '}
            <span className="font-medium text-foreground">{props.email}</span> before it can be viewed or signed.
          </Trans>
        </p>

        {props.idvStatus === IdvVerificationStatus.FAILED && (
          <p role="alert" className="mt-3 text-destructive text-sm">
            <Trans>Your previous identity verification attempt did not succeed. Please try again.</Trans>
          </p>
        )}

        {errorMessage && (
          <p role="alert" className="mt-3 text-destructive text-sm">
            {errorMessage}
          </p>
        )}

        <Button
          type="button"
          className="mt-5 w-full"
          disabled={isSubmitting}
          loading={isSubmitting}
          onClick={() => void handleStartIdv()}
        >
          <Trans>Verify identity</Trans>
        </Button>
      </div>
    </div>
  );
};
