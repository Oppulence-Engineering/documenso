import { cn } from '@documenso/ui/lib/utils';
import { Checkbox } from '@documenso/ui/primitives/checkbox';
import { Trans } from '@lingui/react/macro';
import type { HTMLAttributes } from 'react';
import { Link } from 'react-router';

export type DocumentSigningDisclosureProps = HTMLAttributes<HTMLDivElement> & {
  requireExplicitConsent?: boolean;
  consented?: boolean;
  onConsentedChange?: (consented: boolean) => void;
};

export const DocumentSigningDisclosure = ({
  className,
  requireExplicitConsent = false,
  consented = false,
  onConsentedChange,
  ...props
}: DocumentSigningDisclosureProps) => {
  return (
    <div
      data-testid="esign-consent-disclosure"
      className={cn(
        'rounded-lg border border-border bg-muted/40 p-3 text-muted-foreground text-xs leading-relaxed sm:text-sm',
        className,
      )}
      {...props}
    >
      <p>
        <Trans>
          By proceeding with your electronic signature, you acknowledge and consent under ESIGN/UETA that electronic
          records and signatures carry the same legal validity as handwritten signatures.
        </Trans>
      </p>

      <p className="mt-2">
        <Trans>
          Read the full{' '}
          <Link className="text-documenso-700 underline" to="/articles/signature-disclosure" target="_blank">
            signature disclosure
          </Link>
          .
        </Trans>
      </p>

      {requireExplicitConsent && (
        <label
          htmlFor="esign-explicit-consent-checkbox"
          className="mt-3 flex min-h-11 cursor-pointer items-center gap-3 rounded-md border border-border bg-background px-3 py-2 text-foreground text-sm"
        >
          <Checkbox
            id="esign-explicit-consent-checkbox"
            data-testid="esign-explicit-consent-checkbox"
            checked={consented}
            onCheckedChange={(checked) => onConsentedChange?.(checked === true)}
          />
          <span className="font-medium leading-snug">
            <Trans>I agree to sign electronically</Trans>
          </span>
        </label>
      )}
    </div>
  );
};
