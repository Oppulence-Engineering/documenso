import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { useOptionalSession } from '@documenso/lib/client-only/providers/session';
import { loadRecipientBrandingByTeamId } from '@documenso/lib/server-only/branding/load-recipient-branding';
import { getDocumentAndSenderByToken } from '@documenso/lib/server-only/document/get-document-by-token';
import { isRecipientAuthorized } from '@documenso/lib/server-only/document/is-recipient-authorized';
import { verifyRecipientOtpSessionCookie } from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getFieldsForToken } from '@documenso/lib/server-only/field/get-fields-for-token';
import { getRecipientByToken } from '@documenso/lib/server-only/recipient/get-recipient-by-token';
import { DocumentAccessAuth } from '@documenso/lib/types/document-auth';
import { extractDocumentAuthMethods } from '@documenso/lib/utils/document-auth';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { Badge } from '@documenso/ui/primitives/badge';
import { Button } from '@documenso/ui/primitives/button';
import { Trans } from '@lingui/react/macro';
import { DocumentStatus, FieldType, SigningStatus } from '@prisma/client';
import { XCircle } from 'lucide-react';
import { Link } from 'react-router';
import { enforceRecipientTokenPageAccess } from 'server/utils/assert-recipient-page-access';

import { DocumentSigningAuthPageView } from '~/components/general/document-signing/document-signing-auth-page';
import { DocumentSigningOtpGate } from '~/components/general/document-signing/document-signing-otp-gate';
import { RecipientBranding } from '~/components/general/recipient-branding';
import { useCspNonce } from '~/utils/nonce';
import { truncateTitle } from '~/utils/truncate-title';

import type { Route } from './+types/rejected';

export async function loader({ params, request }: Route.LoaderArgs) {
  const { user } = await getOptionalSession(request);

  const { token } = params;

  if (!token) {
    throw new Response('Not Found', { status: 404 });
  }

  await enforceRecipientTokenPageAccess({ token, request });

  const document = await getDocumentAndSenderByToken({
    token,
    requireAccessAuth: false,
  }).catch(() => null);

  if (!document) {
    throw new Response('Not Found', { status: 404 });
  }

  const branding = await loadRecipientBrandingByTeamId({ teamId: document.teamId });

  const truncatedTitle = truncateTitle(document.title);

  const [fields, recipient] = await Promise.all([
    getFieldsForToken({ token }),
    getRecipientByToken({ token }).catch(() => null),
  ]);

  if (!recipient) {
    throw new Response('Not Found', { status: 404 });
  }

  const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
    cookieHeader: request.headers.get('cookie'),
    envelopeId: document.envelopeId,
    recipientId: recipient.id,
    recipientToken: token,
  });

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: document.authOptions,
    recipientAuth: recipient.authOptions,
  });

  const isDocumentAccessValid = await isRecipientAuthorized({
    type: 'ACCESS',
    documentAuthOptions: document.authOptions,
    recipient,
    userId: user?.id,
    hasVerifiedAccess2FASession,
  });

  const recipientReference =
    recipient.name || fields.find((field) => field.type === FieldType.NAME)?.customText || recipient.email;

  if (isDocumentAccessValid) {
    return {
      isDocumentAccessValid: true,
      recipientReference,
      recipientEmail: recipient.email,
      truncatedTitle,
      branding,
    } as const;
  }

  const requiresAccount = derivedRecipientAccessAuth.includes(DocumentAccessAuth.ACCOUNT);
  const isAccountValid =
    !requiresAccount || (Boolean(user) && user?.email.toLowerCase() === recipient.email.toLowerCase());
  const requiresAccess2FA =
    isAccountValid &&
    !hasVerifiedAccess2FASession &&
    derivedRecipientAccessAuth.some(
      (method) =>
        method === DocumentAccessAuth.TWO_FACTOR_AUTH || method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
    );

  const isTerminalRecipient =
    document.status !== DocumentStatus.PENDING ||
    recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
    isEnvelopeExpired(document) ||
    isRecipientExpired(recipient);

  // Don't leak data if access is denied.
  return {
    isDocumentAccessValid: false,
    requiresAccess2FA,
    requiredAccessAuth: isTerminalRecipient
      ? derivedRecipientAccessAuth.map((method) =>
          method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH ? DocumentAccessAuth.TWO_FACTOR_AUTH : method,
        )
      : derivedRecipientAccessAuth,
    token,
    recipientEmail: recipient.email,
    branding,
  } as const;
}

export default function RejectedSigningPage({ loaderData }: Route.ComponentProps) {
  const { sessionData } = useOptionalSession();
  const user = sessionData?.user;
  const cspNonce = useCspNonce();

  if (!loaderData.isDocumentAccessValid) {
    return (
      <>
        <RecipientBranding branding={loaderData.branding} cspNonce={cspNonce} />
        {loaderData.requiresAccess2FA ? (
          <DocumentSigningOtpGate
            token={loaderData.token}
            email={loaderData.recipientEmail}
            requiredAccessAuth={loaderData.requiredAccessAuth}
          />
        ) : (
          <DocumentSigningAuthPageView email={loaderData.recipientEmail} />
        )}
      </>
    );
  }

  const { truncatedTitle, branding } = loaderData;

  return (
    <>
      <RecipientBranding branding={branding} cspNonce={cspNonce} />
      <div className="flex flex-col items-center pt-24 lg:pt-36 xl:pt-44">
        <Badge variant="neutral" size="default" className="mb-6 rounded-xl border bg-transparent">
          {truncatedTitle}
        </Badge>

        <div className="flex flex-col items-center">
          <div className="flex items-center gap-x-4">
            <XCircle className="h-10 w-10 text-destructive" />

            <h2 className="max-w-[35ch] text-center font-semibold text-2xl leading-normal md:text-3xl lg:text-4xl">
              <Trans>Document Rejected</Trans>
            </h2>
          </div>

          <div className="mt-4 flex items-center text-center text-destructive text-sm">
            <Trans>You have rejected this document</Trans>
          </div>

          <p className="mt-6 max-w-[60ch] text-center text-muted-foreground text-sm">
            <Trans>
              The document owner has been notified of your decision. They may contact you with further instructions if
              necessary.
            </Trans>
          </p>

          <p className="mt-2 max-w-[60ch] text-center text-muted-foreground text-sm">
            <Trans>No further action is required from you at this time.</Trans>
          </p>

          {user && (
            <Button className="mt-6" asChild>
              <Link to={`/`}>
                <Trans>Return Home</Trans>
              </Link>
            </Button>
          )}
        </div>
      </div>
    </>
  );
}
