import { useAnalytics } from '@documenso/lib/client-only/hooks/use-analytics';
import { Trans } from '@lingui/react/macro';
import { useEffect } from 'react';
import { isRouteErrorResponse, Outlet, useRouteError } from 'react-router';

import { EmbedAuthenticationRequired } from '~/components/embed/embed-authentication-required';
import { EmbedDocumentCompleted } from '~/components/embed/embed-document-completed';
import { EmbedDocumentRejected } from '~/components/embed/embed-document-rejected';
import { EmbedDocumentWaitingForTurn } from '~/components/embed/embed-document-waiting-for-turn';
import { EmbedPaywall } from '~/components/embed/embed-paywall';
import { EmbedRecipientExpired } from '~/components/embed/embed-recipient-expired';
import { EmbedSenderDisabled } from '~/components/embed/embed-sender-disabled';
import { AppFooter } from '~/components/general/app-footer';
import { DirectTemplateInvalidPageView } from '~/components/general/direct-template/direct-template-invalid-page';
import { DocumentSigningOtpGate } from '~/components/general/document-signing/document-signing-otp-gate';

// Note: CSP (`frame-ancestors *`), `Referrer-Policy`, and
// `X-Content-Type-Options` are now emitted globally by
// `securityHeadersMiddleware` for any path under `/embed`. See
// `apps/remix/server/security-headers.ts`.
//
// The previous `Access-Control-Allow-*` headers here only ever applied to
// HTML page renders, where CORS preflight does not apply, so they were a
// no-op and have been dropped along with the rest of `headers()`.

export default function Layout() {
  return (
    <>
      <Outlet />
      <AppFooter />
    </>
  );
}

export function ErrorBoundary() {
  const analytics = useAnalytics();
  const error = useRouteError();

  console.log({ routeError: error });

  useEffect(() => {
    const isExpectedEmbedResponse =
      isRouteErrorResponse(error) &&
      [
        'embed-authentication-required',
        'embed-otp-required',
        'embed-paywall',
        'embed-waiting-for-turn',
        'embed-recipient-expired',
        'embed-sender-disabled',
        'embed-document-rejected',
        'embed-document-completed',
        'embed-direct-template-invalid',
      ].includes(error.data?.type);

    if (isExpectedEmbedResponse) {
      return;
    }

    analytics.captureException(error, { source: 'embed', location: 'embed_layout_boundary' });
  }, [error]);

  if (isRouteErrorResponse(error)) {
    if (error.status === 401 && error.data.type === 'embed-authentication-required') {
      return (
        <>
          <EmbedAuthenticationRequired email={error.data.email} />
          <AppFooter />
        </>
      );
    }

    if (error.status === 403 && error.data.type === 'embed-otp-required') {
      return (
        <>
          <DocumentSigningOtpGate
            token={error.data.token}
            email={error.data.email}
            requiredAccessAuth={error.data.requiredAccessAuth}
          />
          <AppFooter />
        </>
      );
    }

    if (error.status === 403 && error.data.type === 'embed-paywall') {
      return (
        <>
          <EmbedPaywall />
          <AppFooter />
        </>
      );
    }

    if (error.status === 403 && error.data.type === 'embed-waiting-for-turn') {
      return (
        <>
          <EmbedDocumentWaitingForTurn embedAllowedOrigins={error.data.embedAllowedOrigins} />
          <AppFooter />
        </>
      );
    }

    if (error.status === 403 && error.data.type === 'embed-recipient-expired') {
      return (
        <>
          <EmbedRecipientExpired embedAllowedOrigins={error.data.embedAllowedOrigins} />
          <AppFooter />
        </>
      );
    }

    if (error.status === 403 && error.data.type === 'embed-sender-disabled') {
      return (
        <>
          <EmbedSenderDisabled embedAllowedOrigins={error.data.embedAllowedOrigins} />
          <AppFooter />
        </>
      );
    }

    // !: Not used at the moment, may be removed in the future.
    if (error.status === 403 && error.data.type === 'embed-document-rejected') {
      return (
        <>
          <EmbedDocumentRejected />
          <AppFooter />
        </>
      );
    }

    // !: Not used at the moment, may be removed in the future.
    if (error.status === 403 && error.data.type === 'embed-document-completed') {
      return (
        <>
          <EmbedDocumentCompleted name={error.data.name} signature={error.data.signature} />
          <AppFooter />
        </>
      );
    }

    if (error.status === 400 && error.data.type === 'embed-direct-template-invalid') {
      return (
        <>
          <DirectTemplateInvalidPageView reason={error.data.reason} />
          <AppFooter />
        </>
      );
    }
  }

  return (
    <>
      <div>
        <Trans>Not Found</Trans>
      </div>
      <AppFooter />
    </>
  );
}
