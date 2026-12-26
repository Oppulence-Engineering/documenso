import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { loadRecipientBrandingByTeamId } from '@documenso/lib/server-only/branding/load-recipient-branding';
import { getDocumentAndSenderByToken } from '@documenso/lib/server-only/document/get-document-by-token';
import { verifyRecipientOtpSessionCookie } from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { getEnvelopeById } from '@documenso/lib/server-only/envelope/get-envelope-by-id';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getRecipientByToken } from '@documenso/lib/server-only/recipient/get-recipient-by-token';
import { getTeamById } from '@documenso/lib/server-only/team/get-team';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { formatDocumentsPath } from '@documenso/lib/utils/teams';
import { Button } from '@documenso/ui/primitives/button';
import { Trans } from '@lingui/react/macro';
import type { Team } from '@prisma/client';
import { DocumentStatus, EnvelopeType, SigningStatus } from '@prisma/client';
import { Link, redirect } from 'react-router';
import { enforceRecipientTokenPageAccess } from 'server/utils/assert-recipient-page-access';

import { RecipientBranding } from '~/components/general/recipient-branding';
import { useCspNonce } from '~/utils/nonce';

import type { Route } from './+types/waiting';

export async function loader({ params, request }: Route.LoaderArgs) {
  const { user } = await getOptionalSession(request);

  const { token } = params;

  if (!token) {
    throw new Response('Not Found', { status: 404 });
  }

  await enforceRecipientTokenPageAccess({ token, request });

  const recipient = await getRecipientByToken({ token }).catch(() => null);

  if (!recipient) {
    throw new Response('Not Found', { status: 404 });
  }

  if (recipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION) {
    throw new Response('This recipient was skipped because the routing condition was not met.', {
      status: 403,
    });
  }

  const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
    cookieHeader: request.headers.get('cookie'),
    envelopeId: recipient.envelopeId,
    recipientId: recipient.id,
    recipientToken: token,
  });

  // The waiting screen exposes no document contents or metadata — only "Waiting for your turn"
  // and team branding — so out-of-turn sequential recipients must not 404 before OTP verification.
  const document = await getDocumentAndSenderByToken({
    token,
    userId: user?.id,
    hasVerifiedAccess2FASession,
    requireAccessAuth: false,
  }).catch(() => null);

  if (!document || document.status === DocumentStatus.DRAFT) {
    throw new Response('Not Found', { status: 404 });
  }

  if (document.status === DocumentStatus.COMPLETED) {
    throw redirect(`/sign/${token}/complete`);
  }

  if (
    recipient.signingStatus === SigningStatus.NOT_SIGNED &&
    (isEnvelopeExpired(document) || isRecipientExpired(recipient))
  ) {
    throw redirect(`/sign/${token}/expired`);
  }

  let isOwnerOrTeamMember = false;

  let team: Team | null = null;

  if (user) {
    isOwnerOrTeamMember = await getEnvelopeById({
      id: {
        type: 'documentId',
        id: document.id,
      },
      type: EnvelopeType.DOCUMENT,
      userId: user.id,
      teamId: document.teamId ?? undefined,
    })
      .then((envelope) => !!envelope)
      .catch(() => false);

    if (document.teamId) {
      team = await getTeamById({
        userId: user.id,
        teamId: document.teamId,
      });
    }
  }

  const documentPathForEditing = isOwnerOrTeamMember && team ? formatDocumentsPath(team.url) + '/' + document.id : null;

  const branding = await loadRecipientBrandingByTeamId({ teamId: document.teamId });

  return {
    documentPathForEditing,
    branding,
  };
}

export default function WaitingForTurnToSignPage({ loaderData }: Route.ComponentProps) {
  const { documentPathForEditing, branding } = loaderData;
  const cspNonce = useCspNonce();

  return (
    <>
      <RecipientBranding branding={branding} cspNonce={cspNonce} />
      <div className="relative flex flex-col items-center justify-center px-4 py-12 sm:px-6 lg:px-8">
        <div className="w-full max-w-md text-center">
          <h2 className="font-bold text-3xl tracking-tight">
            <Trans>Waiting for Your Turn</Trans>
          </h2>

          <p className="mt-2 text-muted-foreground text-sm">
            <Trans>
              It's currently not your turn to sign. You will receive an email with instructions once it's your turn to
              sign the document.
            </Trans>
          </p>

          <p className="mt-4 text-muted-foreground text-sm">
            <Trans>Please check your email for updates.</Trans>
          </p>

          <div className="mt-4">
            {documentPathForEditing ? (
              <Button variant="link" asChild>
                <Link to={documentPathForEditing}>
                  <Trans>Were you trying to edit this document instead?</Trans>
                </Link>
              </Button>
            ) : (
              <Button variant="link" asChild>
                <Link to="/">
                  <Trans>Return Home</Trans>
                </Link>
              </Button>
            )}
          </div>
        </div>
      </div>
    </>
  );
}
