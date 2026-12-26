import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { IS_INSTANCE_CSC_MODE } from '@documenso/lib/constants/app';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { captureServerEvent } from '@documenso/lib/server-only/analytics/capture-server-event';
import { getDocumentAndSenderByToken } from '@documenso/lib/server-only/document/get-document-by-token';
import { verifyRecipientOtpSessionCookie } from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getOrganisationClaimByTeamId } from '@documenso/lib/server-only/organisation/get-organisation-claims';
import { getRecipientByToken } from '@documenso/lib/server-only/recipient/get-recipient-by-token';
import { DocumentAccessAuth, type TDocumentAccessAuthTypes } from '@documenso/lib/types/document-auth';
import { ZSignDocumentEmbedDataSchema } from '@documenso/lib/types/embed-document-sign-schema';
import { isTspEnvelope } from '@documenso/lib/types/signature-level';
import { fireAndForget } from '@documenso/lib/universal/fire-and-forget';
import { extractDocumentAuthMethods } from '@documenso/lib/utils/document-auth';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { Alert, AlertDescription } from '@documenso/ui/primitives/alert';
import { Trans } from '@lingui/react/macro';
import { DocumentStatus, SigningStatus } from '@prisma/client';
import { useEffect, useLayoutEffect, useState } from 'react';
import { useRevalidator } from 'react-router';

import { getEmbedAllowedOriginsForTeamId, intersectEmbedAllowedOrigins } from '~/../server/embed-csp';
import { enforceRecipientTokenPageAccess } from '~/../server/utils/assert-recipient-page-access';
import { AppFooter } from '~/components/general/app-footer';
import { DocumentSigningAuthProvider } from '~/components/general/document-signing/document-signing-auth-provider';
import { DocumentSigningOtpGate } from '~/components/general/document-signing/document-signing-otp-gate';
import { DocumentSigningProvider } from '~/components/general/document-signing/document-signing-provider';
import { DocumentSigningRecipientProvider } from '~/components/general/document-signing/document-signing-recipient-provider';
import { injectCss } from '~/utils/css-vars';
import { postEmbedParentMessage } from '~/utils/embed-post-message';
import { superLoaderJson, useSuperLoaderData } from '~/utils/super-json-loader';

import { MultiSignDocumentList } from '../../../../components/embed/multisign/multi-sign-document-list';
import { MultiSignDocumentSigningView } from '../../../../components/embed/multisign/multi-sign-document-signing-view';
import type { Route } from './+types/_index';

export async function loader({ request }: Route.LoaderArgs) {
  const { user } = await getOptionalSession(request);

  const url = new URL(request.url);

  const tokens = url.searchParams.getAll('token');

  const cookieHeader = request.headers.get('cookie');

  type PendingOtpGate = {
    token: string;
    email: string;
    requiredAccessAuth: TDocumentAccessAuthTypes[];
  };

  const envelopes = await Promise.all(
    tokens.map(async (token) => {
      await enforceRecipientTokenPageAccess({ token, request });

      const recipient = await getRecipientByToken({ token });
      const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
        cookieHeader,
        envelopeId: recipient.envelopeId,
        recipientId: recipient.id,
        recipientToken: token,
      });

      let gate: PendingOtpGate | null = null;

      const document = await getDocumentAndSenderByToken({
        token,
        userId: user?.id,
        hasVerifiedAccess2FASession,
      }).catch(async (err) => {
        const parsed = AppError.parseError(err);
        if (parsed.code === AppErrorCode.UNAUTHORIZED) {
          const envelopeMeta = await prisma.envelope.findUnique({
            where: {
              id: recipient.envelopeId,
            },
            select: {
              status: true,
              expiresAt: true,
              authOptions: true,
            },
          });

          const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
            documentAuth: envelopeMeta?.authOptions ?? null,
            recipientAuth: recipient.authOptions,
          });

          const isTerminalRecipient =
            envelopeMeta?.status !== DocumentStatus.PENDING ||
            recipient.signingStatus !== SigningStatus.NOT_SIGNED ||
            (envelopeMeta ? isEnvelopeExpired(envelopeMeta) : false) ||
            isRecipientExpired(recipient);

          const effectiveAccessAuth = isTerminalRecipient
            ? derivedRecipientAccessAuth.map((method) =>
                method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH ? DocumentAccessAuth.TWO_FACTOR_AUTH : method,
              )
            : derivedRecipientAccessAuth;

          const requires2FA = effectiveAccessAuth.some(
            (method) =>
              method === DocumentAccessAuth.TWO_FACTOR_AUTH || method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
          );

          if (requires2FA && !hasVerifiedAccess2FASession) {
            gate = {
              token,
              email: recipient.email,
              requiredAccessAuth: effectiveAccessAuth,
            };
            return null;
          }

          throw new Response('Authentication required', { status: 403 });
        }
        throw err;
      });

      if (document) {
        const isActioned =
          document.status === DocumentStatus.COMPLETED ||
          recipient.signingStatus === SigningStatus.SIGNED ||
          recipient.signingStatus === SigningStatus.REJECTED;

        if (!isActioned && (isEnvelopeExpired(document) || isRecipientExpired(recipient))) {
          throw new Response('This document has expired.', { status: 410 });
        }
      }

      return { document, recipient, pendingOtpGate: gate as PendingOtpGate | null };
    }),
  );

  const pendingOtpGate: PendingOtpGate | null =
    envelopes.find((entry) => entry.pendingOtpGate !== null)?.pendingOtpGate ?? null;

  if (pendingOtpGate) {
    return superLoaderJson({
      pendingOtpGate: pendingOtpGate as PendingOtpGate | null,
      envelopes: [] as Array<{
        document: NonNullable<(typeof envelopes)[number]['document']>;
        recipient: (typeof envelopes)[number]['recipient'];
      }>,
      user,
      hidePoweredBy: false,
      allowWhitelabelling: false,
      hasUnsupportedTspEnvelope: false,
      hasUnsupportedEnvelopeVersion: false,
      embedAllowedOrigins: [] as string[],
    });
  }

  const verifiedEnvelopes = envelopes
    .filter(
      (
        entry,
      ): entry is {
        document: NonNullable<(typeof envelopes)[number]['document']>;
        recipient: (typeof envelopes)[number]['recipient'];
        pendingOtpGate: PendingOtpGate | null;
      } => entry.document !== null,
    )
    .map(({ document, recipient }) => ({ document, recipient }));

  // The CSC popup flow is only implemented by the v2 embed.
  const hasUnsupportedTspEnvelope =
    IS_INSTANCE_CSC_MODE() && verifiedEnvelopes.some(({ document }) => isTspEnvelope(document));

  // This embed signs through the legacy field routes, which reject V2 envelopes since
  // they write one field at a time and cannot keep a field group in sync.
  const hasUnsupportedEnvelopeVersion = verifiedEnvelopes.some(({ document }) => document.internalVersion !== 1);

  // Check the first envelope for whitelabelling settings (assuming all docs are from same team)
  const firstDocument = verifiedEnvelopes[0]?.document;

  if (!firstDocument) {
    captureServerEvent({
      event: 'App: Embed Session Started',
      userId: user?.id,
      properties: {
        type: 'signing',
        version: 'v1',
      },
    });

    return superLoaderJson({
      pendingOtpGate: null,
      envelopes: verifiedEnvelopes,
      user,
      hidePoweredBy: false,
      allowWhitelabelling: false,
      hasUnsupportedTspEnvelope,
      hasUnsupportedEnvelopeVersion,
      embedAllowedOrigins: [] as string[],
    });
  }

  const uniqueTeamIds = Array.from(new Set(verifiedEnvelopes.map(({ document }) => document.teamId)));

  const [organisationClaim, teamOriginLists] = await Promise.all([
    getOrganisationClaimByTeamId({ teamId: firstDocument.teamId }),
    Promise.all(uniqueTeamIds.map((teamId) => getEmbedAllowedOriginsForTeamId(teamId))),
  ]);

  const intersectedOrigins = intersectEmbedAllowedOrigins(teamOriginLists);
  // Pass a non-matching sentinel when disjoint org allowlists collide so postEmbedParentMessage fails closed.
  const embedAllowedOrigins = intersectedOrigins.blocked ? ['https://blocked.invalid'] : intersectedOrigins.origins;

  const allowWhitelabelling = organisationClaim.flags.embedSigningWhiteLabel;
  const hidePoweredBy = organisationClaim.flags.hidePoweredBy;

  fireAndForget(async () => {
    const team = await prisma.team.findFirst({
      where: {
        id: firstDocument.teamId,
      },
      select: {
        organisationId: true,
      },
    });

    captureServerEvent({
      event: 'App: Embed Session Started',
      userId: user?.id,
      organisationId: team?.organisationId,
      teamId: firstDocument.teamId,
      properties: {
        type: 'signing',
        version: 'v1',
        envelopeId: firstDocument.envelopeId,
      },
    });
  });

  return superLoaderJson({
    pendingOtpGate: null,
    envelopes: verifiedEnvelopes,
    user,
    hidePoweredBy,
    allowWhitelabelling,
    hasUnsupportedTspEnvelope,
    hasUnsupportedEnvelopeVersion,
    embedAllowedOrigins,
  });
}

export default function MultisignPage() {
  const {
    pendingOtpGate,
    envelopes,
    user,
    hidePoweredBy,
    allowWhitelabelling,
    hasUnsupportedTspEnvelope,
    hasUnsupportedEnvelopeVersion,
    embedAllowedOrigins,
  } = useSuperLoaderData<typeof loader>();

  const revalidator = useRevalidator();

  const [selectedDocument, setSelectedDocument] = useState<(typeof envelopes)[number]['document'] | null>(null);

  // Additional state for embed functionality
  const [hasFinishedInit, setHasFinishedInit] = useState(false);
  const [isNameLocked, setIsNameLocked] = useState(false);
  const [allowDocumentRejection, setAllowDocumentRejection] = useState(false);
  const [showOtherRecipientsCompletedFields, setShowOtherRecipientsCompletedFields] = useState(false);
  const [embedFullName, setEmbedFullName] = useState('');

  // Check if all documents are completed
  const isCompleted =
    !pendingOtpGate &&
    envelopes.length > 0 &&
    envelopes.every((envelope) => envelope.recipient.signingStatus === SigningStatus.SIGNED);

  const selectedRecipient = selectedDocument
    ? envelopes.find((e) => e.document.id === selectedDocument.id)?.recipient
    : null;

  const onSelectDocument = (document: (typeof envelopes)[number]['document']) => {
    setSelectedDocument(document);
  };

  const onBackToDocumentList = () => {
    setSelectedDocument(null);
    // Revalidate to fetch fresh data when returning to document list
    void revalidator.revalidate();
  };

  const onDocumentCompleted = (data: { token: string; documentId: number; recipientId: number }) => {
    postEmbedParentMessage(
      {
        action: 'document-completed',
        data: {
          token: data.token,
          documentId: data.documentId,
          recipientId: data.recipientId,
        },
      },
      embedAllowedOrigins,
    );
  };

  const onDocumentRejected = (data: { token: string; documentId: number; recipientId: number; reason: string }) => {
    postEmbedParentMessage(
      {
        action: 'document-rejected',
        data: {
          token: data.token,
          documentId: data.documentId,
          recipientId: data.recipientId,
          reason: data.reason,
        },
      },
      embedAllowedOrigins,
    );
  };

  const onDocumentError = () => {
    postEmbedParentMessage(
      {
        action: 'document-error',
        data: null,
      },
      embedAllowedOrigins,
    );
  };

  const onDocumentReady = () => {
    postEmbedParentMessage(
      {
        action: 'document-ready',
        data: null,
      },
      embedAllowedOrigins,
    );
  };

  const onAllDocumentsCompleted = () => {
    postEmbedParentMessage(
      {
        action: 'all-documents-completed',
        data: {
          documents: envelopes.map((envelope) => ({
            token: envelope.recipient.token,
            documentId: envelope.document.id,
            recipientId: envelope.recipient.id,
            action:
              envelope.recipient.signingStatus === SigningStatus.SIGNED ? 'document-completed' : 'document-rejected',
            reason:
              envelope.recipient.signingStatus === SigningStatus.REJECTED
                ? envelope.recipient.rejectionReason
                : undefined,
          })),
        },
      },
      embedAllowedOrigins,
    );
  };

  useEffect(() => {
    if (
      !pendingOtpGate &&
      envelopes.length > 0 &&
      envelopes.every((envelope) => envelope.recipient.signingStatus !== SigningStatus.NOT_SIGNED)
    ) {
      onAllDocumentsCompleted();
    }
  }, [envelopes, pendingOtpGate]);

  useLayoutEffect(() => {
    if (pendingOtpGate) {
      return;
    }

    const hash = window.location.hash.slice(1);

    try {
      const data = ZSignDocumentEmbedDataSchema.parse(JSON.parse(decodeURIComponent(atob(hash))));

      if (!isCompleted && data.name) {
        setEmbedFullName(data.name);
      }

      // Since a recipient can be provided a name we can lock it without requiring
      // a to be provided by the parent application, unlike direct templates.
      setIsNameLocked(!!data.lockName);
      setAllowDocumentRejection(!!data.allowDocumentRejection);
      setShowOtherRecipientsCompletedFields(!!data.showOtherRecipientsCompletedFields);

      if (data.darkModeDisabled) {
        document.documentElement.classList.add('dark-mode-disabled');
      }

      if (allowWhitelabelling) {
        injectCss({
          css: data.css,
          cssVars: data.cssVars,
        });
      }
    } catch (err) {
      console.error(err);
    }

    setHasFinishedInit(true);
  }, [pendingOtpGate, allowWhitelabelling, isCompleted]);

  if (pendingOtpGate) {
    return (
      <div className="p-4">
        <DocumentSigningOtpGate
          key={pendingOtpGate.token}
          token={pendingOtpGate.token}
          email={pendingOtpGate.email}
          requiredAccessAuth={pendingOtpGate.requiredAccessAuth}
        />
        <AppFooter />
      </div>
    );
  }

  if (hasUnsupportedTspEnvelope) {
    return (
      <div className="flex min-h-[100dvh] w-full flex-col items-center justify-center p-4">
        <Alert variant="destructive" className="w-full max-w-md">
          <AlertDescription>
            <Trans>Qualified electronic signatures are not supported in this embed.</Trans>
          </AlertDescription>
        </Alert>
        <AppFooter />
      </div>
    );
  }

  if (hasUnsupportedEnvelopeVersion) {
    return (
      <div className="flex min-h-[100dvh] w-full flex-col items-center justify-center p-4">
        <Alert variant="destructive" className="w-full max-w-md">
          <AlertDescription>
            <Trans>Envelopes are not supported in this embed.</Trans>
          </AlertDescription>
        </Alert>
        <AppFooter />
      </div>
    );
  }

  // If a document is selected, show the signing view
  if (selectedDocument && selectedRecipient) {
    // Determine the full name to use - prioritize embed data, then user name, then recipient name
    const fullNameToUse =
      embedFullName || (user?.email === selectedRecipient.email ? user?.name : selectedRecipient.name) || '';

    return (
      <div className="p-4">
        <DocumentSigningProvider
          email={selectedRecipient.email}
          fullName={fullNameToUse}
          signature={user?.email === selectedRecipient.email ? user?.signature : undefined}
          typedSignatureEnabled={selectedDocument.documentMeta?.typedSignatureEnabled}
          uploadSignatureEnabled={selectedDocument.documentMeta?.uploadSignatureEnabled}
          drawSignatureEnabled={selectedDocument.documentMeta?.drawSignatureEnabled}
        >
          <DocumentSigningAuthProvider
            documentAuthOptions={selectedDocument.authOptions}
            recipient={selectedRecipient}
            user={user}
          >
            <DocumentSigningRecipientProvider recipient={selectedRecipient} targetSigner={null}>
              <MultiSignDocumentSigningView
                token={selectedRecipient.token}
                recipientId={selectedRecipient.id}
                recipientSigningStatus={selectedRecipient.signingStatus}
                onBack={onBackToDocumentList}
                onDocumentCompleted={onDocumentCompleted}
                onDocumentRejected={onDocumentRejected}
                onDocumentError={onDocumentError}
                onDocumentReady={onDocumentReady}
                isNameLocked={isNameLocked}
                allowDocumentRejection={allowDocumentRejection}
              />
            </DocumentSigningRecipientProvider>
          </DocumentSigningAuthProvider>
        </DocumentSigningProvider>
        <AppFooter />
      </div>
    );
  }

  // Otherwise, show the document list
  return (
    <div className="p-4">
      <MultiSignDocumentList envelopes={envelopes} onDocumentSelect={onSelectDocument} />
      <AppFooter />
    </div>
  );
}
