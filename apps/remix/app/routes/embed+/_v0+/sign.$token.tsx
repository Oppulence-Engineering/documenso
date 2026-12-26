import { getOptionalSession } from '@documenso/auth/server/lib/utils/get-session';
import { EnvelopeRenderProvider } from '@documenso/lib/client-only/providers/envelope-render-provider';
import { IS_BILLING_ENABLED } from '@documenso/lib/constants/app';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { captureServerEvent } from '@documenso/lib/server-only/analytics/capture-server-event';
import { getDocumentAndSenderByToken } from '@documenso/lib/server-only/document/get-document-by-token';
import { verifyRecipientOtpSessionCookie } from '@documenso/lib/server-only/document/recipient-access-otp-session';
import { viewedDocument } from '@documenso/lib/server-only/document/viewed-document';
import { resolveEmbedSignature } from '@documenso/lib/server-only/embedding/resolve-embed-signature';
import { getEnvelopeForRecipientSigning } from '@documenso/lib/server-only/envelope/get-envelope-for-recipient-signing';
import { getEnvelopeRequiredAccessData } from '@documenso/lib/server-only/envelope/get-envelope-required-access-data';
import { isEnvelopeExpired } from '@documenso/lib/server-only/envelope/scheduling-policy';
import { getCompletedFieldsForToken } from '@documenso/lib/server-only/field/get-completed-fields-for-token';
import { getFieldsForToken } from '@documenso/lib/server-only/field/get-fields-for-token';
import { getOrganisationClaimByTeamId } from '@documenso/lib/server-only/organisation/get-organisation-claims';
import { getIsRecipientsTurnToSign } from '@documenso/lib/server-only/recipient/get-is-recipient-turn';
import { getRecipientByToken } from '@documenso/lib/server-only/recipient/get-recipient-by-token';
import { getRecipientsForAssistant } from '@documenso/lib/server-only/recipient/get-recipients-for-assistant';
import { assertSenderNotDisabled } from '@documenso/lib/server-only/user/assert-user-not-disabled';
import { DocumentAccessAuth } from '@documenso/lib/types/document-auth';
import { fireAndForget } from '@documenso/lib/universal/fire-and-forget';
import { isDocumentCompleted } from '@documenso/lib/utils/document';
import { extractDocumentAuthMethods } from '@documenso/lib/utils/document-auth';
import { isRecipientExpired } from '@documenso/lib/utils/recipients';
import { prisma } from '@documenso/prisma';
import { DocumentStatus, EnvelopeType, RecipientRole, SigningStatus } from '@prisma/client';
import { data } from 'react-router';
import { match } from 'ts-pattern';

import { EmbedSignDocumentV1ClientPage } from '~/components/embed/embed-document-signing-page-v1';
import { EmbedSignDocumentV2ClientPage } from '~/components/embed/embed-document-signing-page-v2';
import { DocumentSigningAuthProvider } from '~/components/general/document-signing/document-signing-auth-provider';
import { DocumentSigningProvider } from '~/components/general/document-signing/document-signing-provider';
import { EnvelopeSigningProvider } from '~/components/general/document-signing/envelope-signing-provider';
import { superLoaderJson, useSuperLoaderData } from '~/utils/super-json-loader';

import { getEmbedAllowedOriginsForTeamId } from '../../../../server/embed-csp';
import { enforceRecipientTokenPageAccess } from '../../../../server/utils/assert-recipient-page-access';
import { getOptionalLoaderContext } from '../../../../server/utils/get-loader-session';
import type { Route } from './+types/sign.$token';

async function handleV1Loader({ params, request }: Route.LoaderArgs) {
  const { requestMetadata } = getOptionalLoaderContext();

  const { searchParams } = new URL(request.url);

  if (!params.token) {
    throw new Response('Not found', { status: 404 });
  }

  const token = params.token;

  const { user } = await getOptionalSession(request);

  const [document, fields, recipient, completedFields] = await Promise.all([
    getDocumentAndSenderByToken({
      token,
      userId: user?.id,
      requireAccessAuth: false,
    }).catch(() => null),
    getFieldsForToken({ token }),
    getRecipientByToken({ token }).catch(() => null),
    getCompletedFieldsForToken({ token }).catch(() => []),
  ]);

  // `document.directLink` is always available but we're doing this to
  // satisfy the type checker.
  if (!document || !recipient) {
    throw new Response('Not found', { status: 404 });
  }

  const [organisationClaim, embedAllowedOrigins] = await Promise.all([
    getOrganisationClaimByTeamId({ teamId: document.teamId }),
    getEmbedAllowedOriginsForTeamId(document.teamId),
  ]);

  const allowEmbedSigningWhitelabel = organisationClaim.flags.embedSigningWhiteLabel;
  const hidePoweredBy = organisationClaim.flags.hidePoweredBy;

  // TODO: Make this more robust, we need to ensure the owner is either
  // TODO: the member of a team that has an active subscription, is an early
  // TODO: adopter or is an enterprise user.
  if (IS_BILLING_ENABLED() && !organisationClaim.flags.embedSigning) {
    throw data(
      {
        type: 'embed-paywall',
      },
      {
        status: 403,
      },
    );
  }

  const isCompleted = recipient.signingStatus === SigningStatus.SIGNED || isDocumentCompleted(document.status);
  const isRejected = recipient.signingStatus === SigningStatus.REJECTED;
  const hasRecipientActioned = isCompleted || isRejected;

  if (!hasRecipientActioned && (isEnvelopeExpired(document) || isRecipientExpired(recipient))) {
    throw data(
      {
        type: 'embed-recipient-expired',
        embedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  const isRecipientsTurnToSign = hasRecipientActioned || (await getIsRecipientsTurnToSign({ token }));

  if (!isRecipientsTurnToSign) {
    throw data(
      {
        type: 'embed-waiting-for-turn',
        embedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: document.authOptions,
    recipientAuth: recipient.authOptions,
  });

  const isTerminalRecipient =
    document.status !== DocumentStatus.PENDING ||
    hasRecipientActioned ||
    isEnvelopeExpired(document) ||
    isRecipientExpired(recipient);

  const effectiveAccessAuth = isTerminalRecipient
    ? derivedRecipientAccessAuth.map((method) =>
        method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH ? DocumentAccessAuth.TWO_FACTOR_AUTH : method,
      )
    : derivedRecipientAccessAuth;

  const hasVerifiedOtpSession = verifyRecipientOtpSessionCookie({
    cookieHeader: request.headers.get('cookie'),
    envelopeId: document.envelopeId,
    recipientId: recipient.id,
    recipientToken: token,
  });

  const isAccessAuthValid = derivedRecipientAccessAuth.every((accesssAuth) =>
    match(accesssAuth)
      .with(DocumentAccessAuth.ACCOUNT, () => user && user.email === recipient.email)
      .with(
        DocumentAccessAuth.TWO_FACTOR_AUTH,
        DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
        () => hasVerifiedOtpSession,
      )
      .exhaustive(),
  );

  if (!isAccessAuthValid) {
    const requiresAccess2FA =
      !hasVerifiedOtpSession &&
      effectiveAccessAuth.some(
        (method) =>
          method === DocumentAccessAuth.TWO_FACTOR_AUTH || method === DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH,
      );

    if (requiresAccess2FA) {
      throw data(
        {
          type: 'embed-otp-required',
          token,
          email: recipient.email,
          requiredAccessAuth: effectiveAccessAuth,
        },
        {
          status: 403,
        },
      );
    }

    throw data(
      {
        type: 'embed-authentication-required',
        email: recipient.email,
      },
      {
        status: 401,
      },
    );
  }

  await viewedDocument({
    token,
    requestMetadata,
    recipientAccessAuth: derivedRecipientAccessAuth,
  });

  const allRecipients =
    recipient.role === RecipientRole.ASSISTANT
      ? await getRecipientsForAssistant({
          token,
        })
      : [];

  let clientUserId: string | null = null;
  let persistedSignature: string | null = null;

  if (!hasRecipientActioned) {
    const resolved = await resolveEmbedSignature({
      clientUserId: searchParams.get('clientUserId'),
      teamId: document.teamId,
      recipientEmail: recipient.email,
      claimFlags: organisationClaim.flags,
    });

    clientUserId = resolved?.clientUserId ?? null;
    persistedSignature = resolved?.persistedSignature ?? null;
  }

  fireAndForget(async () => {
    const team = await prisma.team.findFirst({
      where: {
        id: document.teamId,
      },
      select: {
        organisationId: true,
      },
    });

    captureServerEvent({
      event: 'App: Embed Session Started',
      userId: user?.id,
      organisationId: team?.organisationId,
      teamId: document.teamId,
      properties: {
        type: 'signing',
        version: 'v0',
        recipientId: recipient.id,
        envelopeId: document.envelopeId,
      },
    });
  });

  return {
    token,
    user,
    document,
    allRecipients,
    recipient,
    fields,
    completedFields,
    isCompleted,
    isRejected,
    hidePoweredBy,
    allowEmbedSigningWhitelabel,
    clientUserId,
    persistedSignature,
    embedAllowedOrigins,
  };
}

async function handleV2Loader({ params, request }: Route.LoaderArgs) {
  const { requestMetadata } = getOptionalLoaderContext();

  const { searchParams } = new URL(request.url);

  if (!params.token) {
    throw new Response('Not found', { status: 404 });
  }

  const token = params.token;

  const { user } = await getOptionalSession(request);

  const recipientLookup = await prisma.recipient.findFirst({
    where: {
      token,
      envelope: {
        type: EnvelopeType.DOCUMENT,
        status: {
          not: DocumentStatus.DRAFT,
        },
      },
    },
    select: {
      id: true,
      envelopeId: true,
      signingStatus: true,
      expiresAt: true,
      envelope: {
        select: {
          teamId: true,
          status: true,
          expiresAt: true,
        },
      },
    },
  });

  if (!recipientLookup) {
    throw new Response('Not Found', { status: 404 });
  }

  const [preAuthOrgClaim, preAuthEmbedAllowedOrigins] = await Promise.all([
    getOrganisationClaimByTeamId({ teamId: recipientLookup.envelope.teamId }),
    getEmbedAllowedOriginsForTeamId(recipientLookup.envelope.teamId),
  ]);

  if (IS_BILLING_ENABLED() && !preAuthOrgClaim.flags.embedSigning) {
    throw data(
      {
        type: 'embed-paywall',
      },
      {
        status: 403,
      },
    );
  }

  const hasRecipientActioned =
    recipientLookup.signingStatus === SigningStatus.SIGNED || recipientLookup.signingStatus === SigningStatus.REJECTED;

  if (!hasRecipientActioned && (isEnvelopeExpired(recipientLookup.envelope) || isRecipientExpired(recipientLookup))) {
    throw data(
      {
        type: 'embed-recipient-expired',
        embedAllowedOrigins: preAuthEmbedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  const isRecipientsTurnBeforeAuth = hasRecipientActioned || (await getIsRecipientsTurnToSign({ token }));

  if (!isRecipientsTurnBeforeAuth) {
    throw data(
      {
        type: 'embed-waiting-for-turn',
        embedAllowedOrigins: preAuthEmbedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  const hasVerifiedAccess2FASession = verifyRecipientOtpSessionCookie({
    cookieHeader: request.headers.get('cookie'),
    envelopeId: recipientLookup.envelopeId,
    recipientId: recipientLookup.id,
    recipientToken: token,
  });

  const envelopeForSigning = await getEnvelopeForRecipientSigning({
    token,
    userId: user?.id,
    hasVerifiedAccess2FASession,
  })
    .then((envelopeForSigning) => {
      return {
        isDocumentAccessValid: true,
        ...envelopeForSigning,
      } as const;
    })
    .catch(async (e) => {
      const error = AppError.parseError(e);

      if (error.code === AppErrorCode.UNAUTHORIZED) {
        const requiredAccessData = await getEnvelopeRequiredAccessData({
          token,
          hasVerifiedAccess2FASession,
        });

        return {
          isDocumentAccessValid: false,
          ...requiredAccessData,
        } as const;
      }

      throw new Response('Not Found', { status: 404 });
    });

  if (!envelopeForSigning.isDocumentAccessValid) {
    if (envelopeForSigning.requiresAccess2FA) {
      throw data(
        {
          type: 'embed-otp-required',
          token,
          email: envelopeForSigning.recipientEmail,
          requiredAccessAuth: envelopeForSigning.derivedRecipientAccessAuth,
        },
        {
          status: 403,
        },
      );
    }

    throw data(
      {
        type: 'embed-authentication-required',
        email: envelopeForSigning.recipientEmail,
      },
      {
        status: 401,
      },
    );
  }

  const { envelope, recipient, isRecipientsTurn, isExpired, isCompleted, isRejected } = envelopeForSigning;

  const [organisationClaim, embedAllowedOrigins] = await Promise.all([
    getOrganisationClaimByTeamId({ teamId: envelope.teamId }),
    getEmbedAllowedOriginsForTeamId(envelope.teamId),
  ]);

  const allowEmbedSigningWhitelabel = organisationClaim.flags.embedSigningWhiteLabel;
  const hidePoweredBy = organisationClaim.flags.hidePoweredBy;

  if (IS_BILLING_ENABLED() && !organisationClaim.flags.embedSigning) {
    throw data(
      {
        type: 'embed-paywall',
      },
      {
        status: 403,
      },
    );
  }

  if (!isCompleted && !isRejected && isExpired) {
    throw data(
      {
        type: 'embed-recipient-expired',
        embedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  if (!isRecipientsTurn) {
    throw data(
      {
        type: 'embed-waiting-for-turn',
        embedAllowedOrigins,
      },
      {
        status: 403,
      },
    );
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  const isAccessAuthValid = derivedRecipientAccessAuth.every((accesssAuth) =>
    match(accesssAuth)
      .with(DocumentAccessAuth.ACCOUNT, () => user && user.email === recipient.email)
      .with(DocumentAccessAuth.TWO_FACTOR_AUTH, DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH, () => true)
      .exhaustive(),
  );

  if (!isAccessAuthValid) {
    throw data(
      {
        type: 'embed-authentication-required',
        email: recipient.email,
      },
      {
        status: 401,
      },
    );
  }

  await viewedDocument({
    token,
    requestMetadata,
    recipientAccessAuth: derivedRecipientAccessAuth,
  }).catch(() => null);

  let clientUserId: string | null = null;
  let persistedSignature: string | null = null;

  if (!isCompleted && !isRejected) {
    const resolved = await resolveEmbedSignature({
      clientUserId: searchParams.get('clientUserId'),
      teamId: envelope.teamId,
      recipientEmail: recipient.email,
      claimFlags: organisationClaim.flags,
    });

    clientUserId = resolved?.clientUserId ?? null;
    persistedSignature = resolved?.persistedSignature ?? null;
  }

  fireAndForget(async () => {
    const team = await prisma.team.findFirst({
      where: {
        id: envelope.teamId,
      },
      select: {
        organisationId: true,
      },
    });

    captureServerEvent({
      event: 'App: Embed Session Started',
      userId: user?.id,
      organisationId: team?.organisationId,
      teamId: envelope.teamId,
      properties: {
        type: 'signing',
        version: 'v0',
        recipientId: recipient.id,
        envelopeId: envelope.id,
      },
    });
  });

  return {
    token,
    user,
    envelopeForSigning,
    hidePoweredBy,
    allowEmbedSigningWhitelabel,
    clientUserId,
    persistedSignature,
    embedAllowedOrigins,
  };
}

export async function loader(loaderArgs: Route.LoaderArgs) {
  const { token } = loaderArgs.params;

  if (!token) {
    throw new Response('Not Found', { status: 404 });
  }

  await enforceRecipientTokenPageAccess({ token, request: loaderArgs.request });

  // Only active (non-draft) document recipients may enter embedded signing;
  // template and unsent draft tokens must 404 before any sequential turn check.
  const foundRecipient = await prisma.recipient.findFirst({
    where: {
      token,
      envelope: {
        type: EnvelopeType.DOCUMENT,
        shreddedAt: null,
        status: {
          not: DocumentStatus.DRAFT,
        },
      },
    },
    select: {
      signingStatus: true,
      envelope: {
        select: {
          internalVersion: true,
          userId: true,
          teamId: true,
        },
      },
    },
  });

  if (!foundRecipient) {
    throw new Response('Not Found', { status: 404 });
  }

  if (foundRecipient.signingStatus === SigningStatus.SKIPPED_BY_CONDITION) {
    throw new Response('This recipient was skipped because the routing condition was not met.', {
      status: 403,
    });
  }

  try {
    await assertSenderNotDisabled({ userId: foundRecipient.envelope.userId });
  } catch (e) {
    if (AppError.parseError(e).code === AppErrorCode.SENDER_DISABLED) {
      const embedAllowedOrigins = await getEmbedAllowedOriginsForTeamId(foundRecipient.envelope.teamId);

      throw data(
        {
          type: 'embed-sender-disabled',
          embedAllowedOrigins,
        },
        {
          status: 403,
        },
      );
    }

    throw e;
  }

  if (foundRecipient.envelope.internalVersion === 2) {
    const payloadV2 = await handleV2Loader(loaderArgs);

    return superLoaderJson({
      version: 2,
      payload: payloadV2,
    } as const);
  }

  const payloadV1 = await handleV1Loader(loaderArgs);

  return superLoaderJson({
    version: 1,
    payload: payloadV1,
  } as const);
}

export default function EmbedSignDocumentPage() {
  const { version, payload } = useSuperLoaderData<typeof loader>();

  if (version === 1) {
    return <EmbedSignDocumentPageV1 data={payload} />;
  }

  return <EmbedSignDocumentPageV2 data={payload} />;
}

const EmbedSignDocumentPageV1 = ({ data }: { data: Awaited<ReturnType<typeof handleV1Loader>> }) => {
  const {
    token,
    user,
    document,
    allRecipients,
    recipient,
    fields,
    completedFields,
    isCompleted,
    isRejected,
    hidePoweredBy,
    allowEmbedSigningWhitelabel,
    clientUserId,
    persistedSignature,
    embedAllowedOrigins,
  } = data;

  return (
    <DocumentSigningProvider
      email={recipient.email}
      fullName={user?.email === recipient.email ? user?.name : recipient.name}
      signature={(user?.email === recipient.email ? user?.signature : undefined) || persistedSignature || undefined}
      typedSignatureEnabled={document.documentMeta?.typedSignatureEnabled}
      uploadSignatureEnabled={document.documentMeta?.uploadSignatureEnabled}
      drawSignatureEnabled={document.documentMeta?.drawSignatureEnabled}
    >
      <DocumentSigningAuthProvider documentAuthOptions={document.authOptions} recipient={recipient} user={user}>
        <EmbedSignDocumentV1ClientPage
          token={token}
          documentId={document.id}
          envelopeId={document.envelopeId}
          envelopeItems={document.envelopeItems}
          recipient={recipient}
          fields={fields}
          completedFields={completedFields}
          metadata={document.documentMeta}
          isCompleted={isCompleted}
          isRejected={isRejected}
          hidePoweredBy={hidePoweredBy}
          allowWhitelabelling={allowEmbedSigningWhitelabel}
          allRecipients={allRecipients}
          clientUserId={clientUserId}
          embedAllowedOrigins={embedAllowedOrigins}
        />
      </DocumentSigningAuthProvider>
    </DocumentSigningProvider>
  );
};

const EmbedSignDocumentPageV2 = ({ data }: { data: Awaited<ReturnType<typeof handleV2Loader>> }) => {
  const {
    token,
    user,
    envelopeForSigning,
    hidePoweredBy,
    allowEmbedSigningWhitelabel,
    clientUserId,
    persistedSignature,
    embedAllowedOrigins,
  } = data;

  const { envelope, recipient } = envelopeForSigning;

  return (
    <EnvelopeSigningProvider
      envelopeData={envelopeForSigning}
      email={recipient.email}
      fullName={user?.email === recipient.email ? user?.name : recipient.name}
      signature={(user?.email === recipient.email ? user?.signature : undefined) || persistedSignature || undefined}
    >
      <DocumentSigningAuthProvider documentAuthOptions={envelope.authOptions} recipient={recipient} user={user}>
        <EnvelopeRenderProvider
          version="current"
          envelope={envelope}
          envelopeItems={envelope.envelopeItems}
          contents={envelope.contents}
          token={token}
        >
          <EmbedSignDocumentV2ClientPage
            hidePoweredBy={hidePoweredBy}
            allowWhitelabelling={allowEmbedSigningWhitelabel}
            clientUserId={clientUserId}
            embedAllowedOrigins={embedAllowedOrigins}
          />
        </EnvelopeRenderProvider>
      </DocumentSigningAuthProvider>
    </EnvelopeSigningProvider>
  );
};
