import { verifyEmbeddingPresignToken } from '@documenso/lib/server-only/embedding-presign/verify-embedding-presign-token';
import { prisma } from '@documenso/prisma';
import { Trans } from '@lingui/react/macro';
import { CheckCircle2 } from 'lucide-react';
import { useEffect } from 'react';
import { useLoaderData, useSearchParams } from 'react-router';

import { getEmbedAllowedOriginsForTeamId } from '~/../server/embed-csp';
import { AppFooter } from '~/components/general/app-footer';
import { postEmbedParentMessage } from '~/utils/embed-post-message';

import type { Route } from './+types/authoring_.completed.create';

export const loader = async ({ request }: Route.LoaderArgs) => {
  const url = new URL(request.url);
  const token = url.searchParams.get('token');
  const templateId = url.searchParams.get('templateId');
  const documentId = url.searchParams.get('documentId');

  let embedAllowedOrigins: string[] = [];

  if (token) {
    const verified = await verifyEmbeddingPresignToken({ token }).catch(() => null);
    if (verified) {
      embedAllowedOrigins = await getEmbedAllowedOriginsForTeamId(verified.teamId);
    }
  } else {
    const secondaryId = templateId ? `template_${templateId}` : documentId ? `document_${documentId}` : null;

    if (secondaryId) {
      const envelope = await prisma.envelope.findFirst({
        where: {
          secondaryId,
        },
        select: {
          teamId: true,
        },
      });

      if (envelope) {
        embedAllowedOrigins = await getEmbedAllowedOriginsForTeamId(envelope.teamId);
      }
    }
  }

  return {
    embedAllowedOrigins,
  };
};

export default function EmbeddingAuthoringCompletedPage() {
  const { embedAllowedOrigins } = useLoaderData<typeof loader>();
  const [searchParams] = useSearchParams();

  // Get templateId and externalId from URL search params
  const templateId = searchParams.get('templateId');
  const documentId = searchParams.get('documentId');
  const externalId = searchParams.get('externalId');

  const id = Number(templateId || documentId);
  const type = templateId ? 'template' : 'document';

  // Send postMessage to parent window with the details
  useEffect(() => {
    if (!id || !window.parent || window.parent === window) {
      return;
    }

    postEmbedParentMessage(
      {
        type: `${type}-created`,
        [`${type}Id`]: id,
        externalId,
      },
      embedAllowedOrigins,
    );
  }, [id, type, externalId, embedAllowedOrigins]);

  return (
    <div className="flex min-h-[100dvh] flex-col items-center justify-center p-6 text-center">
      <div className="mx-auto w-full max-w-md">
        <CheckCircle2 className="mx-auto h-16 w-16 text-primary" />

        <h1 className="mt-6 font-bold text-2xl">
          {type === 'template' ? <Trans>Template Created</Trans> : <Trans>Document Created</Trans>}
        </h1>

        <p className="mt-2 text-muted-foreground">
          {type === 'template' ? (
            <Trans>Your template has been created successfully</Trans>
          ) : (
            <Trans>Your document has been created successfully</Trans>
          )}
        </p>
      </div>
      <AppFooter />
    </div>
  );
}
