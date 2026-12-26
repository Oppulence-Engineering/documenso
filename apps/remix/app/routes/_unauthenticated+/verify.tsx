import { ZEnvelopeSealProofSchema } from '@documenso/lib/types/seal-proof';
import { prisma } from '@documenso/prisma';
import { Trans } from '@lingui/react/macro';
import { CheckCircle2Icon, ShieldAlertIcon } from 'lucide-react';

import type { Route } from './+types/verify';

/**
 * Public cryptographic verification lookup endpoint for completion certificate QR codes
 * (`/verify?id=<envelopeId>`). Returns non-sensitive seal digests and certificate thumbprints
 * only — never exposes document bytes, signer PII, or field values.
 */
export async function loader({ request }: Route.LoaderArgs) {
  const url = new URL(request.url);
  const envelopeId = url.searchParams.get('id')?.trim();

  if (!envelopeId) {
    return {
      found: false as const,
      envelopeId: null,
      proof: null,
    };
  }

  const record = await prisma.envelopeSealProof.findUnique({
    where: {
      envelopeId,
    },
    select: {
      envelopeId: true,
      proof: true,
    },
  });

  if (!record) {
    return {
      found: false as const,
      envelopeId,
      proof: null,
    };
  }

  const parsed = ZEnvelopeSealProofSchema.safeParse(record.proof);

  if (!parsed.success) {
    return {
      found: false as const,
      envelopeId,
      proof: null,
    };
  }

  return {
    found: true as const,
    envelopeId: parsed.data.envelopeId,
    proof: {
      status: parsed.data.status,
      sealedAt: parsed.data.sealedAt,
      preSealSha256: parsed.data.preSealSha256,
      postSealSha256: parsed.data.postSealSha256,
      aatlCertThumbprint: parsed.data.aatlCertThumbprint,
      tsaUrl: parsed.data.tsaUrl,
      itemCount: parsed.data.items.length,
    },
  };
}

export default function VerifyEnvelopeSealPage({ loaderData }: Route.ComponentProps) {
  const { found, envelopeId, proof } = loaderData;

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-2xl flex-col items-center justify-center px-4 py-12">
      <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
        {found && proof ? (
          <>
            <div className="mb-4 flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
              <CheckCircle2Icon className="h-6 w-6" />
              <h1 className="font-semibold text-xl">
                <Trans>Sealed Document Proof Verified</Trans>
              </h1>
            </div>

            <p className="mb-6 text-muted-foreground text-sm">
              <Trans>
                Compare the SHA-256 checksums below against your sealed PDF and PAdES-B-LTA digital signature to confirm
                document integrity.
              </Trans>
            </p>

            <dl className="space-y-3 text-sm">
              <div>
                <dt className="font-medium text-muted-foreground">
                  <Trans>Envelope ID</Trans>
                </dt>
                <dd className="break-all font-mono">{envelopeId}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">
                  <Trans>Status</Trans>
                </dt>
                <dd>{proof.status}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">
                  <Trans>Sealed At (UTC)</Trans>
                </dt>
                <dd>{proof.sealedAt}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">
                  <Trans>Pre-Seal Document SHA-256</Trans>
                </dt>
                <dd className="break-all font-mono text-xs">{proof.preSealSha256}</dd>
              </div>
              <div>
                <dt className="font-medium text-muted-foreground">
                  <Trans>Post-Seal PDF SHA-256</Trans>
                </dt>
                <dd className="break-all font-mono text-xs">{proof.postSealSha256}</dd>
              </div>
              {proof.aatlCertThumbprint && (
                <div>
                  <dt className="font-medium text-muted-foreground">
                    <Trans>Signing Certificate SHA-256 Thumbprint</Trans>
                  </dt>
                  <dd className="break-all font-mono text-xs">{proof.aatlCertThumbprint}</dd>
                </div>
              )}
              {proof.tsaUrl && (
                <div>
                  <dt className="font-medium text-muted-foreground">
                    <Trans>Timestamp Authority</Trans>
                  </dt>
                  <dd className="break-all font-mono text-xs">{proof.tsaUrl}</dd>
                </div>
              )}
            </dl>
          </>
        ) : (
          <div className="flex flex-col items-center py-6 text-center">
            <ShieldAlertIcon className="mb-3 h-10 w-10 text-muted-foreground" />
            <h1 className="font-semibold text-xl">
              <Trans>Verification Record Not Found</Trans>
            </h1>
            <p className="mt-2 text-muted-foreground text-sm">
              <Trans>No sealed cryptographic proof was found for the provided envelope identifier.</Trans>
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
