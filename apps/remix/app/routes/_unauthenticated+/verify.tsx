import { formatPath } from '@documenso/lib/constants/app';
import { publicVerifyRateLimit } from '@documenso/lib/server-only/rate-limit/rate-limits';
import { ZEnvelopeSealProofSchema } from '@documenso/lib/types/seal-proof';
import { extractRequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { prisma } from '@documenso/prisma';
import { Button } from '@documenso/ui/primitives/button';
import { Input } from '@documenso/ui/primitives/input';
import { Trans, useLingui } from '@lingui/react/macro';
import { CheckCircle2Icon, FileCheck2Icon, LockIcon, ShieldAlertIcon, UploadCloudIcon } from 'lucide-react';
import { useState } from 'react';
import { data } from 'react-router';

import type { Route } from './+types/verify';

type PublicVerifyApiResponse =
  | {
      verified: true;
      sha256: string;
      envelopeUuid: string;
      completedAt: string;
      aatlCertThumbprint: string | null;
      tsaSerial: string | null;
      tsaUrl: string | null;
      signerCount: number;
      status: string;
    }
  | {
      verified: false;
      sha256: string;
      envelopeUuid: null;
      completedAt: null;
      aatlCertThumbprint: null;
      tsaSerial: null;
      tsaUrl: null;
      signerCount: 0;
      status: null;
    };

export function headers({ loaderHeaders, parentHeaders }: Route.HeadersArgs) {
  const responseHeaders = new Headers(parentHeaders);
  const retryAfter = loaderHeaders.get('Retry-After');

  if (retryAfter) {
    responseHeaders.set('Retry-After', retryAfter);
  }

  return responseHeaders;
}

/**
 * Public cryptographic verification lookup endpoint for completion certificate QR codes
 * (`/verify?id=<envelopeId>`) and client-side zero-upload SHA-256 PDF verification.
 * Returns non-sensitive seal digests and certificate thumbprints only — never exposes
 * document bytes, signer PII, or field values.
 */
export async function loader({ request }: Route.LoaderArgs) {
  const url = new URL(request.url);
  const envelopeId = url.searchParams.get('id')?.trim();

  if (!envelopeId) {
    return {
      found: false as const,
      envelopeId: null,
      proof: null,
      rateLimited: false as const,
      retryAfterSeconds: null,
    };
  }

  const metadata = extractRequestMetadata(request);
  const rateLimitResult = await publicVerifyRateLimit.check({
    ip: metadata.ipAddress ?? 'unknown',
  });

  if (rateLimitResult.isLimited) {
    const retryAfterSeconds = Math.max(1, Math.ceil((rateLimitResult.reset.getTime() - Date.now()) / 1000));

    return data(
      {
        found: false as const,
        envelopeId,
        proof: null,
        rateLimited: true as const,
        retryAfterSeconds,
      },
      {
        status: 429,
        headers: {
          'Retry-After': String(retryAfterSeconds),
        },
      },
    );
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
      rateLimited: false as const,
      retryAfterSeconds: null,
    };
  }

  const parsed = ZEnvelopeSealProofSchema.safeParse(record.proof);

  if (!parsed.success) {
    return {
      found: false as const,
      envelopeId,
      proof: null,
      rateLimited: false as const,
      retryAfterSeconds: null,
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
      tsaSerial: parsed.data.tsaSerial,
      itemCount: parsed.data.items.length,
    },
    rateLimited: false as const,
    retryAfterSeconds: null,
  };
}

const computeBrowserSha256Hex = async (file: File): Promise<string> => {
  const arrayBuffer = await file.arrayBuffer();
  const digest = await window.crypto.subtle.digest('SHA-256', arrayBuffer);
  const bytes = new Uint8Array(digest);

  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, '0')).join('');
};

export default function VerifyEnvelopeSealPage({ loaderData }: Route.ComponentProps) {
  const { found, envelopeId, proof, rateLimited, retryAfterSeconds } = loaderData;
  const { t } = useLingui();

  const [isHashing, setIsHashing] = useState(false);
  const [isDragOver, setIsDragOver] = useState(false);
  const [selectedFileName, setSelectedFileName] = useState<string | null>(null);
  const [manualHash, setManualHash] = useState('');
  const [lookupError, setLookupError] = useState<string | null>(null);
  const [verificationResult, setVerificationResult] = useState<PublicVerifyApiResponse | null>(null);

  const verifySha256Digest = async (sha256Hex: string) => {
    const normalized = sha256Hex.trim().toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(normalized)) {
      setLookupError(t`Please enter a valid 64-character SHA-256 hexadecimal hash.`);
      setVerificationResult(null);
      return;
    }

    setLookupError(null);
    setIsHashing(true);

    try {
      const response = await fetch(formatPath(`/api/v2/verify/${encodeURIComponent(normalized)}`), {
        method: 'GET',
        headers: {
          accept: 'application/json',
        },
      });

      if (!response.ok) {
        setLookupError(
          response.status === 429
            ? t`Too many verification requests. Please wait a minute and try again.`
            : t`Unable to verify document digest right now. Please try again.`,
        );
        setVerificationResult(null);
        return;
      }

      const data = (await response.json()) as PublicVerifyApiResponse;
      setVerificationResult(data);
    } catch {
      setLookupError(t`Network error while verifying digest. Please try again.`);
      setVerificationResult(null);
    } finally {
      setIsHashing(false);
    }
  };

  const handleFileSelected = async (file: File | null | undefined) => {
    if (!file) {
      return;
    }

    setSelectedFileName(file.name);
    setLookupError(null);
    setVerificationResult(null);
    setIsHashing(true);

    try {
      const digestHex = await computeBrowserSha256Hex(file);
      setManualHash(digestHex);
      await verifySha256Digest(digestHex);
    } catch {
      setLookupError(t`Could not hash the selected file in this browser.`);
      setVerificationResult(null);
      setIsHashing(false);
    }
  };

  const onDrop = (event: React.DragEvent<HTMLLabelElement>) => {
    event.preventDefault();
    setIsDragOver(false);
    const file = event.dataTransfer.files?.[0];
    void handleFileSelected(file);
  };

  const onManualSubmit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    setSelectedFileName(null);
    void verifySha256Digest(manualHash);
  };

  return (
    <div className="mx-auto flex min-h-[70vh] max-w-2xl flex-col items-center justify-center gap-6 px-4 py-12">
      <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
        <div className="mb-2 flex items-center gap-2">
          <FileCheck2Icon className="h-6 w-6 text-primary" />
          <h1 className="font-semibold text-xl">
            <Trans>Verify Sealed PDF Integrity</Trans>
          </h1>
        </div>

        <p className="mb-4 flex items-center gap-1.5 text-muted-foreground text-sm">
          <LockIcon className="h-4 w-4 shrink-0" />
          <span>
            <Trans>
              Zero-upload verification: your PDF is hashed locally in your browser using SHA-256. No file bytes ever
              leave your device.
            </Trans>
          </span>
        </p>

        <label
          htmlFor="verify-pdf-input"
          onDragOver={(event) => {
            event.preventDefault();
            setIsDragOver(true);
          }}
          onDragLeave={() => setIsDragOver(false)}
          onDrop={onDrop}
          className={`flex min-h-[140px] cursor-pointer flex-col items-center justify-center rounded-lg border-2 border-dashed p-6 text-center transition-colors focus-within:border-primary focus-within:ring-2 focus-within:ring-primary focus-within:ring-offset-2 ${
            isDragOver ? 'border-primary bg-primary/5' : 'border-muted-foreground/30 hover:border-primary/60'
          }`}
        >
          <UploadCloudIcon className="mb-2 h-8 w-8 text-muted-foreground" />
          <span className="font-medium text-sm">
            {isHashing ? (
              <Trans>Computing SHA-256 digest locally...</Trans>
            ) : (
              <Trans>Drop a sealed PDF here or click to select a file</Trans>
            )}
          </span>
          {selectedFileName && <span className="mt-1 text-muted-foreground text-xs">{selectedFileName}</span>}
          <input
            id="verify-pdf-input"
            data-testid="verify-pdf-file-input"
            type="file"
            accept="application/pdf,.pdf"
            className="sr-only"
            onChange={(event) => {
              const file = event.target.files?.[0];
              event.target.value = '';
              void handleFileSelected(file);
            }}
          />
        </label>

        <form onSubmit={onManualSubmit} className="mt-4 flex flex-col gap-2 sm:flex-row">
          <Input
            aria-label={t`SHA-256 hash`}
            placeholder={t`Or paste a 64-character SHA-256 hex digest`}
            value={manualHash}
            onChange={(event) => setManualHash(event.target.value)}
            className="min-h-11 font-mono text-xs"
          />
          <Button type="submit" disabled={isHashing} className="min-h-11 shrink-0">
            <Trans>Verify Hash</Trans>
          </Button>
        </form>

        {lookupError && (
          <div
            role="alert"
            className="mt-4 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-destructive text-sm"
          >
            {lookupError}
          </div>
        )}

        <div aria-live="polite" aria-atomic="true">
          {verificationResult && (
            <div
              role={verificationResult.verified ? 'status' : 'alert'}
              data-testid={verificationResult.verified ? 'verify-result-valid' : 'verify-result-tampered'}
              className={`mt-6 rounded-lg border p-4 ${
                verificationResult.verified
                  ? 'border-emerald-500/40 bg-emerald-500/5'
                  : 'border-destructive/40 bg-destructive/5'
              }`}
            >
              {verificationResult.verified ? (
                <>
                  <div className="mb-3 flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
                    <CheckCircle2Icon className="h-5 w-5" />
                    <h2 className="font-semibold text-base">
                      <Trans>Document Verified — Zero Tampering Detected</Trans>
                    </h2>
                  </div>
                  <dl className="space-y-2 text-sm">
                    <div>
                      <dt className="font-medium text-muted-foreground">
                        <Trans>Envelope UUID</Trans>
                      </dt>
                      <dd className="break-all font-mono text-xs">{verificationResult.envelopeUuid}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">
                        <Trans>Status</Trans>
                      </dt>
                      <dd>{verificationResult.status}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">
                        <Trans>Completed At (UTC)</Trans>
                      </dt>
                      <dd>{verificationResult.completedAt}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">
                        <Trans>Signer Count</Trans>
                      </dt>
                      <dd>{verificationResult.signerCount}</dd>
                    </div>
                    <div>
                      <dt className="font-medium text-muted-foreground">
                        <Trans>Computed Local SHA-256</Trans>
                      </dt>
                      <dd className="break-all font-mono text-xs">{verificationResult.sha256}</dd>
                    </div>
                    {verificationResult.aatlCertThumbprint && (
                      <div>
                        <dt className="font-medium text-muted-foreground">
                          <Trans>AATL Signing Certificate Thumbprint</Trans>
                        </dt>
                        <dd className="break-all font-mono text-xs">{verificationResult.aatlCertThumbprint}</dd>
                      </div>
                    )}
                    {verificationResult.tsaSerial && (
                      <div>
                        <dt className="font-medium text-muted-foreground">
                          <Trans>TSA Serial</Trans>
                        </dt>
                        <dd className="break-all font-mono text-xs">{verificationResult.tsaSerial}</dd>
                      </div>
                    )}
                    {verificationResult.tsaUrl && (
                      <div>
                        <dt className="font-medium text-muted-foreground">
                          <Trans>Timestamp Authority</Trans>
                        </dt>
                        <dd className="break-all font-mono text-xs">{verificationResult.tsaUrl}</dd>
                      </div>
                    )}
                  </dl>
                </>
              ) : (
                <div className="flex items-start gap-3 text-destructive">
                  <ShieldAlertIcon className="mt-0.5 h-5 w-5 shrink-0" />
                  <div>
                    <h2 className="font-semibold text-base">
                      <Trans>Tamper Detected or Unrecognized Document</Trans>
                    </h2>
                    <p className="mt-1 text-sm">
                      <Trans>
                        No sealed cryptographic proof matches this PDF&apos;s SHA-256 digest. Even a single modified
                        byte invalidates verification.
                      </Trans>
                    </p>
                    <p className="mt-2 break-all font-mono text-muted-foreground text-xs">
                      {verificationResult.sha256}
                    </p>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      </div>

      {envelopeId && (
        <div className="w-full rounded-xl border bg-card p-6 shadow-sm">
          {rateLimited ? (
            <div role="alert" className="flex flex-col items-center py-4 text-center">
              <ShieldAlertIcon className="mb-3 h-8 w-8 text-destructive" />
              <h2 className="font-semibold text-lg">
                <Trans>Too Many Requests</Trans>
              </h2>
              <p className="mt-1 text-muted-foreground text-sm">
                <Trans>
                  Verification lookup rate limit exceeded. Please retry in {retryAfterSeconds ?? 60} seconds.
                </Trans>
              </p>
            </div>
          ) : found && proof ? (
            <>
              <div className="mb-4 flex items-center gap-2 text-emerald-600 dark:text-emerald-400">
                <CheckCircle2Icon className="h-6 w-6" />
                <h2 className="font-semibold text-lg">
                  <Trans>Envelope Proof Record</Trans>
                </h2>
              </div>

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
            <div className="flex flex-col items-center py-4 text-center">
              <ShieldAlertIcon className="mb-3 h-8 w-8 text-muted-foreground" />
              <h2 className="font-semibold text-lg">
                <Trans>Envelope Record Not Found</Trans>
              </h2>
              <p className="mt-1 text-muted-foreground text-sm">
                <Trans>No sealed cryptographic proof was found for the provided envelope identifier.</Trans>
              </p>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
