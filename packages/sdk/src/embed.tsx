import type { CSSProperties } from 'react';
import { useEffect, useMemo, useRef } from 'react';

import {
  buildEmbedAuthoringUrl,
  buildEmbedSigningUrl,
  type EmbedAuthoringOptions,
  type EmbedSigningOptions,
  parseEmbedParentMessage,
} from './embed-protocol';

export type DocumensoEmbedSignProps = {
  host: string;
  token: string;
  clientUserId?: string;
  options?: EmbedSigningOptions;
  allowLocalhost?: boolean;
  className?: string;
  style?: CSSProperties;
  title?: string;
  onDocumentReady?: () => void;
  onDocumentCompleted?: (data: {
    token: string;
    documentId: number;
    envelopeId: string;
    recipientId: number;
    handoffToken?: string | null;
  }) => void;
  onDocumentRejected?: (data: {
    token: string;
    documentId: number;
    envelopeId: string;
    recipientId: number;
    reason?: string;
  }) => void;
  onDocumentError?: (data: unknown) => void;
  onFieldSigned?: (data: { fieldId?: number; value?: string; isBase64?: boolean }) => void;
  onFieldUnsigned?: (data: { fieldId?: number }) => void;
  onRecipientExpired?: () => void;
  onWaitingForTurn?: () => void;
  onSenderDisabled?: () => void;
  onUntrustedOriginMessage?: (receivedOrigin: string) => void;
};

/**
 * Origin-locked embedded signing iframe component for Conduitt & Eigenn workspaces.
 * Rejects any postMessage whose `event.origin` does not match `host` or whose
 * `event.source` does not match the mounted iframe's `contentWindow`.
 */
export const DocumensoEmbedSign = ({
  host,
  token,
  clientUserId,
  options,
  allowLocalhost,
  className,
  style,
  title = 'Documenso Embedded Signing',
  onDocumentReady,
  onDocumentCompleted,
  onDocumentRejected,
  onDocumentError,
  onFieldSigned,
  onFieldUnsigned,
  onRecipientExpired,
  onWaitingForTurn,
  onSenderDisabled,
  onUntrustedOriginMessage,
}: DocumensoEmbedSignProps) => {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const callbacksRef = useRef({
    onDocumentReady,
    onDocumentCompleted,
    onDocumentRejected,
    onDocumentError,
    onFieldSigned,
    onFieldUnsigned,
    onRecipientExpired,
    onWaitingForTurn,
    onSenderDisabled,
    onUntrustedOriginMessage,
  });

  callbacksRef.current = {
    onDocumentReady,
    onDocumentCompleted,
    onDocumentRejected,
    onDocumentError,
    onFieldSigned,
    onFieldUnsigned,
    onRecipientExpired,
    onWaitingForTurn,
    onSenderDisabled,
    onUntrustedOriginMessage,
  };

  const optionsKey = JSON.stringify(options ?? {});

  const { src, expectedOrigin } = useMemo(
    () =>
      buildEmbedSigningUrl({
        host,
        token,
        clientUserId,
        options,
        allowLocalhost,
      }),
    [host, token, clientUserId, optionsKey, allowLocalhost],
  );

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const parsed = parseEmbedParentMessage({
        origin: event.origin,
        data: event.data,
        source: event.source,
        expectedOrigin,
        expectedSource: iframeRef.current?.contentWindow ?? undefined,
      });

      if (parsed.kind === 'untrusted_origin') {
        callbacksRef.current.onUntrustedOriginMessage?.(parsed.receivedOrigin);
        return;
      }

      if (parsed.kind !== 'signing') {
        return;
      }

      const msg = parsed.message;

      switch (msg.action) {
        case 'document-ready':
          callbacksRef.current.onDocumentReady?.();
          break;
        case 'document-completed':
          callbacksRef.current.onDocumentCompleted?.(msg.data);
          break;
        case 'document-rejected':
          callbacksRef.current.onDocumentRejected?.(msg.data);
          break;
        case 'document-error':
          callbacksRef.current.onDocumentError?.(msg.data);
          break;
        case 'field-signed':
          callbacksRef.current.onFieldSigned?.(msg.data);
          break;
        case 'field-unsigned':
          callbacksRef.current.onFieldUnsigned?.(msg.data);
          break;
        case 'recipient-expired':
          callbacksRef.current.onRecipientExpired?.();
          break;
        case 'document-waiting-for-turn':
          callbacksRef.current.onWaitingForTurn?.();
          break;
        case 'sender-disabled':
          callbacksRef.current.onSenderDisabled?.();
          break;
        default:
          break;
      }
    };

    window.addEventListener('message', handleMessage);

    return () => {
      window.removeEventListener('message', handleMessage);
    };
  }, [expectedOrigin]);

  return (
    <iframe
      ref={iframeRef}
      src={src}
      title={title}
      className={className}
      style={{
        width: '100%',
        height: '100%',
        border: 0,
        ...style,
      }}
      referrerPolicy="strict-origin-when-cross-origin"
      allow="clipboard-write"
    />
  );
};

export type DocumensoEmbedAuthoringProps = {
  host: string;
  presignToken: string;
  mode: 'create' | 'edit';
  envelopeId?: string;
  options?: EmbedAuthoringOptions;
  allowLocalhost?: boolean;
  className?: string;
  style?: CSSProperties;
  title?: string;
  onEnvelopeCreated?: (data: { envelopeId: string; externalId?: string | null }) => void;
  onEnvelopeUpdated?: (data: { envelopeId: string; externalId?: string | null }) => void;
  onUntrustedOriginMessage?: (receivedOrigin: string) => void;
};

/**
 * Origin-locked embedded V2 envelope authoring iframe component (`create` or `edit`)
 * for Conduitt & Eigenn workspaces.
 */
export const DocumensoEmbedAuthoring = ({
  host,
  presignToken,
  mode,
  envelopeId,
  options,
  allowLocalhost,
  className,
  style,
  title = 'Documenso Embedded Authoring',
  onEnvelopeCreated,
  onEnvelopeUpdated,
  onUntrustedOriginMessage,
}: DocumensoEmbedAuthoringProps) => {
  const iframeRef = useRef<HTMLIFrameElement | null>(null);
  const callbacksRef = useRef({
    onEnvelopeCreated,
    onEnvelopeUpdated,
    onUntrustedOriginMessage,
  });

  callbacksRef.current = {
    onEnvelopeCreated,
    onEnvelopeUpdated,
    onUntrustedOriginMessage,
  };

  const optionsKey = JSON.stringify(options ?? {});

  const { src, expectedOrigin } = useMemo(
    () =>
      buildEmbedAuthoringUrl({
        host,
        presignToken,
        mode,
        envelopeId,
        options,
        allowLocalhost,
      }),
    [host, presignToken, mode, envelopeId, optionsKey, allowLocalhost],
  );

  useEffect(() => {
    const handleMessage = (event: MessageEvent) => {
      const parsed = parseEmbedParentMessage({
        origin: event.origin,
        data: event.data,
        source: event.source,
        expectedOrigin,
        expectedSource: iframeRef.current?.contentWindow ?? undefined,
      });

      if (parsed.kind === 'untrusted_origin') {
        callbacksRef.current.onUntrustedOriginMessage?.(parsed.receivedOrigin);
        return;
      }

      if (parsed.kind !== 'authoring') {
        return;
      }

      if (parsed.message.type === 'envelope-created') {
        callbacksRef.current.onEnvelopeCreated?.({
          envelopeId: parsed.message.envelopeId,
          externalId: parsed.message.externalId,
        });
      } else if (parsed.message.type === 'envelope-updated') {
        callbacksRef.current.onEnvelopeUpdated?.({
          envelopeId: parsed.message.envelopeId,
          externalId: parsed.message.externalId,
        });
      }
    };

    window.addEventListener('message', handleMessage);

    return () => {
      window.removeEventListener('message', handleMessage);
    };
  }, [expectedOrigin]);

  return (
    <iframe
      ref={iframeRef}
      src={src}
      title={title}
      className={className}
      style={{
        width: '100%',
        height: '100%',
        border: 0,
        ...style,
      }}
      referrerPolicy="strict-origin-when-cross-origin"
      allow="clipboard-write"
    />
  );
};
