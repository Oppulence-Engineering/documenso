const isLocalhostHost = (hostname: string): boolean => {
  return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]';
};

/**
 * Validates and normalizes the trusted Documenso embed host origin.
 * Requires `https://` in production (`http://localhost:*` permitted only when `allowLocalhost` is true).
 * Never accepts wildcards, credentials, paths, or query strings.
 */
export const normalizeEmbedHostOrigin = (rawHost: string, options: { allowLocalhost?: boolean } = {}): string => {
  const allowLocalhost =
    options.allowLocalhost ?? (typeof process !== 'undefined' && process.env.NODE_ENV !== 'production');
  const trimmed = rawHost.trim();

  if (!trimmed || /[\s;,'"*]/.test(trimmed)) {
    throw new Error(`Invalid Documenso embed host origin: "${rawHost}"`);
  }

  let parsed: URL;

  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid Documenso embed host URL: "${rawHost}"`);
  }

  if (parsed.username || parsed.password) {
    throw new Error('Documenso embed host must not contain credentials');
  }

  if (parsed.protocol === 'https:') {
    return parsed.origin;
  }

  if (parsed.protocol === 'http:' && allowLocalhost && isLocalhostHost(parsed.hostname)) {
    return parsed.origin;
  }

  throw new Error(`Documenso embed host must use https:// (received "${parsed.protocol}")`);
};

const encodeBase64Ascii = (ascii: string): string => {
  if (typeof btoa === 'function') {
    return btoa(ascii);
  }

  return Buffer.from(ascii, 'utf8').toString('base64');
};

export const encodeEmbedHashPayload = (payload: Record<string, unknown>): string => {
  const cleaned: Record<string, unknown> = {};

  for (const [key, value] of Object.entries(payload)) {
    if (value !== undefined) {
      cleaned[key] = value;
    }
  }

  return encodeBase64Ascii(encodeURIComponent(JSON.stringify(cleaned)));
};

export type EmbedThemeOptions = {
  darkModeDisabled?: boolean;
  css?: string;
  cssVars?: Record<string, string>;
  language?: string;
};

export type EmbedSigningOptions = EmbedThemeOptions & {
  name?: string;
  lockName?: boolean;
  email?: string;
  lockEmail?: boolean;
  allowDocumentRejection?: boolean;
  allowDownloadPDF?: boolean;
  showOtherRecipientsCompletedFields?: boolean;
};

export type EmbedAuthoringOptions = EmbedThemeOptions & {
  externalId?: string;
  type?: 'DOCUMENT' | 'TEMPLATE';
  folderId?: string;
  onlyEditFields?: boolean;
  features?: Record<string, unknown>;
  user?: {
    name?: string;
    email?: string;
  };
};

export const buildEmbedSigningUrl = ({
  host,
  token,
  clientUserId,
  options,
  allowLocalhost,
}: {
  host: string;
  token: string;
  clientUserId?: string;
  options?: EmbedSigningOptions;
  allowLocalhost?: boolean;
}): { src: string; expectedOrigin: string } => {
  const expectedOrigin = normalizeEmbedHostOrigin(host, { allowLocalhost });
  const trimmedToken = token.trim();

  if (!trimmedToken) {
    throw new Error('Signing token is required to build embed signing URL');
  }

  const url = new URL(`/embed/sign/${encodeURIComponent(trimmedToken)}`, expectedOrigin);

  if (clientUserId) {
    url.searchParams.set('clientUserId', clientUserId);
  }

  if (options && Object.keys(options).length > 0) {
    url.hash = encodeEmbedHashPayload(options as Record<string, unknown>);
  }

  return {
    src: url.toString(),
    expectedOrigin,
  };
};

export const buildEmbedAuthoringUrl = ({
  host,
  presignToken,
  mode,
  envelopeId,
  options,
  allowLocalhost,
}: {
  host: string;
  presignToken: string;
  mode: 'create' | 'edit';
  envelopeId?: string;
  options?: EmbedAuthoringOptions;
  allowLocalhost?: boolean;
}): { src: string; expectedOrigin: string } => {
  const expectedOrigin = normalizeEmbedHostOrigin(host, { allowLocalhost });
  const trimmedToken = presignToken.trim();

  if (!trimmedToken) {
    throw new Error('Presign token is required to build embed authoring URL');
  }

  if (mode === 'edit' && (!envelopeId || !envelopeId.startsWith('envelope_'))) {
    throw new Error('A valid envelopeId (starting with "envelope_") is required for edit mode');
  }

  const pathname =
    mode === 'create'
      ? '/embed/v2/authoring/envelope/create'
      : `/embed/v2/authoring/envelope/edit/${encodeURIComponent(envelopeId as string)}`;

  const url = new URL(pathname, expectedOrigin);
  url.searchParams.set('token', trimmedToken);

  const hashPayload: Record<string, unknown> = {
    type: mode === 'create' ? (options?.type ?? 'DOCUMENT') : undefined,
    ...(options ?? {}),
  };

  url.hash = encodeEmbedHashPayload(hashPayload);

  return {
    src: url.toString(),
    expectedOrigin,
  };
};

export type EmbedSigningParentMessage =
  | { action: 'document-ready'; data: null }
  | {
      action: 'document-completed';
      data: {
        token: string;
        documentId: number;
        envelopeId: string;
        recipientId: number;
        handoffToken?: string | null;
      };
    }
  | {
      action: 'document-rejected';
      data: { token: string; documentId: number; envelopeId: string; recipientId: number; reason?: string };
    }
  | { action: 'document-error'; data: unknown }
  | { action: 'field-signed'; data: { fieldId?: number; value?: string; isBase64?: boolean } }
  | { action: 'field-unsigned'; data: { fieldId?: number } }
  | { action: 'recipient-expired'; data: unknown }
  | { action: 'document-waiting-for-turn'; data: unknown }
  | { action: 'sender-disabled'; data: unknown }
  | { action: 'all-documents-completed'; data: unknown };

export type EmbedAuthoringParentMessage =
  | { type: 'envelope-created'; envelopeId: string; externalId?: string | null }
  | { type: 'envelope-updated'; envelopeId: string; externalId?: string | null };

export type ParsedEmbedParentMessage =
  | { kind: 'signing'; message: EmbedSigningParentMessage }
  | { kind: 'authoring'; message: EmbedAuthoringParentMessage }
  | { kind: 'untrusted_origin'; receivedOrigin: string }
  | { kind: 'ignored' };

const KNOWN_SIGNING_ACTIONS = new Set([
  'document-ready',
  'document-completed',
  'document-rejected',
  'document-error',
  'field-signed',
  'field-unsigned',
  'recipient-expired',
  'document-waiting-for-turn',
  'sender-disabled',
  'all-documents-completed',
]);

/**
 * Strictly validates `event.origin === expectedOrigin` (and optional iframe source window)
 * before parsing postMessage events emitted by Documenso signing/authoring iframes.
 */
export const parseEmbedParentMessage = ({
  origin,
  data,
  source,
  expectedOrigin,
  expectedSource,
}: {
  origin: string;
  data: unknown;
  source?: unknown;
  expectedOrigin: string;
  expectedSource?: unknown;
}): ParsedEmbedParentMessage => {
  if (origin !== expectedOrigin) {
    return {
      kind: 'untrusted_origin',
      receivedOrigin: origin,
    };
  }

  if (expectedSource && source !== expectedSource) {
    return { kind: 'ignored' };
  }

  if (!data || typeof data !== 'object') {
    return { kind: 'ignored' };
  }

  const record = data as Record<string, unknown>;

  if (typeof record.action === 'string' && KNOWN_SIGNING_ACTIONS.has(record.action)) {
    return {
      kind: 'signing',
      message: {
        action: record.action,
        data: record.data ?? null,
      } as EmbedSigningParentMessage,
    };
  }

  if (
    (record.type === 'envelope-created' || record.type === 'envelope-updated') &&
    typeof record.envelopeId === 'string'
  ) {
    return {
      kind: 'authoring',
      message: {
        type: record.type,
        envelopeId: record.envelopeId,
        externalId: typeof record.externalId === 'string' ? record.externalId : null,
      },
    };
  }

  return { kind: 'ignored' };
};
