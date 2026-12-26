import { AppError, AppErrorCode } from '../../errors/app-error';
import { env } from '../../utils/env';
import { type DetectedField, ZSubmitDetectedFieldsInputSchema } from './envelope/detect-fields/schema';

export type ZdrOpenAiCompatibleConfig = {
  baseUrl: string;
  apiKey?: string;
  model: string;
};

const DEFAULT_ZDR_MODEL = 'gpt-4o-mini';
const DEFAULT_ZDR_TIMEOUT_MS = 45_000;
const MAX_ZDR_RESPONSE_BYTES = 2 * 1024 * 1024;

const readBoundedJsonText = async (response: Response, maxBytes: number): Promise<string> => {
  const contentLength = Number(response.headers.get('content-length'));
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    await response.body?.cancel();
    throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
      message: 'ZDR AI provider response exceeded maximum allowed size',
      statusCode: 502,
    });
  }

  if (!response.body) {
    const text = await response.text();
    if (Buffer.byteLength(text, 'utf-8') > maxBytes) {
      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: 'ZDR AI provider response exceeded maximum allowed size',
        statusCode: 502,
      });
    }
    return text;
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();

      if (done) {
        break;
      }

      totalBytes += value.byteLength;

      if (totalBytes > maxBytes) {
        await reader.cancel();
        throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
          message: 'ZDR AI provider response exceeded maximum allowed size',
          statusCode: 502,
        });
      }

      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks).toString('utf-8');
};

/**
 * Explicit kill switch for `POST /api/ai/detect-fields`.
 * When `NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED="false"`, field detection returns
 * HTTP 403 and performs zero outbound AI network requests.
 */
export const isAiDetectFieldsEnabled = (
  envLookup: (key: string) => string | undefined = (key) => env(key as keyof NodeJS.ProcessEnv),
): boolean => {
  return envLookup('NEXT_PRIVATE_AI_DETECT_FIELDS_ENABLED')?.trim().toLowerCase() !== 'false';
};

/**
 * Resolves an optional env-configured OpenAI-compatible Zero-Data-Retention (ZDR)
 * vision endpoint for AI field auto-placement.
 */
export const resolveZdrOpenAiCompatibleConfig = (
  envLookup: (key: string) => string | undefined = (key) => env(key as keyof NodeJS.ProcessEnv),
): ZdrOpenAiCompatibleConfig | null => {
  const baseUrl = envLookup('NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_BASE_URL')?.trim();

  if (!baseUrl) {
    return null;
  }

  let parsed: URL;

  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error('Invalid NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_BASE_URL');
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_BASE_URL must use http or https');
  }

  return {
    baseUrl: baseUrl.replace(/\/+$/, ''),
    apiKey: envLookup('NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_API_KEY')?.trim() || undefined,
    model: envLookup('NEXT_PRIVATE_AI_OPENAI_COMPATIBLE_MODEL')?.trim() || DEFAULT_ZDR_MODEL,
  };
};

export type DetectFieldsWithZdrProviderOptions = {
  config: ZdrOpenAiCompatibleConfig;
  systemPrompt: string;
  recipientContextMessage: string;
  extraContext?: string;
  pageNumber: number;
  imageBuffer: Buffer;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
};

/**
 * Calls a Zero-Data-Retention (ZDR) OpenAI-compatible `/chat/completions` endpoint
 * with `store: false` and `X-Zero-Data-Retention: true`, validating the returned
 * JSON fields against `ZSubmitDetectedFieldsInputSchema`.
 */
export const detectFieldsWithZdrProvider = async ({
  config,
  systemPrompt,
  recipientContextMessage,
  extraContext,
  pageNumber,
  imageBuffer,
  timeoutMs = DEFAULT_ZDR_TIMEOUT_MS,
  fetchImpl,
}: DetectFieldsWithZdrProviderOptions): Promise<DetectedField[]> => {
  if (!isAiDetectFieldsEnabled()) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'AI field detection is disabled on this instance',
      statusCode: 403,
    });
  }

  const endpoint = `${config.baseUrl}/chat/completions`;
  const dataUri = `data:image/jpeg;base64,${imageBuffer.toString('base64')}`;

  const userMessages: Array<Record<string, unknown>> = [
    {
      role: 'user',
      content: recipientContextMessage,
    },
  ];

  if (extraContext?.trim()) {
    userMessages.push({
      role: 'user',
      content: `Additional context about recipients:\n${extraContext.trim()}`,
    });
  }

  userMessages.push({
    role: 'user',
    content: [
      {
        type: 'text',
        text: `Analyze document page ${pageNumber} and return a strict JSON object {"fields": [{"type": "SIGNATURE"|"INITIALS"|"NAME"|"EMAIL"|"DATE"|"TEXT"|"NUMBER"|"RADIO"|"CHECKBOX", "recipientKey": string, "box2d": [yMin, xMin, yMax, xMax], "confidence": "low"|"medium-low"|"medium"|"medium-high"|"high"}]}. Use 0-1000 normalized bounding boxes and ignore solid black rectangles.`,
      },
      {
        type: 'image_url',
        image_url: {
          url: dataUri,
        },
      },
    ],
  });

  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'x-zero-data-retention': 'true',
  };

  if (config.apiKey) {
    headers.authorization = `Bearer ${config.apiKey}`;
  }

  const requestBody = JSON.stringify({
    model: config.model,
    temperature: 0.2,
    store: false,
    response_format: {
      type: 'json_object',
    },
    messages: [
      {
        role: 'system',
        content: systemPrompt,
      },
      ...userMessages,
    ],
  });

  const controller = new AbortController();
  const timeoutHandle = setTimeout(() => controller.abort(), timeoutMs);
  const activeFetch = fetchImpl ?? fetch;

  let rawResponseText: string;

  try {
    const response = await activeFetch(endpoint, {
      method: 'POST',
      headers,
      body: requestBody,
      redirect: 'error',
      signal: controller.signal,
    });

    if (!response.ok) {
      await response.body?.cancel();
      throw new AppError(AppErrorCode.UNKNOWN_ERROR, {
        message: `ZDR AI provider returned HTTP ${response.status}`,
        statusCode: 502,
      });
    }

    rawResponseText = await readBoundedJsonText(response, MAX_ZDR_RESPONSE_BYTES);
  } finally {
    clearTimeout(timeoutHandle);
  }

  let completion: {
    choices?: Array<{
      message?: {
        content?: string | Array<{ type?: string; text?: string }> | null;
      };
    }>;
  } | null;

  try {
    completion = JSON.parse(rawResponseText) as typeof completion;
  } catch {
    return [];
  }

  const rawMessageContent = completion?.choices?.[0]?.message?.content;
  const rawContent = Array.isArray(rawMessageContent)
    ? rawMessageContent
        .map((part) => (typeof part?.text === 'string' ? part.text : ''))
        .join('')
        .trim()
    : rawMessageContent;

  if (!rawContent) {
    return [];
  }

  const cleanedContent = rawContent
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '');

  let parsedJson: unknown;

  try {
    parsedJson = JSON.parse(cleanedContent);
  } catch {
    return [];
  }

  const validated = ZSubmitDetectedFieldsInputSchema.safeParse(parsedJson);

  if (!validated.success) {
    return [];
  }

  // Drop inverted or zero-area boxes before persistence so malformed LLM output cannot abort the batch.
  return (validated.data.fields ?? []).filter((field) => {
    const [yMin, xMin, yMax, xMax] = field.box2d;
    return yMax > yMin && xMax > xMin;
  });
};
