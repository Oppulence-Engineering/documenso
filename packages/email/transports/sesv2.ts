import {
  type Attachment,
  type MessageHeader,
  type MessageTag,
  SESv2Client,
  SendEmailCommand,
  type SendEmailCommandInput,
} from '@aws-sdk/client-sesv2';
import type { SentMessageInfo, Transport } from 'nodemailer';
import type MailMessage from 'nodemailer/lib/mailer/mail-message';

import { normalizeMailHeaders } from './normalize-headers';

const VERSION = '1.0.0';

// Headers managed by SESv2 itself; passing them in Content.Simple.Headers causes SESv2 to reject the request.
const SESV2_RESTRICTED_HEADERS = new Set([
  'from',
  'to',
  'cc',
  'bcc',
  'reply-to',
  'subject',
  'date',
  'message-id',
  'mime-version',
  'content-type',
  'content-transfer-encoding',
  'dkim-signature',
  'return-path',
  'sender',
]);

type NodeMailerAddress = MailMessage['data']['to'];

export type Sesv2ClientLike = {
  send: (command: SendEmailCommand) => Promise<{ MessageId?: string }>;
};

export type Sesv2TransportOptions = {
  region: string;
  accessKeyId?: string;
  secretAccessKey?: string;
  configurationSetName?: string;
  endpoint?: string;
  /**
   * When true (default), attachments are stripped so SESv2 always delivers lightweight
   * link-only emails instead of oversized PDF payloads.
   */
  linkOnly?: boolean;
  /**
   * Explicit opt-out of AWS SESv2 Essentials/VDM surcharge tiers.
   */
  sesTier?: 'NONE';
  /**
   * Optional pre-constructed SESv2 client (used for dependency injection in tests).
   */
  client?: Sesv2ClientLike;
};

type FormattedAddress = {
  rawEmail: string;
  formatted: string;
};

const PRE_ENCODED_RFC2047_REGEX =
  /^=\?[A-Za-z0-9!#$%&'*+\-^_`{|}~]+\?[BbQq]\?[\x21-\x3E\x40-\x7E]+\?=(?:[ \t]+=\?[A-Za-z0-9!#$%&'*+\-^_`{|}~]+\?[BbQq]\?[\x21-\x3E\x40-\x7E]+\?=)*$/;
const SINGLE_QUOTED_STRING_REGEX = /^"(?:[^"\\]|\\.)*"$/;
const RFC2047_MAX_UTF8_BYTES_PER_WORD = 45;

const formatDisplayName = (name: string | undefined): string => {
  const stripped = name?.replace(/[\r\n]+/g, ' ').trim();

  if (!stripped) {
    return '';
  }

  if (PRE_ENCODED_RFC2047_REGEX.test(stripped)) {
    return stripped;
  }

  if (/[^\x20-\x7E]/.test(stripped)) {
    const words: string[] = [];
    let chunk = '';
    let chunkBytes = 0;

    for (const ch of stripped) {
      const charBytes = Buffer.byteLength(ch, 'utf-8');

      if (chunkBytes + charBytes > RFC2047_MAX_UTF8_BYTES_PER_WORD && chunk.length > 0) {
        words.push(`=?UTF-8?B?${Buffer.from(chunk, 'utf-8').toString('base64')}?=`);
        chunk = ch;
        chunkBytes = charBytes;
      } else {
        chunk += ch;
        chunkBytes += charBytes;
      }
    }

    if (chunk.length > 0) {
      words.push(`=?UTF-8?B?${Buffer.from(chunk, 'utf-8').toString('base64')}?=`);
    }

    return words.join(' ');
  }

  const escaped = stripped.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
  return `"${escaped}"`;
};

const splitAddressHeader = (raw: string): string[] => {
  const parts: string[] = [];
  let current = '';
  let inQuotes = false;
  let inAngle = false;
  let escaped = false;

  for (const ch of raw) {
    if (escaped) {
      current += ch;
      escaped = false;
      continue;
    }

    if (ch === '\\' && inQuotes) {
      current += ch;
      escaped = true;
      continue;
    }

    if (ch === '"') {
      inQuotes = !inQuotes;
      current += ch;
      continue;
    }

    if (!inQuotes && ch === '<') {
      inAngle = true;
      current += ch;
      continue;
    }

    if (!inQuotes && ch === '>') {
      inAngle = false;
      current += ch;
      continue;
    }

    if (ch === ',' && !inQuotes && !inAngle) {
      const trimmed = current.trim();
      if (trimmed) {
        parts.push(trimmed);
      }
      current = '';
      continue;
    }

    current += ch;
  }

  const trimmed = current.trim();
  if (trimmed) {
    parts.push(trimmed);
  }

  return parts;
};

const formatAddressList = (address: NodeMailerAddress): FormattedAddress[] => {
  if (!address) {
    return [];
  }

  if (typeof address === 'string') {
    const entries = splitAddressHeader(address);

    return entries.flatMap((entry) => {
      const angleMatch = /^(.*)<([^>]+)>$/s.exec(entry);

      if (angleMatch) {
        const trimmedDisplay = angleMatch[1].trim();
        const rawDisplay = SINGLE_QUOTED_STRING_REGEX.test(trimmedDisplay)
          ? trimmedDisplay.slice(1, -1).replace(/\\(.)/g, '$1')
          : trimmedDisplay;
        const rawEmail = angleMatch[2].replace(/[\r\n]+/g, '').trim();

        if (!rawEmail) {
          return [];
        }

        const encodedName = formatDisplayName(rawDisplay);

        return [
          {
            rawEmail,
            formatted: encodedName ? `${encodedName} <${rawEmail}>` : rawEmail,
          },
        ];
      }

      const sanitized = entry.replace(/[\r\n]+/g, '').trim();

      if (!sanitized) {
        return [];
      }

      return [
        {
          rawEmail: sanitized,
          formatted: sanitized,
        },
      ];
    });
  }

  if (Array.isArray(address)) {
    return address.flatMap((item) => formatAddressList(item));
  }

  if ('group' in address && address.group) {
    return formatAddressList(address.group);
  }

  if (!address.address) {
    return [];
  }

  const cleanEmail = address.address.replace(/[\r\n]+/g, '').trim();

  if (!cleanEmail) {
    return [];
  }
  const encodedName = formatDisplayName(address.name);

  return [
    {
      rawEmail: cleanEmail,
      formatted: encodedName ? `${encodedName} <${cleanEmail}>` : cleanEmail,
    },
  ];
};

const sanitizeTagValue = (value: string): string => {
  return value.replace(/[^A-Za-z0-9_-]/g, '_').slice(0, 256);
};

const buildSesv2MessageHeaders = (headers: MailMessage['data']['headers']): MessageHeader[] => {
  const normalized = normalizeMailHeaders(headers);

  if (!normalized) {
    return [];
  }

  const result: MessageHeader[] = [];

  for (const [name, value] of Object.entries(normalized)) {
    if (SESV2_RESTRICTED_HEADERS.has(name.toLowerCase())) {
      continue;
    }

    const sanitizedValue = value.replace(/[\r\n]+/g, ' ').trim();

    if (!sanitizedValue) {
      continue;
    }

    result.push({
      Name: name,
      Value: sanitizedValue,
    });
  }

  return result;
};

const buildSesv2Tags = (headers: MessageHeader[], sesTier: 'NONE'): MessageTag[] => {
  const tags: MessageTag[] = [
    {
      Name: 'documenso_ses_tier',
      Value: sesTier,
    },
  ];

  const headerLookup = new Map<string, string>();

  for (const header of headers) {
    if (header.Name && header.Value) {
      headerLookup.set(header.Name.toLowerCase(), header.Value);
    }
  }

  const envelopeId = headerLookup.get('x-documenso-envelope-id');
  if (envelopeId) {
    tags.push({
      Name: 'documenso_envelope_id',
      Value: sanitizeTagValue(envelopeId),
    });
  }

  const teamId = headerLookup.get('x-documenso-team-id');
  if (teamId) {
    tags.push({
      Name: 'documenso_team_id',
      Value: sanitizeTagValue(teamId),
    });
  }

  return tags;
};

const toBodyString = (value: MailMessage['data']['html'] | MailMessage['data']['text']): string | undefined => {
  if (value === undefined || value === null) {
    return undefined;
  }

  if (typeof value === 'string') {
    return value;
  }

  if (Buffer.isBuffer(value)) {
    return value.toString('utf-8');
  }

  return String(value);
};

/**
 * Pure builder converting a Nodemailer message payload and SESv2 options into
 * an AWS SESv2 `SendEmailCommandInput`.
 *
 * Intentionally omits Essentials/VDM surcharge fields (`ListManagementOptions`)
 * and strips attachments when `linkOnly` is enabled (the default).
 */
export const buildSesv2SendEmailCommandInput = (
  mailData: MailMessage['data'],
  options: Pick<Sesv2TransportOptions, 'configurationSetName' | 'linkOnly' | 'sesTier'>,
): {
  input: SendEmailCommandInput;
  fromEmail: string;
  toEmails: string[];
  strippedAttachmentsCount: number;
} => {
  const fromList = formatAddressList(mailData.from);
  const toList = formatAddressList(mailData.to);
  const ccList = formatAddressList(mailData.cc);
  const bccList = formatAddressList(mailData.bcc);
  const replyToList = formatAddressList(mailData.replyTo);

  const [from] = fromList;

  if (!from || toList.length === 0) {
    throw new Error('Missing required fields "to" or "from"');
  }

  const html = toBodyString(mailData.html);
  const text = toBodyString(mailData.text);
  const headers = buildSesv2MessageHeaders(mailData.headers);
  const sesTier = options.sesTier ?? 'NONE';
  const emailTags = buildSesv2Tags(headers, sesTier);

  const linkOnly = options.linkOnly !== false;
  const rawAttachments = Array.isArray(mailData.attachments) ? mailData.attachments : [];
  const strippedAttachmentsCount = linkOnly ? rawAttachments.length : 0;

  let sesAttachments: Attachment[] | undefined;

  if (!linkOnly && rawAttachments.length > 0) {
    sesAttachments = rawAttachments.map((attachment, index) => {
      let rawContent: Uint8Array;

      if (Buffer.isBuffer(attachment.content)) {
        rawContent = attachment.content;
      } else if (attachment.content instanceof Uint8Array) {
        rawContent = attachment.content;
      } else if (typeof attachment.content === 'string') {
        rawContent = Buffer.from(attachment.content, attachment.encoding === 'base64' ? 'base64' : 'utf-8');
      } else {
        throw new Error(
          `SESv2 attachment #${index + 1} (${attachment.filename ?? 'unnamed'}) must provide Buffer, Uint8Array, or string content`,
        );
      }

      return {
        RawContent: rawContent,
        FileName: attachment.filename || `attachment-${index + 1}`,
        ContentTransferEncoding: 'BASE64',
        ...(attachment.contentType ? { ContentType: attachment.contentType } : {}),
        ...(attachment.contentDisposition === 'inline' || attachment.contentDisposition === 'attachment'
          ? {
              ContentDisposition: attachment.contentDisposition === 'inline' ? 'INLINE' : 'ATTACHMENT',
            }
          : {}),
        ...(attachment.cid ? { ContentId: attachment.cid } : {}),
      };
    });
  }

  // Stamp explicit tier & delivery mode markers in custom headers for bounce/audit tracing.
  headers.push({
    Name: 'X-Documenso-SES-Tier',
    Value: sesTier,
  });

  if (linkOnly) {
    headers.push({
      Name: 'X-Documenso-Delivery-Mode',
      Value: 'link-only',
    });
  }

  const input: SendEmailCommandInput = {
    FromEmailAddress: from.formatted,
    Destination: {
      ToAddresses: toList.map((item) => item.formatted),
      ...(ccList.length > 0 ? { CcAddresses: ccList.map((item) => item.formatted) } : {}),
      ...(bccList.length > 0 ? { BccAddresses: bccList.map((item) => item.formatted) } : {}),
    },
    ...(replyToList.length > 0
      ? {
          ReplyToAddresses: replyToList.map((item) => item.formatted),
        }
      : {}),
    ...(options.configurationSetName?.trim()
      ? {
          ConfigurationSetName: options.configurationSetName.trim(),
        }
      : {}),
    EmailTags: emailTags,
    Content: {
      Simple: {
        Subject: {
          Data: mailData.subject ?? '',
          Charset: 'UTF-8',
        },
        Body: {
          ...(html !== undefined
            ? {
                Html: {
                  Data: html,
                  Charset: 'UTF-8',
                },
              }
            : {}),
          ...(text !== undefined
            ? {
                Text: {
                  Data: text,
                  Charset: 'UTF-8',
                },
              }
            : {}),
        },
        Headers: headers,
        ...(sesAttachments && sesAttachments.length > 0 ? { Attachments: sesAttachments } : {}),
      },
    },
  };

  return {
    input,
    fromEmail: from.rawEmail,
    toEmails: [...toList, ...ccList, ...bccList].map((item) => item.rawEmail),
    strippedAttachmentsCount,
  };
};

/**
 * Clean-room AGPL Nodemailer transport backed by AWS SESv2 `SendEmailCommand`.
 */
export const createSesv2Transport = (options: Sesv2TransportOptions): Transport<SentMessageInfo> => {
  const client: Sesv2ClientLike =
    options.client ??
    new SESv2Client({
      region: options.region,
      ...(options.endpoint ? { endpoint: options.endpoint } : {}),
      ...(options.accessKeyId && options.secretAccessKey
        ? {
            credentials: {
              accessKeyId: options.accessKeyId,
              secretAccessKey: options.secretAccessKey,
            },
          }
        : {}),
    });

  return {
    name: 'AwsSesv2Transport',
    version: VERSION,
    send(mail: MailMessage, callback: (err: Error | null, info?: SentMessageInfo) => void) {
      let built: ReturnType<typeof buildSesv2SendEmailCommandInput>;

      try {
        built = buildSesv2SendEmailCommandInput(mail.data, options);
      } catch (err) {
        callback(err instanceof Error ? err : new Error(String(err)));
        return;
      }

      const command = new SendEmailCommand(built.input);

      client
        .send(command)
        .then((response) => {
          callback(null, {
            messageId: response.MessageId ?? '',
            envelope: {
              from: built.fromEmail,
              to: built.toEmails,
            },
            accepted: built.toEmails,
            rejected: [],
            pending: [],
          });
        })
        .catch((err) => {
          callback(err instanceof Error ? err : new Error(String(err)));
        });
    },
  };
};
