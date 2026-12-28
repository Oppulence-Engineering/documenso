import type { SendEmailCommand } from '@aws-sdk/client-sesv2';
import { buildSesv2SendEmailCommandInput, createSesv2Transport } from '@documenso/email/transports/sesv2';
import { createTransport } from 'nodemailer';
import { describe, expect, it } from 'vitest';

import {
  EMAIL_TRANSPORT_SECRET_KEYS,
  toPublicEmailTransportConfig,
  ZEmailTransportConfigSchema,
} from './email-transport-config';

describe('AWS SESv2 email transport', () => {
  it('passes per-organisation From, Reply-To, DKIM ConfigurationSetName, NONE tier, and strips PDF attachments in link-only mode', async () => {
    const sentCommands: SendEmailCommand[] = [];

    const transport = createTransport(
      createSesv2Transport({
        region: 'us-east-1',
        configurationSetName: 'org-acme-dkim-set',
        linkOnly: true,
        sesTier: 'NONE',
        client: {
          send: async (command) => {
            sentCommands.push(command);
            return {
              MessageId: 'ses-msg-12345',
            };
          },
        },
      }),
    );

    const info = await transport.sendMail({
      from: {
        name: 'Acme Legal',
        address: 'signing@acme.example',
      },
      to: 'signer@recipient.example',
      replyTo: 'legal-replies@acme.example',
      subject: 'Please sign MSA',
      html: '<p><a href="https://sign.acme.example/sign/tok_123">Sign document</a></p>',
      text: 'Sign document: https://sign.acme.example/sign/tok_123',
      headers: {
        'X-Documenso-Envelope-Id': 'envelope_abc123',
        'X-Documenso-Team-Id': '42',
        'X-Documenso-Sender-User-Id': '7',
        // Restricted headers must be filtered out so SESv2 does not reject the call.
        From: 'spoofed@evil.example',
      },
      attachments: [
        {
          filename: 'oversized-contract.pdf',
          content: Buffer.from('%PDF-1.7 fake payload'),
        },
      ],
    });

    expect(info.messageId).toBe('ses-msg-12345');
    expect(sentCommands).toHaveLength(1);

    const commandInput = sentCommands[0].input;
    expect(commandInput.FromEmailAddress).toBe('"Acme Legal" <signing@acme.example>');
    expect(commandInput.Destination?.ToAddresses).toEqual(['signer@recipient.example']);
    expect(commandInput.ReplyToAddresses).toEqual(['legal-replies@acme.example']);
    expect(commandInput.ConfigurationSetName).toBe('org-acme-dkim-set');

    // Explicit NONE tier opt-out (never attaches ListManagementOptions / Essentials surcharge).
    expect(commandInput.ListManagementOptions).toBeUndefined();
    expect(commandInput.EmailTags).toEqual(
      expect.arrayContaining([
        {
          Name: 'documenso_ses_tier',
          Value: 'NONE',
        },
        {
          Name: 'documenso_envelope_id',
          Value: 'envelope_abc123',
        },
        {
          Name: 'documenso_team_id',
          Value: '42',
        },
      ]),
    );

    const headers = commandInput.Content?.Simple?.Headers ?? [];
    expect(headers).toEqual(
      expect.arrayContaining([
        {
          Name: 'X-Documenso-Envelope-Id',
          Value: 'envelope_abc123',
        },
        {
          Name: 'X-Documenso-Team-Id',
          Value: '42',
        },
        {
          Name: 'X-Documenso-SES-Tier',
          Value: 'NONE',
        },
        {
          Name: 'X-Documenso-Delivery-Mode',
          Value: 'link-only',
        },
      ]),
    );
    expect(headers.every(({ Name }) => Name !== undefined && Name.toLowerCase() !== 'from')).toBe(true);
    expect(commandInput.Content?.Simple?.Attachments).toBeUndefined();
  });

  it('reports stripped attachment count in link-only mode and validates missing required fields', () => {
    const built = buildSesv2SendEmailCommandInput(
      {
        from: 'sender@acme.example',
        to: 'recipient@acme.example',
        subject: 'Reminder',
        text: 'Link',
        attachments: [
          {
            filename: 'a.pdf',
            content: Buffer.from('pdf'),
          },
        ],
      },
      {
        configurationSetName: 'dkim-set',
        linkOnly: true,
        sesTier: 'NONE',
      },
    );

    expect(built.strippedAttachmentsCount).toBe(1);
    expect(built.fromEmail).toBe('sender@acme.example');
    expect(built.toEmails).toEqual(['recipient@acme.example']);

    expect(() =>
      buildSesv2SendEmailCommandInput(
        {
          from: 'sender@acme.example',
          subject: 'No recipient',
        },
        {},
      ),
    ).toThrow(/Missing required fields/);
  });

  it('strips secretAccessKey when building public AWS_SES transport config', () => {
    expect(EMAIL_TRANSPORT_SECRET_KEYS).toContain('secretAccessKey');

    const config = ZEmailTransportConfigSchema.parse({
      type: 'AWS_SES',
      region: 'eu-central-1',
      accessKeyId: 'AKIAEXAMPLE1234',
      secretAccessKey: 'super-secret-value',
      configurationSetName: 'eu-dkim-config',
    });

    const publicConfig = toPublicEmailTransportConfig(config);

    expect(publicConfig).toEqual({
      type: 'AWS_SES',
      region: 'eu-central-1',
      accessKeyId: 'AKIAEXAMPLE1234',
      configurationSetName: 'eu-dkim-config',
      linkOnly: true,
      sesTier: 'NONE',
    });
    expect('secretAccessKey' in publicConfig).toBe(false);
  });

  it('chunks long UTF-8 display names to <=75 chars per RFC 2047 word, preserves pre-encoded names, and avoids double-escaping', () => {
    const longCjkName = '株式会社オピュレンス法務契約電子署名部門テスト担当者';
    const cjkBuilt = buildSesv2SendEmailCommandInput(
      {
        from: {
          name: longCjkName,
          address: 'signing@acme.example',
        },
        to: 'recipient@acme.example',
        subject: 'CJK',
        text: 'Hello',
      },
      {},
    );

    const displayPart = cjkBuilt.input.FromEmailAddress?.replace(/ <signing@acme\.example>$/, '') ?? '';
    const encodedWords = displayPart.split(' ');
    expect(encodedWords.length).toBeGreaterThan(1);
    for (const word of encodedWords) {
      expect(word.length).toBeLessThanOrEqual(75);
      expect(word).toMatch(/^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?=$/);
    }

    const quotedBuilt = buildSesv2SendEmailCommandInput(
      {
        from: '"Acme \\"Legal\\", Inc." <legal@acme.example>',
        to: 'Alice\r\nSmith <alice@acme.example>',
        replyTo: '=?UTF-8?B?QWNtZQ==?= <replies@acme.example>',
        subject: 'Quoted',
        text: 'Hello',
      },
      {},
    );

    expect(quotedBuilt.input.FromEmailAddress).toBe('"Acme \\"Legal\\", Inc." <legal@acme.example>');
    expect(quotedBuilt.input.Destination?.ToAddresses).toEqual(['"Alice Smith" <alice@acme.example>']);
    expect(quotedBuilt.input.ReplyToAddresses).toEqual(['=?UTF-8?B?QWNtZQ==?= <replies@acme.example>']);

    // Non-ASCII inside a malformed RFC 2047 lookalike must still be encoded, CRLF in object address stripped,
    // and empty addresses dropped.
    const edgeBuilt = buildSesv2SendEmailCommandInput(
      {
        from: {
          name: '=?UTF-8?Q?René?=',
          address: 'sender\r\n@acme.example',
        },
        to: [{ name: 'Empty', address: '   ' }, 'Ghost <   >', { name: 'Valid', address: 'valid\n@acme.example' }],
        subject: 'Edge',
        text: 'Hello',
      },
      {},
    );

    expect(edgeBuilt.input.FromEmailAddress).toMatch(/^=\?UTF-8\?B\?[A-Za-z0-9+/=]+\?= <sender@acme\.example>$/);
    expect(edgeBuilt.input.Destination?.ToAddresses).toEqual(['"Valid" <valid@acme.example>']);
  });
});
