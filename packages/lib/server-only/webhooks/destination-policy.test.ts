import { describe, expect, it } from 'vitest';
import { ZWebhookPayloadSchema } from '../../types/webhook-payload';
import {
  assertApprovedDestination,
  readDestinations,
  redactWebhookPayload,
  selectPublicAddress,
} from './destination-policy';
import { generateSampleWebhookPayload } from './trigger/generate-sample-data';

describe('registered webhook destinations', () => {
  const url = 'https://hooks.example.org/team';
  const policy = readDestinations(JSON.stringify({ '42': [url] }));

  it('allows only the exact URL for this team', () => {
    expect(() => assertApprovedDestination(url, 42, policy)).not.toThrow();
    expect(() => assertApprovedDestination(url, 43, policy)).toThrow();
    expect(() => assertApprovedDestination(url, null, policy)).toThrow();
    expect(() => assertApprovedDestination(url, 'alerts', policy)).toThrow();
    expect(() => assertApprovedDestination(`${url}/child`, 42, policy)).toThrow();
    expect(() => assertApprovedDestination(url, 42, {})).toThrow();
    expect(() => readDestinations('')).toThrow();
    expect(() => readDestinations('{"42":"https://hooks.example.org/team"}')).toThrow();
  });

  it.each([
    'http://hooks.example.org/team',
    'https://name:pw@hooks.example.org/team',
    'https://hooks.example.org:8000/team',
    'https://hooks.example.org/team?secret=foo',
    'https://hooks.example.org/team#credentials',
    'https://127.0.0.1/team',
    'https://[::1]/team',
    'https://hooks.example.org/a/../team',
  ])('refuses invalid registration %s', (invalid) => {
    expect(() => assertApprovedDestination(invalid, 42, { 42: [invalid] })).toThrow();
  });

  it('removes credentials in nested events while preserving identifiers for retries', () => {
    expect(redactWebhookPayload({ recipients: [{ id: 1, token: 'sensitive' }], signingUrl: 'sensitive' })).toEqual({
      recipients: [{ id: 1, token: '[redacted]' }],
      signingUrl: '[redacted]',
    });
  });

  it('preserves the retry schema after redacting current and legacy recipient arrays', () => {
    const delivery = generateSampleWebhookPayload('DOCUMENT_CREATED', url);
    const stored = redactWebhookPayload(delivery);
    const result = ZWebhookPayloadSchema.parse(stored);

    expect(result.payload.recipients[0].token).toBe('[redacted]');
    expect(result.payload.Recipient[0].token).toBe('[redacted]');
    expect(result.payload.documentMeta?.typedSignatureEnabled).toBe(true);
    expect(JSON.stringify(stored)).not.toContain(url);
  });

  it('fails closed on timeouts, empty answers, invalid addresses and mixed public/private DNS', () => {
    const publicAnswer = { address: '8.8.8.8' };

    expect(selectPublicAddress([publicAnswer])).toBe(publicAnswer.address);
    expect(selectPublicAddress([{ address: '2606:4700:4700::1111' }])).toBe('2606:4700:4700::1111');
    expect(() => selectPublicAddress(null)).toThrow();
    expect(() => selectPublicAddress([])).toThrow();

    for (const address of [
      'not an address',
      '169.254.169.254',
      '10.42.0.1',
      '100.64.1.1',
      '192.168.0.1',
      '172.31.0.2',
      '::1',
      '::ffff:7f00:1',
      'fe90::1',
      'fc01::2',
      '64:ff9b::808:808',
      '2002:7f00:1::',
    ]) {
      expect(() => selectPublicAddress([publicAnswer, { address }])).toThrow();
    }
  });
});
