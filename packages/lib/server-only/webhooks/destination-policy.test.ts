import { ValidationFailMode } from '@prisma/client';
import { describe, expect, it } from 'vitest';
import { ZWebhookPayloadSchema } from '../../types/webhook-payload';
import {
  assertApprovedDestination,
  readDestinations,
  redactWebhookPayload,
  restrictedWebhookError,
  selectPublicAddress,
  shouldReadWebhookBody,
} from './destination-policy';
import { generateSampleWebhookPayload } from './trigger/generate-sample-data';
import { evaluateFieldValidationResponse } from './v2/run-field-validation-hook';

describe('registered webhook destinations', () => {
  const url = 'https://hooks.example.org/team';
  const policy = readDestinations(JSON.stringify({ '42': [url] }));

  it('keeps a structured 422 rejection blocking even when outages fail open', () => {
    const fieldErrors = [{ fieldId: 'field_1', externalId: 'tax_id', message: 'Invalid checksum' }];
    const rejection = { valid: false, fieldErrors };
    const result = evaluateFieldValidationResponse({
      result: {
        eventId: 'evt_rejected',
        success: false,
        responseCode: 422,
        responseBody: shouldReadWebhookBody(422) ? rejection : '',
      },
      failMode: ValidationFailMode.FAIL_OPEN,
    });

    expect(result).toMatchObject({ ok: false, statusCode: 422, fieldErrors });
    expect([204, 205, 302, 500].filter(shouldReadWebhookBody)).toEqual([]);
  });

  it('redacts transport failures without turning blocked DNS into an allowed outage', () => {
    const evaluate = (error: unknown) =>
      evaluateFieldValidationResponse({
        result: { eventId: 'evt_blocked', success: false, responseCode: 0, error: restrictedWebhookError(error) },
        failMode: ValidationFailMode.FAIL_OPEN,
      });

    expect.assertions(3);
    try {
      selectPublicAddress([{ address: '127.0.0.1' }]);
    } catch (error) {
      expect(evaluate(error)).toMatchObject({ ok: false, statusCode: 502 });
    }

    const outage = new Error('Connection failed at private address');
    expect(restrictedWebhookError(outage)).toBe('Delivery failed');
    expect(evaluate(outage)).toEqual({ ok: true, bypassedFailOpen: true });
  });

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
