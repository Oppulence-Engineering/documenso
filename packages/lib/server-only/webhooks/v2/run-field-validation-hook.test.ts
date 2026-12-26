import { ValidationFailMode } from '@prisma/client';
import { describe, expect, it } from 'vitest';

import {
  evaluateFieldValidationResponse,
  FIELD_VALIDATION_FAILED_CODE,
  FIELD_VALIDATION_UNAVAILABLE_CODE,
  formatFieldValidationUserMessage,
  parseFieldValidationUserMessage,
} from './run-field-validation-hook';

describe('synchronous field.validate webhook hook (F092/F093 / #19)', () => {
  it('allows completion when validator responds { valid: true }', () => {
    const outcome = evaluateFieldValidationResponse({
      result: {
        eventId: 'evt_1',
        success: true,
        responseCode: 200,
        responseBody: { valid: true },
      },
      failMode: ValidationFailMode.FAIL_CLOSED,
    });

    expect(outcome).toEqual({ ok: true });
  });

  it('blocks completion with 422 and exact fieldErrors when validator responds { valid: false, fieldErrors }', () => {
    const fieldErrors = [
      { fieldId: 'field_1', externalId: 'tax_id', message: 'Invalid EIN checksum' },
      { fieldId: 'field_2', externalId: 'routing_no', message: 'ABA routing number failed check digit' },
    ];

    const outcome = evaluateFieldValidationResponse({
      result: {
        eventId: 'evt_2',
        success: true,
        responseCode: 200,
        responseBody: { valid: false, fieldErrors },
      },
      failMode: ValidationFailMode.FAIL_CLOSED,
    });

    expect(outcome.ok).toBe(false);
    if (!outcome.ok) {
      expect(outcome.statusCode).toBe(422);
      expect(outcome.code).toBe(FIELD_VALIDATION_FAILED_CODE);
      expect(outcome.fieldErrors).toEqual(fieldErrors);
    }

    const encoded = formatFieldValidationUserMessage(fieldErrors);
    expect(parseFieldValidationUserMessage(encoded)).toEqual(fieldErrors);
  });

  it('enforces FAIL_CLOSED vs FAIL_OPEN policy on >5s timeout and 5xx errors', () => {
    const timeoutResult = {
      eventId: 'evt_timeout',
      success: false,
      responseCode: 0,
      error: 'The operation was aborted due to timeout',
    };

    const closed = evaluateFieldValidationResponse({
      result: timeoutResult,
      failMode: ValidationFailMode.FAIL_CLOSED,
    });
    expect(closed.ok).toBe(false);
    if (!closed.ok) {
      expect(closed.statusCode).toBe(503);
      expect(closed.code).toBe(FIELD_VALIDATION_UNAVAILABLE_CODE);
      expect(closed.message).toMatch(/timed out/i);
    }

    const open = evaluateFieldValidationResponse({
      result: timeoutResult,
      failMode: ValidationFailMode.FAIL_OPEN,
    });
    expect(open).toEqual({ ok: true, bypassedFailOpen: true });

    const serverErr = evaluateFieldValidationResponse({
      result: {
        eventId: 'evt_500',
        success: false,
        responseCode: 500,
        responseBody: 'Internal Server Error',
      },
      failMode: ValidationFailMode.FAIL_CLOSED,
    });
    expect(serverErr.ok).toBe(false);
  });

  it('always fails closed when SSRF guard or HTTPS scheme blocks the webhook target', () => {
    const blocked = evaluateFieldValidationResponse({
      result: {
        eventId: 'evt_ssrf',
        success: false,
        responseCode: 0,
        error: 'Webhook URL resolves to a private or loopback IP address',
      },
      failMode: ValidationFailMode.FAIL_OPEN,
    });

    expect(blocked.ok).toBe(false);
    if (!blocked.ok) {
      expect(blocked.statusCode).toBe(502);
      expect(blocked.code).toBe(FIELD_VALIDATION_UNAVAILABLE_CODE);
    }
  });
});
