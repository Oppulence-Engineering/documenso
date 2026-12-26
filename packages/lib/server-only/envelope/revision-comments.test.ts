import { describe, expect, it } from 'vitest';

import { AppError } from '../../errors/app-error';
import {
  assertNegotiationAllowed,
  buildRevisionRequestedWebhookPayload,
  ZRevisionCommentInputSchema,
} from './revision-comments';

describe('inline revision comments & negotiation guard (F020 / #18)', () => {
  it('accepts valid normalized [page, x, y, w, h] coordinates and rejects out-of-bounds boxes', () => {
    const valid = ZRevisionCommentInputSchema.safeParse({
      page: 2,
      bbox: { x: 0.1, y: 0.2, w: 0.5, h: 0.15 },
      text: 'Please clarify indemnification cap in Section 4.2',
    });
    expect(valid.success).toBe(true);

    const overflowX = ZRevisionCommentInputSchema.safeParse({
      page: 1,
      bbox: { x: 0.7, y: 0.1, w: 0.4, h: 0.2 },
      text: 'Out of page width',
    });
    expect(overflowX.success).toBe(false);

    const zeroHeight = ZRevisionCommentInputSchema.safeParse({
      page: 1,
      bbox: { x: 0.1, y: 0.1, w: 0.2, h: 0 },
      text: 'Zero height',
    });
    expect(zeroHeight.success).toBe(false);

    const blankText = ZRevisionCommentInputSchema.safeParse({
      page: 1,
      bbox: { x: 0.1, y: 0.1, w: 0.2, h: 0.1 },
      text: '   ',
    });
    expect(blankText.success).toBe(false);
  });

  it('rejects comment submission with 403 when allowNegotiation is false', () => {
    expect(() => assertNegotiationAllowed(true)).not.toThrow();

    let caught: unknown;
    try {
      assertNegotiationAllowed(false);
    } catch (err) {
      caught = err;
    }

    expect(caught).toBeInstanceOf(AppError);
    expect((caught as AppError).statusCode).toBe(403);
  });

  it('builds structured envelope.revision_requested webhook payload with normalized bboxes', () => {
    const payload = buildRevisionRequestedWebhookPayload({
      envelopeId: 'envelope_v1',
      recipientId: 42,
      supersededByEnvelopeId: 'envelope_v2',
      comments: [
        {
          id: 'cmt_1',
          envelopeItemId: 'item_1',
          page: 3,
          x: 0.15,
          y: 0.4,
          w: 0.6,
          h: 0.1,
          text: 'Change governing law to Delaware',
        },
      ],
    });

    expect(payload).toEqual({
      envelopeId: 'envelope_v1',
      recipientId: 42,
      supersededByEnvelopeId: 'envelope_v2',
      comments: [
        {
          id: 'cmt_1',
          envelopeItemId: 'item_1',
          parentCommentId: null,
          status: 'OPEN',
          page: 3,
          bbox: { x: 0.15, y: 0.4, w: 0.6, h: 0.1 },
          text: 'Change governing law to Delaware',
        },
      ],
    });
  });
});
