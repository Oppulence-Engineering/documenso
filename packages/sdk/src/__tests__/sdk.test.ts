import { createHmac, hkdfSync, randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';

import {
  createDocumensoClient,
  DOCUMENSO_IDEMPOTENT_MUTATING_PATHS,
  DOCUMENSO_OPENAPI_OPERATIONS,
  DOCUMENSO_OPENAPI_PATH_COUNT,
  DOCUMENSO_OPENAPI_VERSION,
  isDocumensoApiError,
} from '../client';
import {
  buildEmbedAuthoringUrl,
  buildEmbedSigningUrl,
  normalizeEmbedHostOrigin,
  parseEmbedParentMessage,
} from '../embed-protocol';
import { verifyCompletionHandoffToken } from '../handoff';
import { CONTRACT_TEMPLATE_IDS, extractContractStructuredData, renderContractTemplate } from '../templates';
import {
  createDocumensoWebhookConsumer,
  signStandardWebhookPayload,
  verifyStandardWebhookSignature,
} from '../webhooks';

const TEST_SECRET = `whsec_${randomBytes(32).toString('base64')}`;

describe('1. Typed OpenAPI 3.0.3 SDK client', () => {
  it('exposes all verified OpenAPI v2 paths and enforces idempotent retries', async () => {
    expect(DOCUMENSO_OPENAPI_VERSION).toBe('3.0.3');
    expect(DOCUMENSO_OPENAPI_PATH_COUNT).toBeGreaterThanOrEqual(170);
    expect(DOCUMENSO_OPENAPI_OPERATIONS.some((op) => op.path === '/envelope/create')).toBe(true);
    expect(DOCUMENSO_OPENAPI_OPERATIONS.some((op) => op.path === '/envelope/{envelopeId}/structured-values')).toBe(
      true,
    );
    expect(DOCUMENSO_OPENAPI_OPERATIONS.some((op) => op.path === '/envelope/changes')).toBe(true);

    const seenKeys: string[] = [];
    let attempt = 0;

    const client = createDocumensoClient({
      baseUrl: 'https://sign.oppulence.ai',
      apiToken: 'api_test_1234567890abcdef',
      teamId: 42,
      retryBaseDelayMs: 5,
      fetch: (input, init) => {
        attempt += 1;
        const headers = init?.headers as Record<string, string>;
        seenKeys.push(headers['Idempotency-Key']);

        expect(headers.Authorization).toBe('Bearer api_test_1234567890abcdef');
        expect(headers['x-team-id']).toBe('42');
        expect(String(input)).toBe('https://sign.oppulence.ai/api/v2/envelope/distribute');

        if (attempt === 1) {
          return Promise.resolve(
            new Response(JSON.stringify({ message: 'Rate limited', code: 'TOO_MANY_REQUESTS' }), {
              status: 429,
              headers: { 'content-type': 'application/json' },
            }),
          );
        }

        return Promise.resolve(
          new Response(JSON.stringify({ id: 'envelope_abc', recipients: [] }), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        );
      },
    });

    const result = await client.envelopes.distribute({
      envelopeId: 'envelope_abc',
    });

    expect(attempt).toBe(2);
    expect(seenKeys[0]).toBeTruthy();
    expect(seenKeys[0]).toBe(seenKeys[1]);
    expect(result.id).toBe('envelope_abc');
  });

  it('paginates /envelope/changes with cursor generator and surfaces typed API errors', async () => {
    const pages = [
      {
        items: [{ id: 'envelope_1' }],
        nextCursor: 'cursor_page_2',
        hasMore: true,
      },
      {
        items: [{ id: 'envelope_2' }],
        nextCursor: null,
        hasMore: false,
      },
    ];

    let callIndex = 0;

    const client = createDocumensoClient({
      baseUrl: 'https://sign.oppulence.ai/api/v2/',
      apiToken: 'api_test_token',
      fetch: (input) => {
        const url = new URL(String(input));
        if (callIndex === 1) {
          expect(url.searchParams.get('cursor')).toBe('cursor_page_2');
        }
        const payload = pages[callIndex];
        callIndex += 1;
        return Promise.resolve(
          new Response(JSON.stringify(payload), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          }),
        );
      },
    });

    const collected: string[] = [];
    for await (const page of client.envelopes.iterateChanges({ limit: 50 })) {
      for (const item of page.items) {
        collected.push(item.id);
      }
    }

    expect(collected).toEqual(['envelope_1', 'envelope_2']);

    const failingClient = createDocumensoClient({
      baseUrl: 'https://sign.oppulence.ai',
      apiToken: 'api_bad',
      maxRetries: 0,
      fetch: async () =>
        new Response(JSON.stringify({ code: 'UNAUTHORIZED', message: 'Invalid token' }), {
          status: 401,
          headers: { 'content-type': 'application/json' },
        }),
    });

    await expect(failingClient.envelopes.get('envelope_1')).rejects.toSatisfy((err: unknown) => {
      return isDocumensoApiError(err) && err.status === 401 && err.code === 'UNAUTHORIZED';
    });
  });
});

describe('2. Unified Standard Webhooks V2 & Biometric IDV consumer', () => {
  it('verifies HMAC-SHA256 signatures, rejects tampered/expired payloads, and routes all event types', async () => {
    const processed = new Set<string>();
    const completedEnvelopes: string[] = [];
    const revisionComments: string[] = [];
    const dispatchedOtps: string[] = [];
    const siemEvents: string[] = [];
    const idvEvents: string[] = [];

    const consumer = createDocumensoWebhookConsumer({
      secret: TEST_SECRET,
      stripeIdentityWebhookSecret: 'whsec_stripe_idv_test_secret',
      idempotencyStore: {
        hasProcessed: (id) => processed.has(id),
        markProcessed: (id) => {
          processed.add(id);
        },
      },
      handlers: {
        onEnvelopeCompleted: (data) => {
          completedEnvelopes.push(String(data.envelopeId ?? ''));
        },
        onEnvelopeRevisionRequested: (data) => {
          revisionComments.push(data.comments[0]?.text ?? '');
        },
        onFieldValidate: (data) => {
          const discount = data.fields.find((f) => f.externalId === 'order.discount_percent');
          if (discount && Number(discount.value) > 25) {
            return {
              valid: false,
              fieldErrors: [
                {
                  fieldExternalId: 'order.discount_percent',
                  message: 'Discount above 25% requires Deal Desk approval',
                },
              ],
            };
          }
          return { valid: true };
        },
        onOtpDispatch: (data) => {
          dispatchedOtps.push(`${data.channel}:${data.code}`);
        },
        onSiemAuditEvent: (data) => {
          siemEvents.push(`${data.category}:${data.eventType}`);
        },
        onBiometricIdvEvent: (event) => {
          idvEvents.push(`${event.provider}:${event.status}:${event.envelopeId}`);
        },
      },
    });

    const now = 1_766_700_000;

    // 1. Tampered signature must fail closed (401)
    const rawCompleted = JSON.stringify({
      id: 'evt_comp_1',
      type: 'document.completed',
      timestamp: '2026-12-26T00:00:00.000Z',
      data: { envelopeId: 'envelope_999' },
    });
    const signedCompleted = signStandardWebhookPayload({
      secret: TEST_SECRET,
      id: 'msg_comp_1',
      timestamp: now,
      rawBody: rawCompleted,
    });

    const tampered = await consumer.handle({
      headers: signedCompleted,
      rawBody: rawCompleted.replace('envelope_999', 'envelope_evil'),
      nowSeconds: now,
    });
    expect(tampered.status).toBe(401);

    // 2. Expired timestamp (>300s skew) must fail closed (401)
    expect(
      verifyStandardWebhookSignature({
        secret: TEST_SECRET,
        headers: signedCompleted,
        rawBody: rawCompleted,
        nowSeconds: now + 600,
      }),
    ).toEqual({ valid: false, reason: 'timestamp_out_of_tolerance' });

    // 3. Valid document.completed + duplicate replay deduplication
    const okCompleted = await consumer.handle({
      headers: signedCompleted,
      rawBody: rawCompleted,
      nowSeconds: now,
    });
    expect(okCompleted.status).toBe(200);
    expect(completedEnvelopes).toEqual(['envelope_999']);

    const dupCompleted = await consumer.handle({
      headers: signedCompleted,
      rawBody: rawCompleted,
      nowSeconds: now,
    });
    expect(dupCompleted.body.duplicate).toBe(true);
    expect(completedEnvelopes).toEqual(['envelope_999']);

    // 4. Synchronous field.validate rejection (422) and approval (200)
    const rawValidateFail = JSON.stringify({
      id: 'evt_val_1',
      type: 'field.validate',
      timestamp: '2026-12-26T00:00:00.000Z',
      data: {
        envelopeId: 'envelope_999',
        externalId: 'deal_1',
        recipientId: 7,
        recipientEmail: 'buyer@acme.test',
        fields: [
          {
            fieldId: 'fld_1',
            externalId: 'order.discount_percent',
            groupId: null,
            type: 'TEXT',
            value: '35',
            inserted: true,
          },
        ],
      },
    });
    const resValidateFail = await consumer.handle({
      headers: signStandardWebhookPayload({
        secret: TEST_SECRET,
        id: 'msg_val_1',
        timestamp: now,
        rawBody: rawValidateFail,
      }),
      rawBody: rawValidateFail,
      nowSeconds: now,
    });
    expect(resValidateFail.status).toBe(422);
    expect(resValidateFail.body).toEqual({
      valid: false,
      fieldErrors: [
        {
          externalId: 'order.discount_percent',
          message: 'Discount above 25% requires Deal Desk approval',
        },
      ],
    });

    // 5. envelope.revision_requested, otp.dispatch, siem.audit_event
    const eventsToSend = [
      {
        id: 'msg_rev_1',
        payload: {
          id: 'evt_rev_1',
          type: 'envelope.revision_requested',
          timestamp: '2026-12-26T00:00:00.000Z',
          data: {
            envelopeId: 'envelope_999',
            recipientId: 7,
            supersededByEnvelopeId: null,
            comments: [
              {
                id: 'cmt_1',
                envelopeItemId: 'item_1',
                page: 1,
                bbox: { x: 0.1, y: 0.2, w: 0.4, h: 0.05 },
                text: 'Please cap liability at 12 months of fees.',
              },
            ],
          },
        },
      },
      {
        id: 'msg_otp_1',
        payload: {
          id: 'evt_otp_1',
          type: 'otp.dispatch',
          timestamp: '2026-12-26T00:00:00.000Z',
          data: {
            envelopeId: 'envelope_999',
            recipientId: 7,
            channel: 'sms',
            destinationMaskedOrRef: '+1***5551234',
            code: '482910',
            expiresAt: '2026-12-26T00:05:00.000Z',
            locale: 'en',
          },
        },
      },
      {
        id: 'msg_siem_1',
        payload: {
          id: 'evt_siem_1',
          type: 'siem.audit_event',
          timestamp: '2026-12-26T00:00:00.000Z',
          data: {
            schemaVersion: '1.0',
            eventId: 'audit_1',
            organisationId: 'org_1',
            teamId: 42,
            envelopeId: 'envelope_999',
            category: 'signing',
            eventType: 'DOCUMENT_COMPLETED',
            actorType: 'RECIPIENT',
            actorIdHash: 'a'.repeat(64),
            occurredAt: '2026-12-26T00:00:00.000Z',
            sanitizedMetadata: { ipCountry: 'US' },
          },
        },
      },
    ];

    for (const item of eventsToSend) {
      const raw = JSON.stringify(item.payload);
      const res = await consumer.handle({
        headers: signStandardWebhookPayload({ secret: TEST_SECRET, id: item.id, timestamp: now, rawBody: raw }),
        rawBody: raw,
        nowSeconds: now,
      });
      expect(res.status).toBe(200);
    }

    expect(revisionComments).toEqual(['Please cap liability at 12 months of fees.']);
    expect(dispatchedOtps).toEqual(['sms:482910']);
    expect(siemEvents).toEqual(['signing:DOCUMENT_COMPLETED']);

    // 6. Biometric IDV webhook (Stripe Identity)
    const idvBody = JSON.stringify({
      id: 'evt_stripe_idv_1',
      type: 'identity.verification_session.verified',
      created: now,
      data: {
        object: {
          id: 'vs_123',
          status: 'verified',
          metadata: {
            envelopeId: 'envelope_999',
            recipientId: '7',
          },
        },
      },
    });
    const stripeSig = createHmac('sha256', 'whsec_stripe_idv_test_secret')
      .update(`${now}.${idvBody}`, 'utf8')
      .digest('hex');

    const idvRes = await consumer.handleBiometricIdv({
      headers: { 'stripe-signature': `t=${now},v1=${stripeSig}` },
      rawBody: idvBody,
      nowSeconds: now,
    });
    expect(idvRes.status).toBe(200);
    expect(idvEvents).toEqual(['stripe_identity:VERIFIED:envelope_999']);
  });
});

describe('3. Origin-locked embed protocol', () => {
  it('encodes signing/authoring URLs and strictly rejects untrusted origins', () => {
    expect(() => normalizeEmbedHostOrigin('http://sign.oppulence.ai', { allowLocalhost: false })).toThrow();
    expect(normalizeEmbedHostOrigin('https://sign.oppulence.ai/some/path')).toBe('https://sign.oppulence.ai');

    const signEmbed = buildEmbedSigningUrl({
      host: 'https://sign.oppulence.ai',
      token: 'tok_signer_123',
      clientUserId: 'usr_9',
      options: { name: 'Jane Doe', lockName: true, language: 'en' },
    });

    expect(signEmbed.expectedOrigin).toBe('https://sign.oppulence.ai');
    expect(signEmbed.src).toContain('/embed/sign/tok_signer_123?clientUserId=usr_9#');

    const authEmbed = buildEmbedAuthoringUrl({
      host: 'https://sign.oppulence.ai',
      presignToken: 'jwt_presign_abc',
      mode: 'edit',
      envelopeId: 'envelope_123',
      options: { externalId: 'deal_42' },
    });

    expect(authEmbed.src).toContain('/embed/v2/authoring/envelope/edit/envelope_123?token=jwt_presign_abc#');

    const untrusted = parseEmbedParentMessage({
      origin: 'https://evil.example.com',
      data: { action: 'document-completed', data: { envelopeId: 'envelope_123' } },
      expectedOrigin: signEmbed.expectedOrigin,
    });
    expect(untrusted).toEqual({ kind: 'untrusted_origin', receivedOrigin: 'https://evil.example.com' });

    const trusted = parseEmbedParentMessage({
      origin: 'https://sign.oppulence.ai',
      data: { type: 'envelope-created', envelopeId: 'envelope_123', externalId: 'deal_42' },
      expectedOrigin: authEmbed.expectedOrigin,
    });
    expect(trusted).toEqual({
      kind: 'authoring',
      message: { type: 'envelope-created', envelopeId: 'envelope_123', externalId: 'deal_42' },
    });
  });
});

describe('4. Typst contract template library & structured-values extractor', () => {
  const provider = {
    legalName: 'Oppulence Engineering Inc.',
    address: '548 Market St, San Francisco, CA',
    signerName: 'Alex Morgan',
    signerEmail: 'alex@oppulence.ai',
  };

  const customer = {
    legalName: 'Acme Corp #eval("pwn") @preview/evil:0.1.0',
    address: '100 Main St, Austin, TX',
    signerName: 'Sam Rivera',
    signerEmail: 'sam@acme.test',
  };

  it('renders all 6 templates safely without Typst injection and extracts typed structured values', () => {
    expect(CONTRACT_TEMPLATE_IDS).toEqual(['msa', 'nda', 'sow', 'order-form', 'w9-ach', 'proposal']);

    const msa = renderContractTemplate('msa', {
      provider,
      customer,
      effectiveDate: '2026-12-26',
      governingLaw: 'State of Delaware',
      paymentTermsDays: 30,
      liabilityCapMinor: 5_000_000,
      currency: 'USD',
      renewalNoticeDays: 60,
    });
    expect(msa.typstSource).toContain('\\#eval');
    expect(msa.typstSource).toContain('\\@preview');
    expect(msa.fields.every((f) => f.bbox.x >= 0 && f.bbox.x <= 1 && f.bbox.y >= 0 && f.bbox.y <= 1)).toBe(true);

    const nda = renderContractTemplate('nda', {
      disclosingParty: provider,
      receivingParty: customer,
      effectiveDate: '2026-12-26',
      purpose: 'Evaluating Conduitt & Eigenn platform deployment',
      confidentialityTermYears: 3,
      governingLaw: 'State of Delaware',
    });
    expect(nda.fields.some((f) => f.externalId === 'nda.party_b_signature')).toBe(true);

    const sow = renderContractTemplate('sow', {
      provider,
      customer,
      sowNumber: 'SOW-2026-01',
      parentMsaRef: 'envelope_msa_001',
      startDate: '2027-01-01',
      endDate: '2027-03-31',
      currency: 'USD',
      totalFeeMinor: 2_500_000,
      deliverables: [
        {
          name: 'Phase 1 Integration',
          description: 'Conduitt & Eigenn Documenso rollout',
          dueDate: '2027-02-15',
          milestoneFeeMinor: 2_500_000,
        },
      ],
    });
    expect(sow.fields.some((f) => f.type === 'FILE' && f.externalId === 'sow.supporting_exhibit')).toBe(true);

    const orderForm = renderContractTemplate('order-form', {
      provider,
      customer,
      orderNumber: 'OF-2026-100',
      effectiveDate: '2026-12-26',
      termMonths: 12,
      currency: 'USD',
      billingFrequency: 'annual',
      discountPercent: 10,
      lineItems: [
        {
          itemKey: 'conduitt_enterprise',
          label: 'Conduitt Enterprise Seats',
          unitAmountMinor: 10_000,
          selectable: false,
          selectedDefault: true,
          quantityEditable: true,
          defaultQty: 10,
          minQty: 5,
          maxQty: 200,
          taxRateBps: 825,
        },
      ],
    });
    expect(orderForm.fields.some((f) => f.externalId === 'order.line_items')).toBe(true);

    const w9 = renderContractTemplate('w9-ach', {
      requesterLegalName: provider.legalName,
      vendorLegalName: 'Acme Vendor LLC',
      vendorEmail: 'ap@acme.test',
      effectiveDate: '2026-12-26',
      defaultCurrency: 'USD',
      allowInternationalWire: true,
    });
    expect(w9.fields.some((f) => f.externalId === 'w9.iban')).toBe(true);

    const extractedOrder = extractContractStructuredData('order-form', {
      envelopeId: 'envelope_of_1',
      externalId: 'deal_100',
      status: 'COMPLETED',
      manifestSha256: 'b'.repeat(64),
      metadata: orderForm.metadata,
      values: [
        {
          fieldId: 'f1',
          externalId: 'order.line_items',
          groupId: null,
          type: 'TEXT',
          value: null,
          typedValue: {
            kind: 'line_item_table',
            currency: 'USD',
            subtotalMinor: 150_000,
            taxTotalMinor: 12_375,
            grandTotalMinor: 162_375,
            items: [
              {
                itemKey: 'conduitt_enterprise',
                label: 'Conduitt Enterprise Seats',
                selected: true,
                quantity: 15,
                unitAmountMinor: 10_000,
                taxRateBps: 825,
                lineSubtotalMinor: 150_000,
                lineTaxMinor: 12_375,
                lineTotalMinor: 162_375,
              },
            ],
          },
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
        {
          fieldId: 'f2',
          externalId: 'order.billing_contact_email',
          groupId: null,
          type: 'TEXT',
          value: 'billing@acme.test',
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
        {
          fieldId: 'f3',
          externalId: 'order.customer_signature',
          groupId: null,
          type: 'SIGNATURE',
          value: 'signed',
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
      ],
    });

    expect(extractedOrder.grandTotalMinor).toBe(162_375);
    expect(extractedOrder.selectedItems).toHaveLength(1);
    expect(extractedOrder.selectedItems[0].quantity).toBe(15);
    expect(extractedOrder.billingContactEmail).toBe('billing@acme.test');

    const extractedW9 = extractContractStructuredData('w9-ach', {
      envelopeId: 'envelope_w9_1',
      externalId: 'vendor_42',
      status: 'COMPLETED',
      manifestSha256: null,
      metadata: w9.metadata,
      values: [
        {
          fieldId: 'w1',
          externalId: 'w9.tax_id',
          groupId: null,
          type: 'TEXT',
          value: '12-3456789',
          redacted: false,
          valueSha256: null,
          recipientId: 1,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
        {
          fieldId: 'w2',
          externalId: 'w9.ach_routing_number',
          groupId: null,
          type: 'TEXT',
          value: '021000021',
          redacted: false,
          valueSha256: null,
          recipientId: 1,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
        {
          fieldId: 'w3',
          externalId: 'w9.is_international_wire',
          groupId: null,
          type: 'CHECKBOX',
          value: true,
          redacted: false,
          valueSha256: null,
          recipientId: 1,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
        {
          fieldId: 'w4',
          externalId: 'w9.iban',
          groupId: null,
          type: 'TEXT',
          value: 'DE89370400440532013000',
          redacted: false,
          valueSha256: null,
          recipientId: 1,
          signedAt: '2026-12-26T12:00:00.000Z',
        },
      ],
    });

    expect(extractedW9.taxId).toBe('12-3456789');
    expect(extractedW9.achRoutingNumber).toBe('021000021');
    expect(extractedW9.isInternationalWire).toBe(true);
    expect(extractedW9.iban).toBe('DE89370400440532013000');

    const proposal = renderContractTemplate('proposal', {
      provider,
      prospect: customer,
      proposalNumber: 'PROP-2026-07',
      proposalTitle: 'Enterprise Revenue & Contract Execution Rollout',
      executiveSummary: 'Consolidates interactive proposals, deal desk validation, and PAdES-LTV signing.',
      effectiveDate: '2026-12-26',
      validUntilDate: '2027-01-31',
      currency: 'USD',
      billingFrequency: 'annual',
      discountPercent: 15,
      scopeHighlights: ['Origin-locked embedded signing', 'Automated Stripe subscription provisioning'],
      timeline: [
        {
          phase: 'Week 1',
          description: 'SDK integration & webhook ingress',
          targetDate: '2027-01-08',
        },
      ],
      packages: [
        {
          itemKey: 'conduitt_pro',
          label: 'Conduitt Growth Platform',
          unitAmountMinor: 120_000,
          selectable: false,
          selectedDefault: true,
          quantityEditable: true,
          defaultQty: 1,
          minQty: 1,
          maxQty: 10,
          taxRateBps: 0,
        },
        {
          itemKey: 'eigenn_addon',
          label: 'Eigenn AI Redline Copilot Add-On',
          unitAmountMinor: 40_000,
          selectable: true,
          selectedDefault: true,
          quantityEditable: false,
          defaultQty: 1,
          minQty: 1,
          maxQty: 1,
          taxRateBps: 0,
        },
      ],
      paymentScheduleSummary: 'Annual upfront, Net 30.',
      legalTermsSummary: 'Governed by Oppulence MSA v1.0.',
    });

    expect(proposal.typstSource).toContain('\\#eval');
    expect(proposal.typstSource).toContain('Commercial Proposal');
    expect(proposal.fields.some((f) => f.externalId === 'proposal.packages')).toBe(true);

    const extractedProposal = extractContractStructuredData('proposal', {
      envelopeId: 'envelope_prop_7',
      externalId: 'deal_prop_7',
      status: 'COMPLETED',
      manifestSha256: 'c'.repeat(64),
      metadata: proposal.metadata,
      values: [
        {
          fieldId: 'p1',
          externalId: 'proposal.packages',
          groupId: null,
          type: 'TEXT',
          value: null,
          typedValue: {
            kind: 'line_item_table',
            currency: 'USD',
            subtotalMinor: 160_000,
            taxTotalMinor: 0,
            grandTotalMinor: 160_000,
            items: [
              {
                itemKey: 'conduitt_pro',
                label: 'Conduitt Growth Platform',
                selected: true,
                quantity: 1,
                unitAmountMinor: 120_000,
                taxRateBps: 0,
                lineSubtotalMinor: 120_000,
                lineTaxMinor: 0,
                lineTotalMinor: 120_000,
              },
              {
                itemKey: 'eigenn_addon',
                label: 'Eigenn AI Redline Copilot Add-On',
                selected: true,
                quantity: 1,
                unitAmountMinor: 40_000,
                taxRateBps: 0,
                lineSubtotalMinor: 40_000,
                lineTaxMinor: 0,
                lineTotalMinor: 40_000,
              },
            ],
          },
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:15:00.000Z',
        },
        {
          fieldId: 'p2',
          externalId: 'proposal.billing_contact_email',
          groupId: null,
          type: 'TEXT',
          value: 'ap@acme.test',
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:15:00.000Z',
        },
        {
          fieldId: 'p3',
          externalId: 'proposal.purchase_order_number',
          groupId: null,
          type: 'TEXT',
          value: 'PO-90812',
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:15:00.000Z',
        },
        {
          fieldId: 'p4',
          externalId: 'proposal.net_total_minor',
          groupId: null,
          type: 'TEXT',
          value: '136000',
          typedValue: { amountMinor: 136_000, currency: 'USD' },
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:15:00.000Z',
        },
        {
          fieldId: 'p5',
          externalId: 'proposal.prospect_signature',
          groupId: null,
          type: 'SIGNATURE',
          value: 'signed',
          redacted: false,
          valueSha256: null,
          recipientId: 2,
          signedAt: '2026-12-26T12:15:00.000Z',
        },
      ],
    });

    expect(extractedProposal.proposalNumber).toBe('PROP-2026-07');
    expect(extractedProposal.selectedItems).toHaveLength(2);
    expect(extractedProposal.grandTotalMinor).toBe(160_000);
    expect(extractedProposal.netTotalMinor).toBe(136_000);
    expect(extractedProposal.purchaseOrderNumber).toBe('PO-90812');
    expect(extractedProposal.billingContactEmail).toBe('ap@acme.test');
    expect(extractedProposal.prospectSignedAt).toBe('2026-12-26T12:15:00.000Z');
  });
});

describe('5. Wave 5-6 SDK helpers, webhooks & completion handoff verification', () => {
  it('exposes all Wave 5-6 OpenAPI v2 endpoints and routes Wave 5-6 webhooks', async () => {
    expect(DOCUMENSO_OPENAPI_PATH_COUNT).toBeGreaterThanOrEqual(186);
    expect(DOCUMENSO_IDEMPOTENT_MUTATING_PATHS.has('/envelope/compile')).toBe(true);

    const requiredPaths = [
      '/envelope/compile',
      '/envelope/{envelopeId}/item/{envelopeItemId}/replace',
      '/envelope/recipient/step-up',
      '/envelope/{envelopeId}/evidence-bundle',
      '/envelope/engagement/record',
      '/envelope/{envelopeId}/engagement',
      '/envelope/{envelopeId}/versions',
      '/envelope/{envelopeId}/versions/diff',
      '/envelope/{envelopeId}/revision-comments/resolve',
      '/envelope/recipient/reassign',
      '/envelope/{envelopeId}/schedule',
      '/organisation/{organisationId}/verifications',
      '/webhook/dlq',
      '/webhook/dlq/{webhookCallId}/replay',
      '/webhook/field-validate/dry-run',
    ];

    for (const requiredPath of requiredPaths) {
      expect(DOCUMENSO_OPENAPI_OPERATIONS.some((op) => op.path === requiredPath)).toBe(true);
    }

    const handled: string[] = [];
    const consumer = createDocumensoWebhookConsumer({
      secret: TEST_SECRET,
      handlers: {
        onEnvelopeActivity: (d) => {
          handled.push(`activity:${d.eventType}:${d.page}`);
        },
        onRecipientReassigned: (d) => {
          handled.push(`reassigned:${d.previousEmail}->${d.newEmail}`);
        },
        onEnvelopeExpired: (d) => {
          handled.push(`expired:${d.envelopeId}`);
        },
        onDeliveryDispatch: (d) => {
          handled.push(`dispatch:${d.deliveryKind}:${d.recipientEmail}`);
        },
      },
    });

    const now = 1_760_000_000;
    const waveEvents = [
      {
        id: 'msg_act_1',
        body: {
          id: 'evt_act_1',
          type: 'envelope.activity',
          timestamp: '2026-12-26T12:00:00.000Z',
          data: {
            envelopeId: 'env_1',
            recipientId: 1,
            eventType: 'PAGE_VIEWED',
            page: 3,
            dwellMs: 25_000,
            deviceCategory: 'desktop',
            sessionHash: '0123456789abcdef',
            occurredAt: '2026-12-26T12:00:00.000Z',
          },
        },
      },
      {
        id: 'msg_reas_1',
        body: {
          id: 'evt_reas_1',
          type: 'recipient.reassigned',
          timestamp: '2026-12-26T12:01:00.000Z',
          data: {
            envelopeId: 'env_1',
            recipientId: 1,
            previousEmail: 'old@acme.com',
            previousName: 'Old Signer',
            newEmail: 'new@acme.com',
            newName: 'New Signer',
            reason: 'CFO signs over $50k',
            policy: 'SAME_EMAIL_DOMAIN',
            initiatedBy: 'RECIPIENT',
            reassignedAt: '2026-12-26T12:01:00.000Z',
          },
        },
      },
      {
        id: 'msg_exp_1',
        body: {
          id: 'evt_exp_1',
          type: 'envelope.expired',
          timestamp: '2026-12-26T12:02:00.000Z',
          data: {
            envelopeId: 'env_1',
            externalId: 'deal_9',
            title: 'Q4 Order Form',
            expiresAt: '2026-12-26T12:00:00.000Z',
            expiredAt: '2026-12-26T12:02:00.000Z',
          },
        },
      },
      {
        id: 'msg_disp_1',
        body: {
          id: 'evt_disp_1',
          type: 'delivery.dispatch',
          timestamp: '2026-12-26T12:03:00.000Z',
          data: {
            envelopeId: 'env_1',
            externalId: 'deal_9',
            title: 'Q4 Order Form',
            recipientId: 1,
            recipientEmail: 'buyer@acme.com',
            recipientName: 'Buyer',
            recipientRole: 'SIGNER',
            deliveryKind: 'INVITE',
            signingUrl: 'https://sign.oppulence.ai/sign/tok_123',
            token: 'tok_123',
            expiresAt: null,
            locale: 'en',
            metadata: null,
          },
        },
      },
    ];

    for (const evt of waveEvents) {
      const rawBody = JSON.stringify(evt.body);
      const res = await consumer.handle({
        headers: signStandardWebhookPayload({
          secret: TEST_SECRET,
          id: evt.id,
          timestamp: now,
          rawBody,
        }),
        rawBody,
        nowSeconds: now,
      });
      expect(res.status).toBe(200);
    }

    expect(handled).toEqual([
      'activity:PAGE_VIEWED:3',
      'reassigned:old@acme.com->new@acme.com',
      'expired:env_1',
      'dispatch:INVITE:buyer@acme.com',
    ]);
  });

  it('verifies HKDF/HMAC-SHA256 completion handoff tokens and rejects tampered or expired tokens', () => {
    const sharedSecret = 'super-secret-handoff-key-32-bytes!!';
    const key = Buffer.from(
      hkdfSync(
        'sha256',
        Buffer.from(sharedSecret, 'utf8'),
        'documenso-completion-handoff-salt-v1',
        'documenso:completion-handoff:v1',
        32,
      ),
    );

    const payload = {
      envelopeId: 'env_pay_1',
      recipientId: 7,
      externalId: 'deal_pay_1',
      netTotalMinor: 125_000,
      depositMinor: 25_000,
      currency: 'USD',
      structuredValuesSha256: 'a'.repeat(64),
      issuedAt: 1_760_000_000,
      expiresAt: 1_760_000_900,
    };

    const payloadB64 = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
    const signingInput = `v1.${payloadB64}`;
    const sig = createHmac('sha256', key).update(signingInput, 'utf8').digest('base64url');
    const token = `${signingInput}.${sig}`;

    const verified = verifyCompletionHandoffToken({
      token,
      secret: sharedSecret,
      nowSeconds: 1_760_000_100,
    });
    expect(verified).toEqual({
      valid: true,
      payload,
    });

    const expired = verifyCompletionHandoffToken({
      token,
      secret: sharedSecret,
      nowSeconds: 1_760_001_000,
    });
    expect(expired).toEqual({
      valid: false,
      reason: 'expired',
    });

    const tampered = verifyCompletionHandoffToken({
      token: `${signingInput}.tampered_sig`,
      secret: sharedSecret,
      nowSeconds: 1_760_000_100,
    });
    expect(tampered).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    expect(
      verifyCompletionHandoffToken({
        token,
        secret: '',
        nowSeconds: 1_760_000_100,
      }),
    ).toEqual({
      valid: false,
      reason: 'signature_mismatch',
    });

    expect(
      verifyCompletionHandoffToken({
        token: 'v2.abc.def',
        secret: sharedSecret,
        nowSeconds: 1_760_000_100,
      }),
    ).toEqual({
      valid: false,
      reason: 'malformed',
    });
  });
});
