import { AppErrorCode } from '@documenso/lib/errors/app-error';
import { completeDocumentWithToken } from '@documenso/lib/server-only/document/complete-document-with-token';
import { createEnvelopeFields } from '@documenso/lib/server-only/field/create-envelope-fields';
import { extractStructuredFieldValues } from '@documenso/lib/types/envelope-metadata';
import { extractFieldInsertionValues } from '@documenso/lib/utils/envelope-signing';
import { AUDIT_LOG_REDACTED_PLACEHOLDER } from '@documenso/lib/utils/redact-audit-field';
import { hasIncompleteFields } from '@documenso/lib/utils/signing-items';
import { prisma } from '@documenso/prisma';
import { seedBlankDocument, seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';
import { FieldType, SigningStatus } from '@prisma/client';

const requestMetadata = {
  source: 'apiV2' as const,
  auth: 'session' as const,
  requestMetadata: {
    ipAddress: '198.51.100.1',
    userAgent: 'playwright-wave4-contract',
  },
};

test.describe('Wave 4 Contracts — Typed Fields, Sandboxed AST Formulas, Conditional Rules & Line-Item Tables', () => {
  test('#44 typed fields reject invalid ABA/IBAN with 422, redact sensitive fields, and emit typed values in F102', async () => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['typed-signer@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const envelopeItem = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    const [routingField, ibanField, amountField] = await Promise.all([
      prisma.field.create({
        data: {
          envelopeId: envelope.id,
          envelopeItemId: envelopeItem.id,
          recipientId: recipient.id,
          type: FieldType.TEXT,
          externalId: 'bank_routing',
          page: 1,
          positionX: 10,
          positionY: 10,
          width: 20,
          height: 5,
          customText: '',
          inserted: false,
          fieldMeta: {
            type: 'text',
            typedFormat: {
              kind: 'routing_number',
            },
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: envelope.id,
          envelopeItemId: envelopeItem.id,
          recipientId: recipient.id,
          type: FieldType.TEXT,
          externalId: 'bank_iban',
          page: 1,
          positionX: 10,
          positionY: 15,
          width: 25,
          height: 5,
          customText: '',
          inserted: false,
          fieldMeta: {
            type: 'text',
            typedFormat: {
              kind: 'iban',
            },
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: envelope.id,
          envelopeItemId: envelopeItem.id,
          recipientId: recipient.id,
          type: FieldType.NUMBER,
          externalId: 'invoice_amount',
          page: 1,
          positionX: 10,
          positionY: 20,
          width: 20,
          height: 5,
          customText: '',
          inserted: false,
          fieldMeta: {
            type: 'number',
            typedFormat: {
              kind: 'currency_minor',
              currency: 'USD',
              minMinor: 100,
            },
          },
        },
      }),
    ]);

    expect(() =>
      extractFieldInsertionValues({
        field: routingField,
        fieldValue: {
          type: FieldType.TEXT,
          value: '021000022',
        },
        documentMeta: {
          timezone: 'UTC',
          dateFormat: 'yyyy-MM-dd',
          typedSignatureEnabled: true,
        },
      }),
    ).toThrow(/ABA bank routing/i);

    expect(() =>
      extractFieldInsertionValues({
        field: ibanField,
        fieldValue: {
          type: FieldType.TEXT,
          value: 'DE89370400440532013001',
        },
        documentMeta: {
          timezone: 'UTC',
          dateFormat: 'yyyy-MM-dd',
          typedSignatureEnabled: true,
        },
      }),
    ).toThrow(/IBAN/i);

    const validRouting = extractFieldInsertionValues({
      field: routingField,
      fieldValue: {
        type: FieldType.TEXT,
        value: '021000021',
      },
      documentMeta: {
        timezone: 'UTC',
        dateFormat: 'yyyy-MM-dd',
        typedSignatureEnabled: true,
      },
    });
    const validAmount = extractFieldInsertionValues({
      field: amountField,
      fieldValue: {
        type: FieldType.NUMBER,
        value: '25000',
      },
      documentMeta: {
        timezone: 'UTC',
        dateFormat: 'yyyy-MM-dd',
        typedSignatureEnabled: true,
      },
    });

    await prisma.field.update({
      where: {
        id: routingField.id,
      },
      data: validRouting,
    });
    await prisma.field.update({
      where: {
        id: amountField.id,
      },
      data: validAmount,
    });

    const updatedFields = await prisma.field.findMany({
      where: {
        envelopeId: envelope.id,
      },
    });
    const structured = extractStructuredFieldValues(updatedFields);
    const routingOut = structured.find((v) => v.externalId === 'bank_routing');
    const amountOut = structured.find((v) => v.externalId === 'invoice_amount');

    expect(routingOut?.redacted).toBe(true);
    expect(routingOut?.value).toBe(AUDIT_LOG_REDACTED_PLACEHOLDER);
    expect(amountOut?.redacted).toBe(false);
    expect(amountOut?.typedValue).toMatchObject({
      kind: 'currency_minor',
      currency: 'USD',
      amountMinor: 25000,
    });
  });

  test('#45 formula DAG rejects cycles with 422 and completeDocumentWithToken overwrites tampered totals', async () => {
    const { owner, team } = await seedTeam();
    const draftEnv = await seedBlankDocument(owner, team.id, {
      internalVersion: 2,
    });
    const draftRecipient = await prisma.recipient.create({
      data: {
        envelopeId: draftEnv.id,
        email: 'cycle-check@test.documenso.com',
        name: 'Cycle Check',
        token: `tok_${Date.now()}_cycle`,
      },
    });

    await expect(
      createEnvelopeFields({
        userId: owner.id,
        teamId: team.id,
        id: { type: 'envelopeId', id: draftEnv.id },
        requestMetadata,
        fields: [
          {
            recipientId: draftRecipient.id,
            type: FieldType.NUMBER,
            externalId: 'a',
            page: 1,
            positionX: 10,
            positionY: 10,
            width: 15,
            height: 5,
            fieldMeta: {
              type: 'number',
              formula: { expression: 'b + 1', precision: 0, outputMode: 'integer_minor' },
            },
          },
          {
            recipientId: draftRecipient.id,
            type: FieldType.NUMBER,
            externalId: 'b',
            page: 1,
            positionX: 30,
            positionY: 10,
            width: 15,
            height: 5,
            fieldMeta: {
              type: 'number',
              formula: { expression: 'a + 1', precision: 0, outputMode: 'integer_minor' },
            },
          },
        ],
      }),
    ).rejects.toMatchObject({
      code: AppErrorCode.UNPROCESSABLE_ENTITY,
      statusCode: 422,
    });

    // Server-authoritative recomputation overwrites tampered formula total on completion
    const pendingEnv = await seedPendingDocument(owner, team.id, ['formula-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });
    const item = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });

    const [, , totalField] = await Promise.all([
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.NUMBER,
          externalId: 'qty',
          page: 1,
          positionX: 10,
          positionY: 10,
          width: 15,
          height: 5,
          customText: '4',
          inserted: true,
          fieldMeta: {
            type: 'number',
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.NUMBER,
          externalId: 'unit_price',
          page: 1,
          positionX: 30,
          positionY: 10,
          width: 15,
          height: 5,
          customText: '12.50',
          inserted: true,
          fieldMeta: {
            type: 'number',
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.NUMBER,
          externalId: 'line_total',
          page: 1,
          positionX: 50,
          positionY: 10,
          width: 15,
          height: 5,
          // Client-tampered total that must be overwritten server-side
          customText: '0.01',
          inserted: true,
          fieldMeta: {
            type: 'number',
            formula: {
              expression: 'ROUND_HALF_UP(qty * unit_price, 2)',
              precision: 2,
              outputMode: 'decimal',
            },
          },
        },
      }),
    ]);

    await completeDocumentWithToken({
      token: recipient.token,
      id: { type: 'envelopeId', id: pendingEnv.id },
    });

    const recomputedTotal = await prisma.field.findUniqueOrThrow({
      where: {
        id: totalField.id,
      },
    });
    expect(recomputedTotal.customText).toBe('50.00');
  });

  test('#46 conditional rules reject cycles with 422, enforce conditionally-required fields, and strip hidden fields pre-seal', async () => {
    const { owner, team } = await seedTeam();
    const cycleEnv = await seedBlankDocument(owner, team.id, {
      internalVersion: 2,
    });
    const cycleRecipient = await prisma.recipient.create({
      data: {
        envelopeId: cycleEnv.id,
        email: 'cond-cycle@test.documenso.com',
        name: 'Cond Cycle',
        token: `tok_${Date.now()}_cond_cycle`,
      },
    });

    await expect(
      createEnvelopeFields({
        userId: owner.id,
        teamId: team.id,
        id: {
          type: 'envelopeId',
          id: cycleEnv.id,
        },
        requestMetadata,
        fields: [
          {
            recipientId: cycleRecipient.id,
            type: FieldType.TEXT,
            externalId: 'cond_a',
            page: 1,
            positionX: 10,
            positionY: 10,
            width: 15,
            height: 5,
            fieldMeta: {
              type: 'text',
              visibilityRule: {
                fieldExternalId: 'cond_b',
                op: 'eq',
                value: 'yes',
              },
            },
          },
          {
            recipientId: cycleRecipient.id,
            type: FieldType.TEXT,
            externalId: 'cond_b',
            page: 1,
            positionX: 30,
            positionY: 10,
            width: 15,
            height: 5,
            fieldMeta: {
              type: 'text',
              visibilityRule: {
                fieldExternalId: 'cond_a',
                op: 'eq',
                value: 'yes',
              },
            },
          },
        ],
      }),
    ).rejects.toMatchObject({
      code: AppErrorCode.UNPROCESSABLE_ENTITY,
      statusCode: 422,
    });

    const pendingEnv = await seedPendingDocument(owner, team.id, ['cond-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });
    const item = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });

    const [, reqField, hiddenField] = await Promise.all([
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.TEXT,
          externalId: 'entity_type',
          page: 1,
          positionX: 10,
          positionY: 10,
          width: 15,
          height: 5,
          customText: 'CORP',
          inserted: true,
          fieldMeta: {
            type: 'text',
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.TEXT,
          externalId: 'corp_ein',
          page: 1,
          positionX: 10,
          positionY: 20,
          width: 15,
          height: 5,
          customText: '',
          inserted: false,
          fieldMeta: {
            type: 'text',
            visibilityRule: {
              fieldExternalId: 'entity_type',
              op: 'eq',
              value: 'CORP',
            },
            requiredRule: {
              fieldExternalId: 'entity_type',
              op: 'eq',
              value: 'CORP',
            },
          },
        },
      }),
      prisma.field.create({
        data: {
          envelopeId: pendingEnv.id,
          envelopeItemId: item.id,
          recipientId: recipient.id,
          type: FieldType.TEXT,
          externalId: 'sole_prop_note',
          page: 1,
          positionX: 10,
          positionY: 30,
          width: 15,
          height: 5,
          customText: 'SHOULD_BE_STRIPPED',
          inserted: true,
          fieldMeta: {
            type: 'text',
            required: true,
            visibilityRule: {
              fieldExternalId: 'entity_type',
              op: 'eq',
              value: 'INDIVIDUAL',
            },
          },
        },
      }),
    ]);

    await expect(
      completeDocumentWithToken({
        token: recipient.token,
        id: {
          type: 'envelopeId',
          id: pendingEnv.id,
        },
      }),
    ).rejects.toMatchObject({
      code: AppErrorCode.UNPROCESSABLE_ENTITY,
      statusCode: 422,
    });

    await prisma.field.update({
      where: {
        id: reqField.id,
      },
      data: {
        customText: '12-3456789',
        inserted: true,
      },
    });

    await completeDocumentWithToken({
      token: recipient.token,
      id: {
        type: 'envelopeId',
        id: pendingEnv.id,
      },
    });

    const afterHidden = await prisma.field.findUniqueOrThrow({
      where: {
        id: hiddenField.id,
      },
    });
    expect(afterHidden.inserted).toBe(false);
    expect(afterHidden.customText).toBe('');

    const allFieldsAfter = await prisma.field.findMany({
      where: {
        envelopeId: pendingEnv.id,
      },
    });
    const visibleAfter = allFieldsAfter.filter((f) => f.id !== hiddenField.id);
    expect(hasIncompleteFields(2, visibleAfter)).toBe(false);
  });

  test('#47 line-item table recomputes integer minor totals server-side and rejects tampered prices', async () => {
    const { owner, team } = await seedTeam();
    const pendingEnv = await seedPendingDocument(owner, team.id, ['order-signer@test.documenso.com']);
    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });
    const item = await prisma.envelopeItem.findFirstOrThrow({
      where: {
        envelopeId: pendingEnv.id,
      },
    });

    const tableField = await prisma.field.create({
      data: {
        envelopeId: pendingEnv.id,
        envelopeItemId: item.id,
        recipientId: recipient.id,
        type: FieldType.TEXT,
        externalId: 'order_table',
        page: 1,
        positionX: 10,
        positionY: 10,
        width: 80,
        height: 25,
        customText: JSON.stringify({
          kind: 'line_item_table',
          currency: 'USD',
          items: [
            { itemKey: 'plan', selected: true, quantity: 1, unitAmountMinor: 1 },
            { itemKey: 'seats', selected: true, quantity: 3, unitAmountMinor: 1 },
          ],
          grandTotalMinor: 2,
        }),
        inserted: true,
        fieldMeta: {
          type: 'text',
          lineItemTable: {
            currency: 'USD',
            rows: [
              {
                itemKey: 'plan',
                label: 'Annual Plan',
                unitAmountMinor: 50_000,
                currency: 'USD',
                selectable: false,
                selectedDefault: true,
                quantityEditable: false,
                defaultQty: 1,
                minQty: 1,
                maxQty: 1,
                taxRateBps: 1000,
              },
              {
                itemKey: 'seats',
                label: 'Seat Pack',
                unitAmountMinor: 2500,
                currency: 'USD',
                selectable: true,
                selectedDefault: true,
                quantityEditable: true,
                defaultQty: 1,
                minQty: 1,
                maxQty: 20,
                taxRateBps: 1000,
              },
            ],
          },
        },
      },
    });

    // Direct API submission with forged unitAmountMinor -> 422
    expect(() =>
      extractFieldInsertionValues({
        field: tableField,
        fieldValue: {
          type: FieldType.TEXT,
          value: JSON.stringify({
            selections: [{ itemKey: 'seats', selected: true, quantity: 3, unitAmountMinor: 1 }],
          }),
        },
        documentMeta: { timezone: 'UTC', dateFormat: 'yyyy-MM-dd', typedSignatureEnabled: true },
      }),
    ).toThrow();

    await completeDocumentWithToken({
      token: recipient.token,
      id: { type: 'envelopeId', id: pendingEnv.id },
    });

    const finalizedTable = await prisma.field.findUniqueOrThrow({
      where: {
        id: tableField.id,
      },
    });
    const parsed = JSON.parse(finalizedTable.customText) as {
      subtotalMinor: number;
      taxTotalMinor: number;
      grandTotalMinor: number;
    };

    // plan: 50000 + 5000 tax; seats x3: 7500 + 750 tax -> subtotal 57500, tax 5750, grandTotal 63250
    expect(parsed.subtotalMinor).toBe(57_500);
    expect(parsed.taxTotalMinor).toBe(5750);
    expect(parsed.grandTotalMinor).toBe(63_250);

    const structuredTable = extractStructuredFieldValues([finalizedTable]);
    expect(structuredTable[0]?.typedValue).toMatchObject({
      kind: 'line_item_table',
      currency: 'USD',
      subtotalMinor: 57_500,
      taxTotalMinor: 5750,
      grandTotalMinor: 63_250,
    });

    const updatedRecipient = await prisma.recipient.findUniqueOrThrow({
      where: {
        id: recipient.id,
      },
    });
    expect(updatedRecipient.signingStatus).toBe(SigningStatus.SIGNED);
  });
});
