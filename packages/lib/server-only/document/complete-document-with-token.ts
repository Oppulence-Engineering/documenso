import { createHash } from 'node:crypto';
import { DEFAULT_DOCUMENT_DATE_FORMAT } from '@documenso/lib/constants/date-formats';
import { DEFAULT_DOCUMENT_TIME_ZONE } from '@documenso/lib/constants/time-zones';
import { DOCUMENT_AUDIT_LOG_TYPE, RECIPIENT_DIFF_TYPE } from '@documenso/lib/types/document-audit-logs';
import type { RequestMetadata } from '@documenso/lib/universal/extract-request-metadata';
import { createDocumentAuditLogData } from '@documenso/lib/utils/document-audit-logs';
import { redactAuditFieldValue } from '@documenso/lib/utils/redact-audit-field';
import { assertRecipientFieldsComplete } from '@documenso/lib/utils/signing-items';
import { prisma } from '@documenso/prisma';
import {
  DocumentSigningOrder,
  EnvelopeType,
  FieldType,
  Prisma,
  RecipientRole,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { DateTime } from 'luxon';

import { AppError, AppErrorCode } from '../../errors/app-error';
import { jobs } from '../../jobs/client';
import { DocumentAccessAuth, type TRecipientAccessAuth } from '../../types/document-auth';
import { ZFieldMetaSchema } from '../../types/field-meta';
import { isTspEnvelope } from '../../types/signature-level';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import { evaluateEnvelopeFieldRules } from '../../universal/conditional-fields';
import { recomputeEnvelopeFormulaFields } from '../../universal/formula-ast';
import { parseAndRecomputeLineItemTableValue } from '../../universal/line-item-table';
import { validateTypedFieldValue } from '../../universal/typed-fields';
import { extractDocumentAuthMethods } from '../../utils/document-auth';
import type { EnvelopeIdOptions } from '../../utils/envelope';
import { mapSecondaryIdToDocumentId, unsafeBuildEnvelopeIdQuery } from '../../utils/envelope';
import { getRecipientsInActiveSigningStep, isRecipientTurnBySigningOrder } from '../../utils/recipient-groups';
import { isRecipientBefore } from '../../utils/recipients';
import { evaluateRecipientRoutingCondition } from '../../utils/routing-condition';
import { resolveEffectiveAccessPinHash, verifyRecipientPinSessionCookie } from '../auth/access-pin';
import { assertEnvelopeAccessPolicy } from '../auth/enforce-access-policy';
import {
  assertStepUpAuthCounselCleared,
  STEP_UP_MAX_AGE_SECONDS,
  type StepUpAssertionInput,
  type VerifiedStepUpAssertion,
  verifyStepUpAssertion,
} from '../auth/step-up-assertion';
import { lockEnvelope } from '../envelope/lock-envelope';
import { isRecipientIdvSatisfied } from '../idv/identity-verification-provider';
import { getIsRecipientsTurnToSign } from '../recipient/get-is-recipient-turn';
import { assertSenderNotDisabled } from '../user/assert-user-not-disabled';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';
import { runFieldValidationWebhookHook } from '../webhooks/v2/run-field-validation-hook';
import { assertRecipientAccess2FA } from './assert-recipient-access-2fa';
import { assertRecipientCanComplete } from './assert-recipient-can-complete';
import { isRecipientAuthorized } from './is-recipient-authorized';

export type CompleteDocumentWithTokenOptions = {
  token: string;
  id: EnvelopeIdOptions;
  userId?: number;
  accessAuthOptions?: TRecipientAccessAuth;
  hasVerifiedAccess2FASession?: boolean;
  cookieHeader?: string | null;
  getHeader?: (headerName: string) => string | undefined | null;
  requestMetadata?: RequestMetadata;
  nextSigner?: {
    email: string;
    name: string;
  };
  /**
   * Override the recipient information. This will only work if the recipient
   * does not have a name or email set.
   */
  recipientOverride?: {
    email?: string;
    name?: string;
  };
  esignConsent?: {
    accepted: true;
    consentedAtIso?: string;
    disclosureVersion?: string;
  };
  stepUpAssertion?: StepUpAssertionInput;
};

const computeFieldValidationSnapshotHash = (
  fields: ReadonlyArray<{
    secondaryId: string;
    externalId: string | null;
    groupId: string | null;
    type: FieldType;
    customText: string;
    inserted: boolean;
  }>,
): string => {
  const canonical = [...fields]
    .sort((a, b) => a.secondaryId.localeCompare(b.secondaryId))
    .map((field) => ({
      secondaryId: field.secondaryId,
      externalId: field.externalId,
      groupId: field.groupId,
      type: field.type,
      customText: field.customText,
      inserted: field.inserted,
    }));

  return createHash('sha256').update(JSON.stringify(canonical), 'utf8').digest('hex');
};

export const completeDocumentWithToken = async ({
  token,
  id,
  userId,
  accessAuthOptions,
  hasVerifiedAccess2FASession,
  cookieHeader,
  getHeader,
  requestMetadata,
  nextSigner: dictatedNextSigner,
  recipientOverride,
  esignConsent,
  stepUpAssertion,
}: CompleteDocumentWithTokenOptions) => {
  const envelope = await prisma.envelope.findFirst({
    where: {
      ...unsafeBuildEnvelopeIdQuery(id, EnvelopeType.DOCUMENT),
      recipients: {
        some: {
          token,
        },
      },
    },
    include: {
      documentMeta: true,
      team: {
        select: {
          organisation: {
            select: {
              organisationGlobalSettings: {
                select: {
                  accessPolicyJson: true,
                },
              },
            },
          },
        },
      },
      recipients: {
        where: {
          token,
        },
      },
    },
  });

  // The most common cause is a stale signing page: the document was deleted,
  // or the recipient was removed, after the link was opened. Surface a
  // NOT_FOUND instead of leaking a Prisma P2025 as a 500.
  if (!envelope) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: 'Document not found for the provided signing token',
      statusCode: 404,
    });
  }

  await assertSenderNotDisabled({ userId: envelope.userId });

  const legacyDocumentId = mapSecondaryIdToDocumentId(envelope.secondaryId);

  if (envelope.recipients.length === 0) {
    throw new AppError(AppErrorCode.NOT_FOUND, {
      message: `Document ${envelope.id} has no recipient with the provided token`,
      statusCode: 404,
    });
  }

  const [recipient] = envelope.recipients;

  await assertEnvelopeAccessPolicy({
    envelopeId: envelope.id,
    orgAccessPolicy: envelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
    envelopeAccessPolicy: envelope.accessPolicyJson,
    getHeader: getHeader ?? (() => undefined),
    remoteAddress: requestMetadata?.socketRemoteAddress ?? null,
    recipient: {
      id: recipient.id,
      email: recipient.email,
      name: recipient.name,
    },
  });

  assertRecipientCanComplete(envelope, recipient);

  if (envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
    const isRecipientsTurn = await getIsRecipientsTurnToSign({
      token: recipient.token,
    });

    if (!isRecipientsTurn) {
      throw new AppError(AppErrorCode.RECIPIENT_OUT_OF_TURN, {
        message: `Recipient ${recipient.id} attempted to complete the document before it was their turn`,
        statusCode: 400,
      });
    }
  }

  const { derivedRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: envelope.authOptions,
    recipientAuth: recipient.authOptions,
  });

  if (derivedRecipientAccessAuth.includes(DocumentAccessAuth.ACCOUNT)) {
    const isAccountAuthorized = await isRecipientAuthorized({
      type: 'ACCESS',
      documentAuthOptions: envelope.authOptions,
      recipient,
      userId,
      hasVerifiedAccess2FASession: true,
    });

    if (!isAccountAuthorized) {
      throw new AppError(AppErrorCode.UNAUTHORIZED, {
        message: 'Account authentication required',
        statusCode: 403,
      });
    }
  }

  await assertRecipientAccess2FA({
    envelope,
    recipient,
    accessAuthOptions,
    hasVerifiedAccess2FASession,
    userId,
    requestMetadata,
  });

  const effectivePinHash = resolveEffectiveAccessPinHash({
    envelopeAccessPinHash: envelope.accessPinHash,
    recipientAccessPinHash: recipient.accessPinHash,
  });

  if (effectivePinHash) {
    const hasVerifiedPin = verifyRecipientPinSessionCookie({
      cookieHeader,
      envelopeId: envelope.id,
      recipientId: recipient.id,
      pinHash: effectivePinHash,
    });

    if (!hasVerifiedPin) {
      throw new AppError(AppErrorCode.FORBIDDEN, {
        message: 'Document access PIN verification is required',
        statusCode: 403,
      });
    }
  }

  if (
    !isRecipientIdvSatisfied({
      envelopeRequireIdv: envelope.requireIdv,
      recipientRequireIdv: recipient.requireIdv,
      idvStatus: recipient.idvStatus,
    })
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Identity verification is required before signing this document',
      statusCode: 403,
    });
  }

  let verifiedStepUp: VerifiedStepUpAssertion | null = null;

  if (stepUpAssertion !== undefined || envelope.requireFreshStepUp) {
    assertStepUpAuthCounselCleared();
  }

  if (envelope.requireFreshStepUp) {
    let expectedStepUpEmail = recipient.email || recipientOverride?.email || '';

    if (!expectedStepUpEmail) {
      const emailField = await prisma.field.findFirst({
        where: {
          envelopeId: envelope.id,
          recipientId: recipient.id,
          type: FieldType.EMAIL,
        },
        select: {
          customText: true,
        },
      });

      expectedStepUpEmail = emailField?.customText?.trim() ?? '';
    }

    try {
      verifiedStepUp = await verifyStepUpAssertion({
        assertionInput: stepUpAssertion,
        expectedEmail: expectedStepUpEmail,
        expectedEnvelopeId: envelope.id,
        expectedRecipientId: recipient.id,
      });
    } catch (err) {
      const failureReason = err instanceof Error ? err.message : 'Step-up authentication failed';

      await prisma.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_FAILED,
          envelopeId: envelope.id,
          user: {
            id: userId ?? null,
            email: recipient.email,
            name: recipient.name,
          },
          requestMetadata,
          data: {
            recipientId: recipient.id,
            recipientEmail: recipient.email,
            recipientName: recipient.name,
            stepUpMethod: stepUpAssertion?.method ?? null,
            reason: failureReason.slice(0, 200),
          },
        }),
      });

      throw err;
    }
  }

  // Synchronous pre-seal `field.validate` hook (F092/F093 / #19): executed BEFORE
  // acquiring the envelope row lock, marking the recipient signed, or enqueueing sealing.
  // A SHA-256 snapshot digest is re-verified inside `lockEnvelope` to prevent TOCTOU bypasses.
  let validatedFieldsSnapshotHash: string | null = null;

  if (envelope.validationWebhookId) {
    const recipientFieldsForValidation = await prisma.field.findMany({
      where: {
        envelopeId: envelope.id,
        recipientId: recipient.id,
      },
      select: {
        secondaryId: true,
        externalId: true,
        groupId: true,
        type: true,
        customText: true,
        inserted: true,
      },
    });

    validatedFieldsSnapshotHash = computeFieldValidationSnapshotHash(recipientFieldsForValidation);

    await runFieldValidationWebhookHook({
      envelope: {
        id: envelope.id,
        externalId: envelope.externalId,
        teamId: envelope.teamId,
        validationWebhookId: envelope.validationWebhookId,
        validationFailMode: envelope.validationFailMode,
      },
      recipient: {
        id: recipient.id,
        email: recipient.email || recipientOverride?.email || '',
      },
      fields: recipientFieldsForValidation,
    });
  }

  // Signing a field takes the same lock, so no field can change between the checks below and
  // the recipient being marked as signed.
  const { recipientName, recipientEmail, hasPendingRecipients, nextRecipientsToNotify, shouldTriggerSeal } =
    await prisma.$transaction(async (tx) => {
      const lockedEnvelope = await lockEnvelope(tx, envelope.id);

      const lockedRecipient = await tx.recipient.findFirst({
        where: {
          id: recipient.id,
          envelopeId: envelope.id,
        },
      });

      if (!lockedRecipient) {
        throw new AppError(AppErrorCode.NOT_FOUND, {
          message: `Document ${envelope.id} has no recipient with the provided token`,
          statusCode: 404,
        });
      }

      const lockedEffectivePinHash = resolveEffectiveAccessPinHash({
        envelopeAccessPinHash: lockedEnvelope.accessPinHash,
        recipientAccessPinHash: lockedRecipient.accessPinHash,
      });

      if (
        lockedEffectivePinHash &&
        !verifyRecipientPinSessionCookie({
          cookieHeader,
          envelopeId: lockedEnvelope.id,
          recipientId: lockedRecipient.id,
          pinHash: lockedEffectivePinHash,
        })
      ) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Document access PIN verification is required',
          statusCode: 403,
        });
      }

      if (
        !isRecipientIdvSatisfied({
          envelopeRequireIdv: lockedEnvelope.requireIdv,
          recipientRequireIdv: lockedRecipient.requireIdv,
          idvStatus: lockedRecipient.idvStatus,
        })
      ) {
        throw new AppError(AppErrorCode.FORBIDDEN, {
          message: 'Identity verification is required before signing this document',
          statusCode: 403,
        });
      }

      if (lockedEnvelope.requireFreshStepUp && !verifiedStepUp) {
        throw new AppError(AppErrorCode.UNAUTHORIZED, {
          message: 'Fresh step-up authentication is required before signing',
          statusCode: 401,
        });
      }

      if (verifiedStepUp) {
        // Single-use replay protection across all envelopes: consume the step-up assertion hash atomically.
        const replayHash = createHash('sha256').update(`stepup:${verifiedStepUp.assertionHash}`, 'utf8').digest('hex');

        try {
          await tx.consumedRecipientOtp.create({
            data: {
              digest: replayHash,
              expiresAt: new Date(Date.now() + STEP_UP_MAX_AGE_SECONDS * 2 * 1000),
            },
          });
        } catch (error) {
          if (error instanceof Prisma.PrismaClientKnownRequestError && error.code === 'P2002') {
            throw new AppError(AppErrorCode.UNAUTHORIZED, {
              message: 'Step-up assertion has already been used',
              statusCode: 401,
            });
          }

          throw error;
        }

        await tx.documentAuditLog.create({
          data: createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_STEP_UP_VERIFIED,
            envelopeId: envelope.id,
            user: {
              id: userId ?? null,
              email: lockedRecipient.email,
              name: lockedRecipient.name,
            },
            requestMetadata,
            data: {
              recipientId: lockedRecipient.id,
              recipientEmail: lockedRecipient.email,
              recipientName: lockedRecipient.name,
              stepUpMethod: verifiedStepUp.stepUpMethod,
              assertionHash: verifiedStepUp.assertionHash,
              authTime: verifiedStepUp.authTime,
            },
          }),
        });
      }

      assertRecipientCanComplete(lockedEnvelope, lockedRecipient);

      let fields = await tx.field.findMany({
        where: {
          envelopeId: envelope.id,
          recipientId: lockedRecipient.id,
        },
      });

      if (validatedFieldsSnapshotHash !== null) {
        const currentSnapshotHash = computeFieldValidationSnapshotHash(fields);

        if (currentSnapshotHash !== validatedFieldsSnapshotHash) {
          throw new AppError(AppErrorCode.INVALID_REQUEST, {
            message: 'One or more fields were modified while validation was in progress. Please submit again.',
            statusCode: 409,
          });
        }
      }

      // Evaluate conditional visibility & requirement rules across all envelope fields
      // BEFORE date auto-insertion, formula recomputation, and completion checks so hidden
      // fields are stripped and never flattened onto the sealed PDF.
      const allEnvelopeFieldsInitial = await tx.field.findMany({
        where: {
          envelopeId: envelope.id,
        },
        orderBy: {
          id: 'asc',
        },
      });

      const fieldRuleStates = evaluateEnvelopeFieldRules(allEnvelopeFieldsInitial);

      const hiddenRecipientFieldIds = fields
        .filter((field) => fieldRuleStates.get(field.id)?.visible === false)
        .map((field) => field.id);

      if (hiddenRecipientFieldIds.length > 0) {
        await tx.signature.deleteMany({
          where: {
            fieldId: {
              in: hiddenRecipientFieldIds,
            },
          },
        });

        await tx.field.updateMany({
          where: {
            id: {
              in: hiddenRecipientFieldIds,
            },
          },
          data: {
            customText: '',
            inserted: false,
          },
        });

        const hiddenIdSet = new Set(hiddenRecipientFieldIds);

        fields = fields.map((field) => {
          if (hiddenIdSet.has(field.id)) {
            return {
              ...field,
              customText: '',
              inserted: false,
            };
          }

          return field;
        });
      }

      // This should be scoped to the current recipient and exclude conditionally-hidden date fields.
      const uninsertedDateFields = fields.filter(
        (field) => field.type === FieldType.DATE && !field.inserted && fieldRuleStates.get(field.id)?.visible !== false,
      );

      let recipientName = lockedRecipient.name;
      let recipientEmail = lockedRecipient.email;

      // Only trim the name if it's been derived.
      if (!recipientName) {
        recipientName = (
          recipientOverride?.name ||
          fields.find((field) => field.type === FieldType.NAME)?.customText ||
          ''
        ).trim();
      }

      // Only trim the email if it's been derived.
      if (!lockedRecipient.email) {
        recipientEmail = (
          recipientOverride?.email ||
          fields.find((field) => field.type === FieldType.EMAIL)?.customText ||
          ''
        )
          .trim()
          .toLowerCase();
      }

      if (!recipientEmail) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: 'Recipient email is required',
        });
      }

      // Auto-insert all un-inserted date fields for V2 envelopes at completion time.
      if (envelope.internalVersion === 2 && uninsertedDateFields.length > 0) {
        const formattedDate = DateTime.now()
          .setZone(envelope.documentMeta?.timezone ?? DEFAULT_DOCUMENT_TIME_ZONE)
          .toFormat(envelope.documentMeta?.dateFormat ?? DEFAULT_DOCUMENT_DATE_FORMAT);

        const newDateFieldValues = {
          customText: formattedDate,
          inserted: true,
        };

        await tx.field.updateMany({
          where: {
            id: {
              in: uninsertedDateFields.map((field) => field.id),
            },
          },
          data: {
            ...newDateFieldValues,
          },
        });

        // Create audit log entries for each auto-inserted date field.
        await tx.documentAuditLog.createMany({
          data: uninsertedDateFields.map((field) =>
            createDocumentAuditLogData({
              type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
              envelopeId: envelope.id,
              user: {
                email: recipientEmail,
                name: recipientName,
              },
              requestMetadata,
              data: {
                recipientEmail: recipientEmail,
                recipientId: lockedRecipient.id,
                recipientName: recipientName,
                recipientRole: lockedRecipient.role,
                fieldId: field.secondaryId,
                field: redactAuditFieldValue({
                  fieldId: field.secondaryId,
                  fieldType: FieldType.DATE,
                  value: formattedDate,
                }),
              },
            }),
          ),
        });

        // Update the local fields array so the subsequent validation check passes.
        const autoInsertedDateIds = new Set(uninsertedDateFields.map((field) => field.id));
        fields = fields.map((field) => {
          if (autoInsertedDateIds.has(field.id)) {
            return {
              ...field,
              ...newDateFieldValues,
            };
          }

          return field;
        });
      }

      // Server-authoritative recomputation of visible line-item tables BEFORE formula
      // recomputation so sibling formulas can read authoritative `grandTotalMinor` and
      // any client-tampered prices/totals are overwritten prior to sealing.
      for (let i = 0; i < fields.length; i += 1) {
        const field = fields[i];

        if (fieldRuleStates.get(field.id)?.visible === false || !field.fieldMeta) {
          continue;
        }

        const parsedMeta = ZFieldMetaSchema.safeParse(field.fieldMeta);

        if (parsedMeta.success && parsedMeta.data?.type === 'text' && parsedMeta.data.lineItemTable) {
          const recomputedTable = parseAndRecomputeLineItemTableValue(
            parsedMeta.data.lineItemTable,
            field.inserted ? field.customText : '',
            {
              allowExistingComputed: true,
            },
          );
          const canonicalJson = JSON.stringify(recomputedTable);

          await tx.field.update({
            where: {
              id: field.id,
            },
            data: {
              customText: canonicalJson,
              inserted: true,
            },
          });

          fields[i] = {
            ...field,
            customText: canonicalJson,
            inserted: true,
          };
        }
      }

      // Server-authoritative recomputation of all visible AST formula fields in the envelope
      // before completion/sealing, overwriting any client-tampered values.
      const allEnvelopeFieldsForFormula = await tx.field.findMany({
        where: {
          envelopeId: envelope.id,
        },
        orderBy: {
          id: 'asc',
        },
      });

      const visibleFieldsForFormula = allEnvelopeFieldsForFormula.map((field) => {
        if (fieldRuleStates.get(field.id)?.visible === false) {
          return {
            ...field,
            customText: '',
            inserted: false,
          };
        }

        return field;
      });

      const recomputedFormulaValues = recomputeEnvelopeFormulaFields(visibleFieldsForFormula);

      if (recomputedFormulaValues.size > 0) {
        for (const [formulaFieldId, computedValue] of recomputedFormulaValues.entries()) {
          if (fieldRuleStates.get(formulaFieldId)?.visible === false) {
            continue;
          }

          await tx.field.update({
            where: {
              id: formulaFieldId,
            },
            data: {
              customText: computedValue,
              inserted: true,
            },
          });
        }

        fields = fields.map((field) => {
          if (fieldRuleStates.get(field.id)?.visible === false) {
            return field;
          }

          const computedValue = recomputedFormulaValues.get(field.id);

          if (computedValue !== undefined) {
            return {
              ...field,
              customText: computedValue,
              inserted: true,
            };
          }

          return field;
        });
      }

      // Reject missing conditionally-required visible fields with 422 before standard completion checks.
      const visibleRecipientFields = fields.filter((field) => fieldRuleStates.get(field.id)?.visible !== false);

      for (const field of visibleRecipientFields) {
        const ruleState = fieldRuleStates.get(field.id);

        if (ruleState?.required && !field.inserted) {
          throw new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
            message: `Conditionally required field ${field.externalId ?? field.id} must be completed`,
            statusCode: 422,
          });
        }
      }

      assertRecipientFieldsComplete({
        internalVersion: envelope.internalVersion,
        recipientId: lockedRecipient.id,
        fields: visibleRecipientFields,
      });

      // Server-authoritative re-validation of typed fields before marking recipient signed.
      for (const field of fields) {
        if (!field.inserted || !field.customText.trim() || !field.fieldMeta) {
          continue;
        }

        const parsedMeta = ZFieldMetaSchema.safeParse(field.fieldMeta);

        if (
          parsedMeta.success &&
          parsedMeta.data &&
          (parsedMeta.data.type === 'text' || parsedMeta.data.type === 'number') &&
          parsedMeta.data.typedFormat
        ) {
          const typedResult = validateTypedFieldValue(field.customText, parsedMeta.data.typedFormat);

          if (!typedResult.valid) {
            throw new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
              message: `Invalid value for typed field ${field.externalId ?? field.id}: ${typedResult.errors.join('. ')}`,
              statusCode: 422,
            });
          }
        }
      }

      await tx.recipient.update({
        where: {
          id: lockedRecipient.id,
        },
        data: {
          signingStatus: SigningStatus.SIGNED,
          signedAt: new Date(),
          name: recipientName,
          email: recipientEmail,
        },
      });

      if (recipientEmail !== lockedRecipient.email || recipientName !== lockedRecipient.name) {
        await tx.documentAuditLog.create({
          data: createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED,
            envelopeId: envelope.id,
            user: {
              name: recipientName,
              email: recipientEmail,
            },
            requestMetadata,
            data: {
              recipientEmail: lockedRecipient.email,
              recipientName: lockedRecipient.name,
              recipientId: lockedRecipient.id,
              recipientRole: lockedRecipient.role,
              changes: [
                {
                  type: RECIPIENT_DIFF_TYPE.NAME,
                  from: lockedRecipient.name,
                  to: recipientName,
                },
                {
                  type: RECIPIENT_DIFF_TYPE.EMAIL,
                  from: lockedRecipient.email,
                  to: recipientEmail,
                },
              ],
            },
          }),
        });
      }

      const authOptions = extractDocumentAuthMethods({
        documentAuth: envelope.authOptions,
        recipientAuth: lockedRecipient.authOptions,
      });

      const serverStampedEsignConsent = esignConsent?.accepted
        ? {
            accepted: true as const,
            consentedAtIso: new Date().toISOString(),
            disclosureVersion: esignConsent.disclosureVersion ?? 'esign-ueta-v1',
          }
        : undefined;

      await tx.documentAuditLog.create({
        data: createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_COMPLETED,
          envelopeId: envelope.id,
          user: {
            name: recipientName,
            email: recipientEmail,
          },
          requestMetadata,
          data: {
            recipientEmail: recipientEmail,
            recipientName: recipientName,
            recipientId: lockedRecipient.id,
            recipientRole: lockedRecipient.role,
            actionAuth: authOptions.derivedRecipientActionAuth,
            ...(serverStampedEsignConsent ? { esignConsent: serverStampedEsignConsent } : {}),
          },
        }),
      });

      // Evaluate sequential routing conditions, advance past SKIPPED_BY_CONDITION recipients,
      // apply next-signer dictation, and decide sealing ALL inside the envelope row lock to
      // prevent concurrent signers from overwriting SIGNED recipients or duplicating events/jobs.
      let pendingRecipients = await tx.recipient.findMany({
        select: {
          id: true,
          signingOrder: true,
          signingStatus: true,
          name: true,
          email: true,
          role: true,
          routingConditionJson: true,
        },
        where: {
          envelopeId: envelope.id,
          signingStatus: SigningStatus.NOT_SIGNED,
          role: {
            not: RecipientRole.CC,
          },
        },
        orderBy: [
          {
            signingOrder: {
              sort: 'asc',
              nulls: 'last',
            },
          },
          {
            id: 'asc',
          },
        ],
      });

      let skippedIntermediateCount = 0;
      let nextRecipientsToNotify: Array<{ id: number }> = [];

      if (pendingRecipients.length > 0 && envelope.documentMeta?.signingOrder === DocumentSigningOrder.SEQUENTIAL) {
        const sequencing = { strictlySequential: isTspEnvelope(envelope) };

        const allEnvelopeFields = await tx.field.findMany({
          where: {
            envelopeId: envelope.id,
          },
          select: {
            externalId: true,
            customText: true,
            inserted: true,
          },
        });

        while (pendingRecipients.length > 0) {
          const candidateStep = getRecipientsInActiveSigningStep(pendingRecipients, sequencing);
          const hasCompletedCurrentStep = candidateStep.every((pendingRecipient) =>
            isRecipientBefore(lockedRecipient, pendingRecipient, sequencing),
          );

          if (!hasCompletedCurrentStep || candidateStep.length === 0) {
            break;
          }

          const skippedIds: number[] = [];

          for (const candidate of candidateStep) {
            if (!candidate.routingConditionJson) {
              continue;
            }

            const evaluation = evaluateRecipientRoutingCondition(candidate.routingConditionJson, allEnvelopeFields);

            if (!evaluation.matched && evaluation.condition) {
              const matchedCondition = evaluation.condition;

              const updated = await tx.recipient.updateMany({
                where: {
                  id: candidate.id,
                  signingStatus: SigningStatus.NOT_SIGNED,
                },
                data: {
                  signingStatus: SigningStatus.SKIPPED_BY_CONDITION,
                },
              });

              if (updated.count === 1) {
                skippedIds.push(candidate.id);
                skippedIntermediateCount += 1;

                await tx.documentAuditLog.create({
                  data: createDocumentAuditLogData({
                    type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_SKIPPED_BY_CONDITION,
                    envelopeId: envelope.id,
                    user: {
                      name: recipientName,
                      email: recipientEmail,
                    },
                    requestMetadata,
                    data: {
                      recipientId: candidate.id,
                      recipientEmail: candidate.email,
                      recipientName: candidate.name,
                      whenFieldExternalId: matchedCondition.whenFieldExternalId,
                      operator: matchedCondition.operator,
                    },
                  }),
                });
              }
            }
          }

          if (skippedIds.length === 0) {
            break;
          }

          pendingRecipients = pendingRecipients.filter((pending) => !skippedIds.includes(pending.id));
        }

        if (pendingRecipients.length > 0) {
          const nextRecipients = getRecipientsInActiveSigningStep(pendingRecipients, sequencing);
          const hasCompletedCurrentStep = nextRecipients.every((pendingRecipient) =>
            isRecipientBefore(lockedRecipient, pendingRecipient, sequencing),
          );

          if (
            nextRecipients.length > 0 &&
            hasCompletedCurrentStep &&
            isRecipientTurnBySigningOrder(pendingRecipients, nextRecipients[0], sequencing)
          ) {
            // Disable dictation if an intermediate recipient was skipped by condition so
            // Step N's prefilled identity never overwrites Step N+1.
            const canDictateNextSigner =
              skippedIntermediateCount === 0 &&
              Boolean(dictatedNextSigner) &&
              Boolean(envelope.documentMeta?.allowDictateNextSigner) &&
              nextRecipients.length === 1;

            if (canDictateNextSigner && dictatedNextSigner) {
              const [nextRecipient] = nextRecipients;

              await tx.recipient.update({
                where: {
                  id: nextRecipient.id,
                },
                data: {
                  name: dictatedNextSigner.name,
                  email: dictatedNextSigner.email.toLowerCase(),
                },
              });

              await tx.documentAuditLog.create({
                data: createDocumentAuditLogData({
                  type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED,
                  envelopeId: envelope.id,
                  user: {
                    name: recipientName,
                    email: recipientEmail,
                  },
                  requestMetadata,
                  data: {
                    recipientEmail: nextRecipient.email,
                    recipientName: nextRecipient.name,
                    recipientId: nextRecipient.id,
                    recipientRole: nextRecipient.role,
                    changes: [
                      {
                        type: RECIPIENT_DIFF_TYPE.NAME,
                        from: nextRecipient.name,
                        to: dictatedNextSigner.name,
                      },
                      {
                        type: RECIPIENT_DIFF_TYPE.EMAIL,
                        from: nextRecipient.email,
                        to: dictatedNextSigner.email.toLowerCase(),
                      },
                    ],
                  },
                }),
              });
            }

            nextRecipientsToNotify = nextRecipients.map((nextRecipient) => ({
              id: nextRecipient.id,
            }));
          }
        }
      }

      const haveAllRecipientsSigned = await tx.envelope.findFirst({
        where: {
          id: envelope.id,
          recipients: {
            every: {
              OR: [
                {
                  signingStatus: SigningStatus.SIGNED,
                },
                {
                  signingStatus: SigningStatus.SKIPPED_BY_CONDITION,
                },
                {
                  role: RecipientRole.CC,
                },
              ],
            },
          },
        },
        select: {
          id: true,
        },
      });

      return {
        recipientName,
        recipientEmail,
        hasPendingRecipients: pendingRecipients.length > 0,
        nextRecipientsToNotify,
        shouldTriggerSeal: Boolean(haveAllRecipientsSigned),
      };
    });

  const envelopeWithRelations = await prisma.envelope.findUniqueOrThrow({
    where: {
      id: envelope.id,
    },
    include: {
      documentMeta: true,
      recipients: true,
    },
  });

  await triggerWebhook({
    event: WebhookTriggerEvents.DOCUMENT_RECIPIENT_COMPLETED,
    data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(envelopeWithRelations)),
    teamId: envelope.teamId,
  });

  await jobs.triggerJob({
    name: 'send.recipient.signed.email',
    payload: {
      documentId: legacyDocumentId,
      recipientId: recipient.id,
    },
  });

  if (hasPendingRecipients) {
    await jobs.triggerJob({
      name: 'send.document.pending.email',
      payload: {
        envelopeId: envelope.id,
        recipientId: recipient.id,
      },
    });

    if (nextRecipientsToNotify.length > 0) {
      await Promise.allSettled(
        nextRecipientsToNotify.map((nextRecipient) =>
          jobs.triggerJob({
            name: 'send.signing.requested.email',
            payload: {
              userId: envelope.userId,
              documentId: legacyDocumentId,
              recipientId: nextRecipient.id,
              requestMetadata,
            },
          }),
        ),
      );
    }
  }

  if (shouldTriggerSeal) {
    await jobs.triggerJob({
      name: 'internal.seal-document',
      payload: {
        documentId: legacyDocumentId,
        requestMetadata,
      },
    });
  }

  const updatedDocument = await prisma.envelope.findFirstOrThrow({
    where: {
      id: envelope.id,
      type: EnvelopeType.DOCUMENT,
    },
    include: {
      documentMeta: true,
      recipients: true,
    },
  });

  await triggerWebhook({
    event: WebhookTriggerEvents.DOCUMENT_SIGNED,
    data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(updatedDocument)),
    teamId: updatedDocument.teamId ?? undefined,
  });
};
