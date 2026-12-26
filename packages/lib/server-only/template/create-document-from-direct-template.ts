import { nanoid, prefixedId } from '@documenso/lib/universal/id';
import { prisma } from '@documenso/prisma';
import type { TDirectTemplateSignedFieldValue } from '@documenso/trpc/server/template-router/schema';
import type { Field, Recipient, Signature } from '@prisma/client';
import {
  DocumentSigningOrder,
  DocumentSource,
  DocumentStatus,
  EnvelopeType,
  FieldType,
  Prisma,
  RecipientRole,
  SendStatus,
  SigningStatus,
  WebhookTriggerEvents,
} from '@prisma/client';
import { DateTime } from 'luxon';
import pMap from 'p-map';
import { match } from 'ts-pattern';
import { z } from 'zod';

import { isFieldGroupValueShared } from '../../constants/field-groups';
import { isBase64Image } from '../../constants/signatures';
import { AppError, AppErrorCode } from '../../errors/app-error';
import { jobs } from '../../jobs/client';
import { DOCUMENT_AUDIT_LOG_TYPE, RECIPIENT_DIFF_TYPE } from '../../types/document-audit-logs';
import type { TRecipientActionAuthTypes } from '../../types/document-auth';
import { DocumentAccessAuth, ZRecipientAuthOptionsSchema } from '../../types/document-auth';
import { extractDerivedDocumentEmailSettings } from '../../types/document-email';
import { ZFieldMetaSchema } from '../../types/field-meta';
import { ZSignatureLevelSchema } from '../../types/signature-level';
import { mapEnvelopeToWebhookDocumentPayload, ZWebhookDocumentSchema } from '../../types/webhook-payload';
import { evaluateEnvelopeSmartFields, validateConditionalRuleGraph } from '../../universal/conditional-fields';
import type { ApiRequestMetadata } from '../../universal/extract-request-metadata';
import { extractFormulaConfigFromMeta, validateFormulaFieldGraph } from '../../universal/formula-ast';
import { validateTypedFieldValue } from '../../universal/typed-fields';
import { getFileServerSide } from '../../universal/upload/get-file.server';
import { putFileServerSide, putPdfFileServerSide } from '../../universal/upload/put-file.server';
import { isRequiredField } from '../../utils/advanced-fields-helpers';
import { extractDerivedDocumentMeta } from '../../utils/document';
import type { CreateDocumentAuditLogDataResponse } from '../../utils/document-audit-logs';
import { createDocumentAuditLogData } from '../../utils/document-audit-logs';
import {
  createDocumentAuthOptions,
  createRecipientAuthOptions,
  extractDocumentAuthMethods,
} from '../../utils/document-auth';
import { getCopiedEnvelopeItemTitle, mapSecondaryIdToTemplateId } from '../../utils/envelope';
import {
  assertEnvelopeContentLimits,
  buildEnvelopeContentCopyData,
  getContentsMissingImages,
} from '../../utils/envelope-content';
import { extractFieldInsertionValues, parseCustomTextAsFieldValue } from '../../utils/envelope-signing';
import { groupFieldsByGroupId } from '../../utils/field-groups';
import {
  assertLegacyFieldValueAllowed,
  getLegacyReadOnlyFieldValue,
  normalizeLegacyFieldValue,
} from '../../utils/legacy-field-signing';
import { getRecipientsInActiveSigningStep } from '../../utils/recipient-groups';
import type { PositionedRecipient } from '../../utils/recipients';
import {
  getRecipientsWithMissingFields,
  isRecipientBefore,
  sortRecipientsBySigningPosition,
} from '../../utils/recipients';
import { redactAuditFieldValue } from '../../utils/redact-audit-field';
import { assertRecipientFieldsComplete } from '../../utils/signing-items';
import { assertEnvelopeAccessPolicy } from '../auth/enforce-access-policy';
import { assertOrgEncryptionKeyNotRevoked } from '../crypto/cmek-envelope';
import { encryptExistingEnvelopeDocumentDataIfCmekEnabled } from '../crypto/encrypt-existing-envelope-data';
import { loadContentImages } from '../data-content/load-content-images';
import { extractRecipientAutoInsertValues, sendDocument } from '../document/send-document';
import { validateFieldAuth } from '../document/validate-field-auth';
import { incrementDocumentId } from '../envelope/increment-id';
import {
  RENDER_CONTENTS_CONCURRENCY,
  renderContentsOntoPdf,
} from '../envelope-content/insert-contents-into-envelope-item';
import { External2FA } from '../external-2fa/external-2fa';
import { assertOrganisationRatesAndLimits } from '../rate-limit/assert-organisation-rates-and-limits';
import { assignOmittedRecipientSigningOrders } from '../recipient/assign-omitted-recipient-signing-orders';
import { resolveSignatureLevel } from '../signature-level/resolve-signature-level';
import { getTeamSettings } from '../team/get-team-settings';
import { assertUserNotDisabled } from '../user/assert-user-not-disabled';
import { triggerWebhook } from '../webhooks/trigger/trigger-webhook';

export type CreateDocumentFromDirectTemplateOptions = {
  directRecipientName?: string;
  directRecipientEmail: string;
  directTemplateToken: string;
  directTemplateExternalId?: string;
  signedFieldValues: TDirectTemplateSignedFieldValue[];
  templateUpdatedAt: Date;
  requestMetadata: ApiRequestMetadata;
  getHeader?: (headerName: string) => string | undefined | null;
  user?: {
    id: number;
    name?: string;
    email: string;
  };
  nextSigner?: {
    email: string;
    name: string;
  };
  esignConsent?: {
    accepted: true;
    consentedAtIso?: string;
    disclosureVersion?: string;
  };
};

type CreatedDirectRecipientField = {
  field: Field & { signature?: Signature | null };
  derivedRecipientActionAuth?: TRecipientActionAuthTypes;
};

export const ZCreateDocumentFromDirectTemplateResponseSchema = z.object({
  token: z.string(),
  envelopeId: z.string(),
  documentId: z.number(),
  recipientId: z.number(),
});

export type TCreateDocumentFromDirectTemplateResponse = z.infer<typeof ZCreateDocumentFromDirectTemplateResponseSchema>;

export const createDocumentFromDirectTemplate = async ({
  directRecipientName: initialDirectRecipientName,
  directRecipientEmail: providedDirectRecipientEmail,
  directTemplateToken,
  directTemplateExternalId,
  signedFieldValues,
  templateUpdatedAt,
  nextSigner,
  esignConsent,
  requestMetadata,
  getHeader,
  user,
}: CreateDocumentFromDirectTemplateOptions): Promise<TCreateDocumentFromDirectTemplateResponse> => {
  const directRecipientEmail = providedDirectRecipientEmail.toLowerCase();

  const directTemplateEnvelope = await prisma.envelope.findFirst({
    where: {
      directLink: {
        token: directTemplateToken,
      },
    },
    include: {
      recipients: {
        include: {
          fields: true,
        },
      },
      directLink: true,
      envelopeItems: {
        include: {
          documentData: true,
        },
      },
      contents: true,
      documentMeta: true,
      user: {
        select: {
          id: true,
          email: true,
          name: true,
          createdAt: true,
          twoFactorEnabled: true,
          disabled: true,
        },
      },
      team: {
        select: {
          id: true,
          url: true,
          name: true,
          organisationId: true,
          organisation: {
            select: {
              id: true,
              type: true,
              name: true,
              organisationClaim: {
                select: {
                  recipientCount: true,
                  originalSubscriptionClaimId: true,
                  envelopeContentCount: true,
                  envelopeContentImageCount: true,
                },
              },
              organisationGlobalSettings: {
                select: {
                  accessPolicyJson: true,
                },
              },
            },
          },
        },
      },
    },
  });

  if (!directTemplateEnvelope?.directLink?.enabled) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'Invalid or missing template' });
  }

  const isEnvelopeV2 = directTemplateEnvelope.internalVersion === 2;

  // Mirrors the check in `sendDocument`, which runs too late here: its errors are swallowed once the
  // document has been created.
  assertUserNotDisabled(directTemplateEnvelope.user);

  if (
    nextSigner &&
    (!directTemplateEnvelope.documentMeta?.allowDictateNextSigner ||
      directTemplateEnvelope.documentMeta?.signingOrder !== DocumentSigningOrder.SEQUENTIAL)
  ) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'You need to enable allowDictateNextSigner and sequential signing to dictate the next signer',
    });
  }

  const directTemplateEnvelopeLegacyId = mapSecondaryIdToTemplateId(directTemplateEnvelope.secondaryId);

  if (directTemplateEnvelope.envelopeItems.length < 1) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid number of envelope items',
    });
  }

  const settings = await getTeamSettings({
    userId: directTemplateEnvelope.userId,
    teamId: directTemplateEnvelope.teamId,
  });

  const { recipients, directLink } = directTemplateEnvelope;

  const directTemplateRecipient = recipients.find((recipient) => recipient.id === directLink.directTemplateRecipientId);

  if (!directTemplateRecipient || directTemplateRecipient.role === RecipientRole.CC) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'Invalid or missing direct recipient',
    });
  }

  await assertEnvelopeAccessPolicy({
    envelopeId: directTemplateEnvelope.id,
    orgAccessPolicy: directTemplateEnvelope.team.organisation.organisationGlobalSettings.accessPolicyJson,
    envelopeAccessPolicy: directTemplateEnvelope.accessPolicyJson,
    getHeader: getHeader ?? (() => undefined),
    remoteAddress: requestMetadata.requestMetadata.socketRemoteAddress ?? null,
    recipient: {
      id: directTemplateRecipient.id,
      email: directRecipientEmail,
      name: initialDirectRecipientName ?? directTemplateRecipient.name,
    },
  });

  if (
    directTemplateEnvelope.accessPinHash ||
    directTemplateEnvelope.requireIdv ||
    directTemplateEnvelope.requireFreshStepUp ||
    directTemplateRecipient.accessPinHash ||
    directTemplateRecipient.requireIdv
  ) {
    throw new AppError(AppErrorCode.FORBIDDEN, {
      message: 'Direct template links cannot be used when PIN, IDV, or step-up authentication is required',
      statusCode: 403,
    });
  }

  await assertOrgEncryptionKeyNotRevoked(directTemplateEnvelope.team.organisationId);

  const allTemplateFields = recipients.flatMap((recipient) => recipient.fields);

  validateFormulaFieldGraph(allTemplateFields);
  validateConditionalRuleGraph(allTemplateFields);

  const recipientsWithMissingFields = getRecipientsWithMissingFields(recipients, allTemplateFields);

  if (recipientsWithMissingFields.length > 0) {
    throw new AppError(AppErrorCode.MISSING_SIGNATURE_FIELD, {
      message: 'One or more signers on this direct template are missing a signature field',
    });
  }

  // Mirrors the checks in `sendDocument`, which this flow never reaches since
  // it creates the document directly in PENDING.
  if (getContentsMissingImages(directTemplateEnvelope.contents).length > 0) {
    throw new AppError('MISSING_CONTENT_IMAGE', {
      message: 'One or more image contents on this direct template have no image attached',
      statusCode: 400,
    });
  }

  assertEnvelopeContentLimits(
    directTemplateEnvelope.contents.map((content) => content.contentMeta.type),
    directTemplateEnvelope.team.organisation.organisationClaim,
  );

  if (directTemplateEnvelope.updatedAt.getTime() !== templateUpdatedAt.getTime()) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, { message: 'Template no longer matches' });
  }

  const { derivedRecipientAccessAuth, documentAuthOption: templateAuthOptions } = extractDocumentAuthMethods({
    documentAuth: directTemplateEnvelope.authOptions,
  });

  let directRecipientName = user?.name || initialDirectRecipientName;

  const { derivedRecipientAccessAuth: directRecipientAccessAuth } = extractDocumentAuthMethods({
    documentAuth: directTemplateEnvelope.authOptions,
    recipientAuth: directTemplateRecipient.authOptions,
  });

  // The direct recipient signs as they submit, with no step that could ask for a code.
  if (directRecipientAccessAuth.includes(DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH)) {
    throw new AppError(AppErrorCode.INVALID_REQUEST, {
      message: 'External 2FA is not supported for the direct recipient of a template',
    });
  }

  // Ensure typesafety when we add more options.
  const isAccessAuthValid = match(derivedRecipientAccessAuth.at(0))
    .with(DocumentAccessAuth.ACCOUNT, () => user && user?.email === directRecipientEmail)
    .with(DocumentAccessAuth.TWO_FACTOR_AUTH, DocumentAccessAuth.EXTERNAL_TWO_FACTOR_AUTH, () => false) // Not supported for direct templates
    .with(undefined, () => true)
    .exhaustive();

  if (!isAccessAuthValid) {
    throw new AppError(AppErrorCode.UNAUTHORIZED, { message: 'You must be logged in' });
  }

  const directTemplateRecipientAuthOptions = ZRecipientAuthOptionsSchema.parse(directTemplateRecipient.authOptions);

  const nonDirectTemplateRecipients = directTemplateEnvelope.recipients.filter(
    (recipient) => recipient.id !== directTemplateRecipient.id,
  );

  // Mirrors the check in `sendDocument`, whose errors are swallowed once the document has been created.
  await External2FA.assertDeliverable({
    teamId: directTemplateEnvelope.teamId,
    documentAuth: directTemplateEnvelope.authOptions,
    recipients: nonDirectTemplateRecipients,
  });

  // Number unordered recipients by template position since the copies get new ids.
  const signingOrderByTemplateRecipientId = new Map(
    assignOmittedRecipientSigningOrders({
      recipients: sortRecipientsBySigningPosition(recipients),
    }).map((recipient) => [recipient.id, recipient.signingOrder]),
  );

  const resolveSigningOrder = (templateRecipientId: number) =>
    signingOrderByTemplateRecipientId.get(templateRecipientId) ?? null;

  // Carry the template's level forward, coercing if the instance mode has
  // changed since the template was created. ZSignatureLevelSchema parses the
  // free-form TEXT column defensively. Resolved before meta extraction so
  // signingOrder picks up the TSP-appropriate default + assertion.
  const signatureLevel = resolveSignatureLevel({
    requested: ZSignatureLevelSchema.parse(directTemplateEnvelope.signatureLevel),
    strict: false,
  });

  const derivedDocumentMeta = extractDerivedDocumentMeta(settings, directTemplateEnvelope.documentMeta, signatureLevel);

  // The resulting document contains every non-direct template recipient plus the
  // direct recipient that is signing now. A recipientCount of 0 means unlimited.
  // This mirrors the check in `sendDocument`, but must be done here because this
  // flow creates the document directly in PENDING and swallows `sendDocument` errors.
  const maximumRecipientCount = directTemplateEnvelope.team.organisation.organisationClaim.recipientCount;
  const resultingRecipientCount = nonDirectTemplateRecipients.length + 1;

  if (maximumRecipientCount > 0 && resultingRecipientCount > maximumRecipientCount) {
    throw new AppError('RECIPIENT_LIMIT_EXCEEDED', {
      message: `You cannot send a document with more than ${maximumRecipientCount} recipients`,
      statusCode: 400,
    });
  }

  // The same values the signing page shows the signer for read only fields.
  const readOnlyValueByFieldId = new Map(
    isEnvelopeV2
      ? extractRecipientAutoInsertValues(directTemplateRecipient.fields, directTemplateRecipient).map(
          ({ fieldId, customText }) => [fieldId, customText],
        )
      : directTemplateRecipient.fields.flatMap((templateField) => {
          const readOnlyValue = getLegacyReadOnlyFieldValue(templateField);

          return readOnlyValue === null ? [] : [[templateField.id, readOnlyValue] as const];
        }),
  );

  // Always process all direct recipient fields so conditional visibility, formulas, and
  // line-item tables evaluate across the full dependency graph.
  const fieldsToProcess = directTemplateRecipient.fields;

  const rawDirectRecipientFieldArgs = await Promise.all(
    fieldsToProcess.map(async (templateField) => {
      const signedFieldValue = signedFieldValues.find((value) => value.fieldId === templateField.id);

      const { type: fieldType } = templateField;

      const isSignatureField = fieldType === FieldType.SIGNATURE || fieldType === FieldType.FREE_SIGNATURE;
      const isFormulaField = extractFormulaConfigFromMeta(templateField.fieldMeta) !== null;

      const isReadOnlyField =
        !isFormulaField &&
        (isEnvelopeV2
          ? !isSignatureField && fieldType !== FieldType.DATE && Boolean(templateField.fieldMeta?.readOnly)
          : readOnlyValueByFieldId.has(templateField.id));

      if (templateField.type === FieldType.NAME && directRecipientName === undefined) {
        directRecipientName = signedFieldValue?.value?.trim();
      }

      const derivedRecipientActionAuth = await validateFieldAuth({
        documentAuthOptions: directTemplateEnvelope.authOptions,
        recipient: {
          id: directTemplateRecipient.id,
          authOptions: directTemplateRecipient.authOptions,
          email: directRecipientEmail,
          envelopeId: directTemplateEnvelope.id,
        },
        field: templateField,
        userId: user?.id,
        authOptions: signedFieldValue?.authOptions,
      });

      if (isFormulaField) {
        return {
          templateField,
          customText: '',
          derivedRecipientActionAuth,
          signature: null,
          hasSubmittedValue: false,
        };
      }

      // The submitted value is ignored rather than rejected, so a client sending a stale or
      // missing read only value can still complete. Typed formats are validated unconditionally.
      if (isReadOnlyField) {
        let readOnlyText = readOnlyValueByFieldId.get(templateField.id) ?? '';
        const parsedMeta = ZFieldMetaSchema.safeParse(templateField.fieldMeta);

        if (
          parsedMeta.success &&
          parsedMeta.data &&
          (parsedMeta.data.type === 'text' || parsedMeta.data.type === 'number') &&
          parsedMeta.data.typedFormat
        ) {
          const typedResult = validateTypedFieldValue(readOnlyText, parsedMeta.data.typedFormat);

          if (!typedResult.valid) {
            throw new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
              message: typedResult.errors.join('. '),
              statusCode: 422,
            });
          }

          readOnlyText = typedResult.normalizedValue;
        }

        return {
          templateField,
          customText: readOnlyText,
          derivedRecipientActionAuth,
          signature: null,
          hasSubmittedValue: readOnlyText.trim().length > 0,
        };
      }

      if (!signedFieldValue) {
        return {
          templateField,
          customText: '',
          derivedRecipientActionAuth,
          signature: null,
          hasSubmittedValue: false,
        };
      }

      // V1 has always trimmed the submitted values, as V1 signing does. Dropdown and radio values
      // are option labels, kept as sent so an option starting or ending in a space still matches.
      const isValueTrimmed = !isEnvelopeV2 && fieldType !== FieldType.DROPDOWN && fieldType !== FieldType.RADIO;

      const value = isValueTrimmed ? signedFieldValue.value?.trim() : signedFieldValue.value;

      if (isSignatureField) {
        // Defer missing signature rejection until after conditional visibility evaluation so
        // conditionally hidden signature fields submitted blank do not block completion.
        if (!value?.trim()) {
          return {
            templateField,
            customText: '',
            derivedRecipientActionAuth,
            signature: null,
            hasSubmittedValue: false,
          };
        }

        // Decided from the value, not the flag the client sends, since sealing embeds an image
        // signature as a PNG.
        const isSignatureImage = isBase64Image(value);

        if (isEnvelopeV2) {
          extractFieldInsertionValues({
            fieldValue: { type: FieldType.SIGNATURE, value },
            field: templateField,
            documentMeta: derivedDocumentMeta,
          });
        } else {
          assertLegacyFieldValueAllowed({
            field: templateField,
            value,
            isBase64: isSignatureImage,
            typedSignatureEnabled: derivedDocumentMeta.typedSignatureEnabled,
          });
        }

        return {
          templateField,
          customText: '',
          derivedRecipientActionAuth,
          signature: {
            signatureImageAsBase64: isSignatureImage ? value : undefined,
            typedSignature: isSignatureImage ? undefined : value,
          },
          hasSubmittedValue: true,
        };
      }

      if (fieldType === FieldType.DATE) {
        return {
          templateField,
          customText: DateTime.now().setZone(derivedDocumentMeta.timezone).toFormat(derivedDocumentMeta.dateFormat),
          derivedRecipientActionAuth,
          signature: null,
          hasSubmittedValue: true,
        };
      }

      // V1 clients send radio and checkbox values as option labels, which the V2 validation
      // cannot check, so V1 values are checked as V1 signing checks them.
      if (!isEnvelopeV2) {
        const customText = value ?? '';

        // Blank values are deferred to post-visibility requiredness checks so hidden required
        // fields submitted empty do not fail before conditional visibility is evaluated.
        if (customText === '') {
          return {
            templateField,
            customText: '',
            derivedRecipientActionAuth,
            signature: null,
            hasSubmittedValue: false,
          };
        }

        assertLegacyFieldValueAllowed({
          field: templateField,
          value: customText,
        });

        const normalizedText = normalizeLegacyFieldValue(templateField, customText);

        return {
          templateField,
          customText: normalizedText,
          derivedRecipientActionAuth,
          signature: null,
          hasSubmittedValue: normalizedText.length > 0,
        };
      }

      const { customText, inserted } = extractFieldInsertionValues({
        fieldValue: parseCustomTextAsFieldValue(fieldType, value ?? ''),
        field: templateField,
        documentMeta: derivedDocumentMeta,
      });

      return {
        templateField,
        customText,
        derivedRecipientActionAuth,
        signature: null,
        hasSubmittedValue: inserted,
      };
    }),
  );

  // Unified single-pass topological evaluation of conditional rules, line-item tables, and formulas.
  const directSmartEval = evaluateEnvelopeSmartFields(
    rawDirectRecipientFieldArgs.map((arg) => ({
      ...arg.templateField,
      customText: arg.customText,
      inserted: arg.signature !== null || arg.hasSubmittedValue,
    })),
    {
      shouldEvaluateFormula: () => true,
    },
  );

  const createDirectRecipientFieldArgs = rawDirectRecipientFieldArgs.map((arg) => {
    const ruleState = directSmartEval.ruleStates.get(arg.templateField.id);

    if (ruleState?.visible === false) {
      return {
        ...arg,
        customText: '',
        signature: null,
        hasSubmittedValue: false,
      };
    }

    const recomputedTable = directSmartEval.recomputedLineItemValues.get(arg.templateField.id);

    if (recomputedTable !== undefined) {
      return {
        ...arg,
        customText: recomputedTable,
        hasSubmittedValue: true,
      };
    }

    const recomputedFormula = directSmartEval.recomputedFormulaValues.get(arg.templateField.id);

    if (recomputedFormula !== undefined) {
      let finalFormulaValue = recomputedFormula;
      const parsedFormulaMeta = ZFieldMetaSchema.safeParse(arg.templateField.fieldMeta);

      if (
        parsedFormulaMeta.success &&
        parsedFormulaMeta.data &&
        (parsedFormulaMeta.data.type === 'text' || parsedFormulaMeta.data.type === 'number') &&
        parsedFormulaMeta.data.typedFormat
      ) {
        const typedResult = validateTypedFieldValue(finalFormulaValue, parsedFormulaMeta.data.typedFormat);

        if (!typedResult.valid) {
          throw new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
            message: `Invalid value for typed field ${arg.templateField.externalId ?? arg.templateField.id}: ${typedResult.errors.join('. ')}`,
            statusCode: 422,
          });
        }

        finalFormulaValue = typedResult.normalizedValue;
      }

      return {
        ...arg,
        customText: finalFormulaValue,
        hasSubmittedValue: true,
      };
    }

    return arg;
  });

  const isDirectRecipientFieldInserted = (
    templateField: Field,
    customText: string | undefined,
    hasSubmittedValue?: boolean,
  ): boolean => {
    if (directSmartEval.ruleStates.get(templateField.id)?.visible === false) {
      return false;
    }

    if (!isEnvelopeV2) {
      return Boolean(hasSubmittedValue || customText);
    }

    if (hasSubmittedValue || customText) {
      return true;
    }

    if (!templateField.groupId) {
      return false;
    }

    return createDirectRecipientFieldArgs.some(
      (arg) =>
        arg.templateField.groupId === templateField.groupId &&
        directSmartEval.ruleStates.get(arg.templateField.id)?.visible !== false &&
        Boolean(arg.customText),
    );
  };

  const visibleDirectFieldArgs = createDirectRecipientFieldArgs.filter(
    ({ templateField }) => directSmartEval.ruleStates.get(templateField.id)?.visible !== false,
  );

  for (const arg of visibleDirectFieldArgs) {
    const ruleState = directSmartEval.ruleStates.get(arg.templateField.id);
    const inserted =
      arg.signature !== null ||
      isDirectRecipientFieldInserted(arg.templateField, arg.customText, arg.hasSubmittedValue);
    const isEmptyTextOrNumber =
      (arg.templateField.type === FieldType.TEXT || arg.templateField.type === FieldType.NUMBER) &&
      !arg.customText.trim();

    if (ruleState?.conditionallyRequired && (!inserted || isEmptyTextOrNumber)) {
      throw new AppError(AppErrorCode.UNPROCESSABLE_ENTITY, {
        message: `Conditionally required field ${arg.templateField.externalId ?? arg.templateField.id} must be completed`,
        statusCode: 422,
      });
    }

    if (!isEnvelopeV2 && isRequiredField(arg.templateField) && !inserted) {
      throw new AppError(AppErrorCode.INVALID_BODY, {
        message: 'Invalid, missing or changed fields',
      });
    }
  }

  // V1 relies on the visible required field checks above.
  if (isEnvelopeV2) {
    // Every field in a group which shares its value is marked as inserted once any of them
    // has a value, so a field submitted blank or with another value would end up wrong on
    // the signed document.
    const sharedValueFields = visibleDirectFieldArgs
      .filter(({ templateField }) => isFieldGroupValueShared(templateField.type))
      .map(({ templateField, customText }) => ({ groupId: templateField.groupId, customText: customText ?? '' }));

    for (const [groupId, groupFields] of groupFieldsByGroupId(sharedValueFields)) {
      if (new Set(groupFields.map((field) => field.customText)).size > 1) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: `Fields in group "${groupId}" must all have the same value`,
        });
      }
    }

    // A radio group allows one selection across all of its fields. Signing enforces this
    // by clearing the other fields when one is selected, but these values arrive together,
    // so a submission selecting in several fields has to be rejected.
    const radioFields = visibleDirectFieldArgs
      .filter(({ templateField }) => templateField.type === FieldType.RADIO)
      .map(({ templateField, customText }) => ({ groupId: templateField.groupId, customText: customText ?? '' }));

    for (const [groupId, groupFields] of groupFieldsByGroupId(radioFields)) {
      if (groupFields.filter((field) => field.customText !== '').length > 1) {
        throw new AppError(AppErrorCode.INVALID_BODY, {
          message: `Only one field in radio group "${groupId}" can have a selection`,
        });
      }
    }

    assertRecipientFieldsComplete({
      internalVersion: directTemplateEnvelope.internalVersion,
      recipientId: directTemplateRecipient.id,
      fields: visibleDirectFieldArgs.map(({ templateField, customText, signature, hasSubmittedValue }) => ({
        ...templateField,
        customText: customText ?? '',
        inserted: signature !== null || isDirectRecipientFieldInserted(templateField, customText, hasSubmittedValue),
      })),
    });
  }

  const directTemplateNonSignatureFields = createDirectRecipientFieldArgs.filter(
    ({ signature, templateField, customText, hasSubmittedValue }) => {
      if (signature !== null) {
        return false;
      }

      if (isEnvelopeV2) {
        return true;
      }

      // V1 only creates fields that were inserted, required, or read-only with a value.
      return (
        isDirectRecipientFieldInserted(templateField, customText, hasSubmittedValue) ||
        (directSmartEval.ruleStates.get(templateField.id)?.visible !== false && isRequiredField(templateField))
      );
    },
  );

  const directTemplateSignatureFields = createDirectRecipientFieldArgs.filter(({ signature }) => signature !== null);

  const envelopeId = prefixedId('envelope');

  // Enforce the organisation document-creation limit before creating the document.
  await assertOrganisationRatesAndLimits({
    organisationId: directTemplateEnvelope.team.organisationId,
    type: 'document',
    count: 1,
  });

  const initialRequestTime = new Date();

  // Key = original envelope item ID
  // Value = duplicated envelope item ID.
  const oldEnvelopeItemToNewEnvelopeItemIdMap: Record<string, string> = {};

  // The document is created directly in PENDING, so `sendDocument` below will
  // not insert the contents (it only does so from DRAFT).
  const contentImages = await loadContentImages(directTemplateEnvelope.contents);

  const envelopeItemsToCreate = await pMap(
    directTemplateEnvelope.envelopeItems,
    async (item, i) => {
      const buffer = await getFileServerSide({
        ...item.documentData,
        cmekContext: {
          organisationId: directTemplateEnvelope.team.organisationId,
          envelopeId: directTemplateEnvelope.id,
        },
      });

      const titleToUse = getCopiedEnvelopeItemTitle({
        templateItemTitle: item.title,
        envelopeTitle: directTemplateEnvelope.title,
      });

      const itemContents = directTemplateEnvelope.contents.filter((content) => content.envelopeItemId === item.id);

      const envelopeItemWithContents = await renderContentsOntoPdf({
        pdfData: buffer,
        contents: itemContents,
        images: contentImages,
      });

      // Never share the template's raw S3 key as initialData (shredding one document would corrupt the template).
      let unsharedInitialData: string | undefined;

      if (itemContents.length > 0) {
        const storedInitial = await putFileServerSide(
          {
            name: `${titleToUse}_initial.pdf`,
            type: 'application/pdf',
            arrayBuffer: async () => Promise.resolve(buffer),
          },
          {
            tenant: {
              organisationId: directTemplateEnvelope.team.organisationId,
              teamId: directTemplateEnvelope.teamId,
            },
          },
        );
        unsharedInitialData = storedInitial.data;
      }

      const { documentData: newDocumentData } = await putPdfFileServerSide(
        {
          name: titleToUse,
          type: 'application/pdf',
          arrayBuffer: async () => Promise.resolve(envelopeItemWithContents),
        },
        {
          initialData: unsharedInitialData,
          tenant: {
            organisationId: directTemplateEnvelope.team.organisationId,
            teamId: directTemplateEnvelope.teamId,
          },
        },
      );

      const newEnvelopeItemId = prefixedId('envelope_item');

      oldEnvelopeItemToNewEnvelopeItemIdMap[item.id] = newEnvelopeItemId;

      return {
        id: newEnvelopeItemId,
        title: titleToUse,
        documentDataId: newDocumentData.id,
        order: item.order !== undefined ? item.order : i + 1,
      };
    },
    { concurrency: RENDER_CONTENTS_CONCURRENCY },
  );

  const documentMeta = await prisma.documentMeta.create({
    data: derivedDocumentMeta,
  });

  const incrementedDocumentId = await incrementDocumentId();

  const contentsToCreate = buildEnvelopeContentCopyData({
    contents: directTemplateEnvelope.contents,
    envelopeId,
    envelopeItemIdMap: oldEnvelopeItemToNewEnvelopeItemIdMap,
  });

  const { createdEnvelope, recipientId, token } = await prisma.$transaction(async (tx) => {
    // Create the envelope and non direct template recipients.
    const createdEnvelope = await tx.envelope.create({
      data: {
        id: envelopeId,
        secondaryId: incrementedDocumentId.formattedDocumentId,
        type: EnvelopeType.DOCUMENT,
        internalVersion: directTemplateEnvelope.internalVersion,
        signatureLevel,
        qrToken: prefixedId('qr'),
        source: DocumentSource.TEMPLATE_DIRECT_LINK,
        templateId: directTemplateEnvelopeLegacyId,
        userId: directTemplateEnvelope.userId,
        teamId: directTemplateEnvelope.teamId,
        title: directTemplateEnvelope.title,
        createdAt: initialRequestTime,
        status: DocumentStatus.PENDING,
        externalId: directTemplateExternalId,
        visibility: settings.documentVisibility,
        accessPolicyJson: directTemplateEnvelope.accessPolicyJson ?? undefined,
        reassignmentPolicy: directTemplateEnvelope.reassignmentPolicy,
        reminderScheduleJson: directTemplateEnvelope.reminderScheduleJson ?? undefined,
        watermarkConfigJson: directTemplateEnvelope.watermarkConfigJson ?? undefined,
        distributionChannels: directTemplateEnvelope.distributionChannels,
        envelopeItems: {
          createMany: {
            data: envelopeItemsToCreate,
          },
        },
        authOptions: createDocumentAuthOptions({
          globalAccessAuth: templateAuthOptions.globalAccessAuth,
          globalActionAuth: templateAuthOptions.globalActionAuth,
        }),
        recipients: {
          createMany: {
            data: nonDirectTemplateRecipients.map((recipient) => {
              const authOptions = ZRecipientAuthOptionsSchema.parse(recipient?.authOptions);

              return {
                email: recipient.email,
                name: recipient.name,
                role: recipient.role,
                authOptions: createRecipientAuthOptions({
                  accessAuth: authOptions.accessAuth,
                  actionAuth: authOptions.actionAuth,
                }),
                sendStatus: recipient.role === RecipientRole.CC ? SendStatus.SENT : SendStatus.NOT_SENT,
                signingStatus: recipient.role === RecipientRole.CC ? SigningStatus.SIGNED : SigningStatus.NOT_SIGNED,
                signingOrder: resolveSigningOrder(recipient.id),
                accessPinHash: recipient.accessPinHash,
                requireIdv: recipient.requireIdv,
                token: nanoid(),
              };
            }),
          },
        },
        documentMetaId: documentMeta.id,
      },
      include: {
        recipients: true,
        team: {
          select: {
            url: true,
          },
        },
      },
    });

    if (contentsToCreate.length > 0) {
      await tx.envelopeContent.createMany({
        data: contentsToCreate,
      });
    }

    let nonDirectRecipientFieldsToCreate: Omit<Field, 'id' | 'secondaryId' | 'templateId'>[] = [];

    Object.values(nonDirectTemplateRecipients).forEach((templateRecipient) => {
      const recipient = createdEnvelope.recipients.find((recipient) => recipient.email === templateRecipient.email);

      if (!recipient) {
        throw new Error('Recipient not found.');
      }

      nonDirectRecipientFieldsToCreate = nonDirectRecipientFieldsToCreate.concat(
        templateRecipient.fields.map((field) => ({
          envelopeId: createdEnvelope.id,
          envelopeItemId: oldEnvelopeItemToNewEnvelopeItemIdMap[field.envelopeItemId],
          recipientId: recipient.id,
          type: field.type,
          page: field.page,
          positionX: field.positionX,
          positionY: field.positionY,
          width: field.width,
          height: field.height,
          customText: '',
          inserted: false,
          fieldMeta: field.fieldMeta,
          groupId: field.groupId,
          externalId: field.externalId,
        })),
      );
    });

    await tx.field.createMany({
      data: nonDirectRecipientFieldsToCreate.map((field) => ({
        ...field,
        fieldMeta: field.fieldMeta ? ZFieldMetaSchema.parse(field.fieldMeta) : undefined,
      })),
    });

    // Create the direct recipient and their non signature fields.
    const createdDirectRecipient = await tx.recipient.create({
      data: {
        envelopeId: createdEnvelope.id,
        email: directRecipientEmail,
        name: directRecipientName,
        authOptions: createRecipientAuthOptions({
          accessAuth: directTemplateRecipientAuthOptions.accessAuth,
          actionAuth: directTemplateRecipientAuthOptions.actionAuth,
        }),
        role: directTemplateRecipient.role,
        token: nanoid(),
        signingStatus: SigningStatus.SIGNED,
        sendStatus: SendStatus.SENT,
        signedAt: initialRequestTime,
        signingOrder: resolveSigningOrder(directTemplateRecipient.id),
        fields: {
          createMany: {
            data: directTemplateNonSignatureFields.map(({ templateField, customText, hasSubmittedValue }) => {
              const inserted = isDirectRecipientFieldInserted(templateField, customText, hasSubmittedValue);

              return {
                envelopeId: createdEnvelope.id,
                envelopeItemId: oldEnvelopeItemToNewEnvelopeItemIdMap[templateField.envelopeItemId],
                type: templateField.type,
                page: templateField.page,
                positionX: templateField.positionX,
                positionY: templateField.positionY,
                width: templateField.width,
                height: templateField.height,
                customText: customText ?? '',
                inserted,
                fieldMeta: templateField.fieldMeta || Prisma.JsonNull,
                groupId: templateField.groupId,
                externalId: templateField.externalId,
              };
            }),
          },
        },
      },
      include: {
        fields: true,
      },
    });

    // Create any direct recipient signature fields.
    // Note: It's done like this because we can't nest things in createMany.
    const createdDirectRecipientSignatureFields: CreatedDirectRecipientField[] = await Promise.all(
      directTemplateSignatureFields.map(async ({ templateField, signature, derivedRecipientActionAuth }) => {
        if (!signature) {
          throw new Error('Not possible.');
        }

        const field = await tx.field.create({
          data: {
            envelopeId: createdEnvelope.id,
            envelopeItemId: oldEnvelopeItemToNewEnvelopeItemIdMap[templateField.envelopeItemId],
            recipientId: createdDirectRecipient.id,
            type: templateField.type,
            page: templateField.page,
            positionX: templateField.positionX,
            positionY: templateField.positionY,
            width: templateField.width,
            height: templateField.height,
            customText: '',
            inserted: true,
            fieldMeta: templateField.fieldMeta || Prisma.JsonNull,
            externalId: templateField.externalId,
            signature: {
              create: {
                recipientId: createdDirectRecipient.id,
                signatureImageAsBase64: signature.signatureImageAsBase64,
                typedSignature: signature.typedSignature,
              },
            },
          },
          include: {
            signature: true,
          },
        });

        return {
          field,
          derivedRecipientActionAuth,
        };
      }),
    );

    const createdDirectRecipientFields: CreatedDirectRecipientField[] = [
      ...createdDirectRecipient.fields.map((field) => ({
        field,
        derivedRecipientActionAuth: undefined,
      })),
      ...createdDirectRecipientSignatureFields,
    ];

    /**
     * Create the following audit logs.
     * - DOCUMENT_CREATED
     * - DOCUMENT_FIELD_INSERTED
     * - DOCUMENT_RECIPIENT_COMPLETED
     */
    const auditLogsToCreate: CreateDocumentAuditLogDataResponse[] = [
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_CREATED,
        envelopeId: createdEnvelope.id,
        user: {
          id: user?.id,
          name: user?.name,
          email: directRecipientEmail,
        },
        metadata: requestMetadata,
        data: {
          title: createdEnvelope.title,
          source: {
            type: DocumentSource.TEMPLATE_DIRECT_LINK,
            templateId: directTemplateEnvelopeLegacyId,
            directRecipientEmail,
          },
        },
      }),
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_OPENED,
        envelopeId: createdEnvelope.id,
        user: {
          id: user?.id,
          name: user?.name,
          email: directRecipientEmail,
        },
        metadata: requestMetadata,
        data: {
          recipientEmail: createdDirectRecipient.email,
          recipientId: createdDirectRecipient.id,
          recipientName: createdDirectRecipient.name,
          recipientRole: createdDirectRecipient.role,
          accessAuth: derivedRecipientAccessAuth || undefined,
        },
      }),
      ...createdDirectRecipientFields.map(({ field, derivedRecipientActionAuth }) =>
        createDocumentAuditLogData({
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_FIELD_INSERTED,
          envelopeId: createdEnvelope.id,
          user: {
            id: user?.id,
            name: user?.name,
            email: directRecipientEmail,
          },
          metadata: requestMetadata,
          data: {
            recipientEmail: createdDirectRecipient.email,
            recipientId: createdDirectRecipient.id,
            recipientName: createdDirectRecipient.name,
            recipientRole: createdDirectRecipient.role,
            fieldId: field.secondaryId,
            field: match(field.type)
              .with(FieldType.SIGNATURE, FieldType.FREE_SIGNATURE, (type) =>
                redactAuditFieldValue({
                  fieldId: field.secondaryId,
                  fieldType: type,
                  value: field.signature?.signatureImageAsBase64 || field.signature?.typedSignature || '',
                }),
              )
              .with(
                FieldType.DATE,
                FieldType.EMAIL,
                FieldType.INITIALS,
                FieldType.NAME,
                FieldType.TEXT,
                FieldType.NUMBER,
                FieldType.CHECKBOX,
                FieldType.DROPDOWN,
                FieldType.RADIO,
                (type) =>
                  redactAuditFieldValue({
                    fieldId: field.secondaryId,
                    fieldType: type,
                    value: field.customText,
                  }),
              )
              .exhaustive(),
            fieldSecurity: derivedRecipientActionAuth
              ? {
                  type: derivedRecipientActionAuth,
                }
              : undefined,
          },
        }),
      ),
      createDocumentAuditLogData({
        type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_COMPLETED,
        envelopeId: createdEnvelope.id,
        user: {
          id: user?.id,
          name: user?.name,
          email: directRecipientEmail,
        },
        metadata: requestMetadata,
        data: {
          recipientEmail: createdDirectRecipient.email,
          recipientId: createdDirectRecipient.id,
          recipientName: createdDirectRecipient.name,
          recipientRole: createdDirectRecipient.role,
          actionAuth: createdDirectRecipient.authOptions?.actionAuth ?? [],
          ...(esignConsent?.accepted
            ? {
                esignConsent: {
                  accepted: true as const,
                  consentedAtIso: new Date().toISOString(),
                  disclosureVersion: esignConsent.disclosureVersion ?? 'esign-ueta-v1',
                },
              }
            : {}),
        },
      }),
    ];

    if (nextSigner) {
      const pendingRecipients = await tx.recipient.findMany({
        select: {
          id: true,
          signingOrder: true,
          signingStatus: true,
          name: true,
          email: true,
          role: true,
        },
        where: {
          envelopeId: createdEnvelope.id,
          signingStatus: {
            not: SigningStatus.SIGNED,
          },
          role: {
            not: RecipientRole.CC,
          },
        },
        // Composite sort so our next recipient is always the one with the lowest signing order or id
        // if there is a tie.
        orderBy: [{ signingOrder: { sort: 'asc', nulls: 'last' } }, { id: 'asc' }],
      });

      const nextRecipient = getDictatableNextRecipient(pendingRecipients, createdDirectRecipient);

      if (nextRecipient && documentMeta.allowDictateNextSigner) {
        auditLogsToCreate.push(
          createDocumentAuditLogData({
            type: DOCUMENT_AUDIT_LOG_TYPE.RECIPIENT_UPDATED,
            envelopeId: createdEnvelope.id,
            user: {
              name: user?.name || directRecipientName || '',
              email: user?.email || directRecipientEmail,
            },
            metadata: requestMetadata,
            data: {
              recipientEmail: nextRecipient.email,
              recipientName: nextRecipient.name,
              recipientId: nextRecipient.id,
              recipientRole: nextRecipient.role,
              changes: [
                {
                  type: RECIPIENT_DIFF_TYPE.NAME,
                  from: nextRecipient.name,
                  to: nextSigner.name,
                },
                {
                  type: RECIPIENT_DIFF_TYPE.EMAIL,
                  from: nextRecipient.email,
                  to: nextSigner.email.toLowerCase(),
                },
              ],
            },
          }),
        );

        await tx.recipient.update({
          where: { id: nextRecipient.id },
          data: {
            name: nextSigner.name,
            email: nextSigner.email.toLowerCase(),
          },
        });
      }
    }

    await tx.documentAuditLog.createMany({
      data: auditLogsToCreate,
    });

    const templateAttachments = await tx.envelopeAttachment.findMany({
      where: {
        envelopeId: directTemplateEnvelope.id,
      },
    });

    if (templateAttachments.length > 0) {
      await tx.envelopeAttachment.createMany({
        data: templateAttachments.map((attachment) => ({
          envelopeId: createdEnvelope.id,
          type: attachment.type,
          label: attachment.label,
          data: attachment.data,
        })),
      });
    }

    return {
      createdEnvelope,
      token: createdDirectRecipient.token,
      recipientId: createdDirectRecipient.id,
    };
  });

  await encryptExistingEnvelopeDocumentDataIfCmekEnabled({
    organisationId: directTemplateEnvelope.team.organisationId,
    teamId: createdEnvelope.teamId,
    envelopeId: createdEnvelope.id,
  });

  const emailSettings = extractDerivedDocumentEmailSettings(documentMeta);

  if (emailSettings.ownerDocumentCreated) {
    await jobs.triggerJob({
      name: 'send.document.created.from.direct.template.email',
      payload: {
        envelopeId: createdEnvelope.id,
        recipientId,
      },
    });
  }

  try {
    // This handles sending emails and sealing the document if required.
    await sendDocument({
      id: {
        type: 'envelopeId',
        id: createdEnvelope.id,
      },
      userId: createdEnvelope.userId,
      teamId: createdEnvelope.teamId,
      requestMetadata,
    });

    // Refetch envelope so we get the final data.
    const refetchedEnvelope = await prisma.envelope.findFirstOrThrow({
      where: {
        id: createdEnvelope.id,
      },
      include: {
        documentMeta: true,
        recipients: true,
      },
    });

    await triggerWebhook({
      event: WebhookTriggerEvents.DOCUMENT_SIGNED,
      data: ZWebhookDocumentSchema.parse(mapEnvelopeToWebhookDocumentPayload(refetchedEnvelope)),
      teamId: refetchedEnvelope.teamId ?? undefined,
    });
  } catch (err) {
    console.error('[CREATE_DOCUMENT_FROM_DIRECT_TEMPLATE]:', err);

    // Don't launch an error since the document has already been created.
    // Log and reseal as required until we configure middleware.
  }

  return {
    token,
    envelopeId: createdEnvelope.id,
    documentId: incrementedDocumentId.documentId,
    recipientId,
  };
};

/**
 * The recipient the direct recipient may dictate: the only recipient in the next signing step.
 */
const getDictatableNextRecipient = <T extends Pick<Recipient, 'role' | 'signingStatus'> & PositionedRecipient>(
  recipients: T[],
  directRecipient: PositionedRecipient,
) => {
  const nextRecipients = getRecipientsInActiveSigningStep(recipients);

  // The direct recipient can share a step with other recipients (a signing
  // group). Those peers are still pending, so without this check they would
  // look like the "next" step and be dictated over — dictation may only
  // affect a strictly later step.
  const hasCompletedCurrentStep = nextRecipients.every((recipient) => isRecipientBefore(directRecipient, recipient));

  // Dictation can only apply when the next step is a single recipient.
  return hasCompletedCurrentStep && nextRecipients.length === 1 ? nextRecipients[0] : null;
};
