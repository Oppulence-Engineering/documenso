import { DEFAULT_DOCUMENT_DATE_FORMAT } from '@documenso/lib/constants/date-formats';
import { PDF_VIEWER_PAGE_SELECTOR } from '@documenso/lib/constants/pdf-viewer';
import { DEFAULT_DOCUMENT_TIME_ZONE } from '@documenso/lib/constants/time-zones';
import type { DocumentAndSender } from '@documenso/lib/server-only/document/get-document-by-token';
import type { TRecipientAccessAuth } from '@documenso/lib/types/document-auth';
import {
  ZCheckboxFieldMeta,
  ZDropdownFieldMeta,
  ZNumberFieldMeta,
  ZRadioFieldMeta,
  ZTextFieldMeta,
} from '@documenso/lib/types/field-meta';
import type { CompletedField } from '@documenso/lib/types/fields';
import { evaluateEnvelopeSmartFields } from '@documenso/lib/universal/conditional-fields';
import { extractFormulaConfigFromMeta } from '@documenso/lib/universal/formula-ast';
import { sortFieldsInReadingOrder } from '@documenso/lib/utils/accessible-field-order';
import {
  fieldsContainUnsignedRequiredField,
  isFieldUnsignedAndRequired,
} from '@documenso/lib/utils/advanced-fields-helpers';
import { getBrandingLogoDimensions } from '@documenso/lib/utils/branding-logo-size';
import { buildSafeCompletionRedirectUrl } from '@documenso/lib/utils/completion-redirect-url';
import { getDocumentDataUrlForPdfViewer } from '@documenso/lib/utils/envelope-download';
import { validateFieldsInserted } from '@documenso/lib/utils/fields';
import type { FieldWithSignatureAndFieldMeta } from '@documenso/prisma/types/field-with-signature-and-fieldmeta';
import type { RecipientWithFields } from '@documenso/prisma/types/recipient-with-fields';
import { trpc } from '@documenso/trpc/react';
import { DocumentReadOnlyFields } from '@documenso/ui/components/document/document-read-only-fields';
import { Button } from '@documenso/ui/primitives/button';
import { Card, CardContent } from '@documenso/ui/primitives/card';
import { ElementVisible } from '@documenso/ui/primitives/element-visible';
import { Trans } from '@lingui/react/macro';
import type { Field, Recipient } from '@prisma/client';
import { FieldType, RecipientRole } from '@prisma/client';
import { LucideChevronDown, LucideChevronUp } from 'lucide-react';
import { useMemo, useState } from 'react';
import { match, P } from 'ts-pattern';

import { BrandingLogoImage } from '~/components/general/branding-logo-image';
import { DocumentSigningAttachmentsPopover } from '~/components/general/document-signing/document-signing-attachments-popover';
import { DocumentSigningAutoSign } from '~/components/general/document-signing/document-signing-auto-sign';
import { DocumentSigningCheckboxField } from '~/components/general/document-signing/document-signing-checkbox-field';
import { DocumentSigningDateField } from '~/components/general/document-signing/document-signing-date-field';
import { DocumentSigningDropdownField } from '~/components/general/document-signing/document-signing-dropdown-field';
import { DocumentSigningEmailField } from '~/components/general/document-signing/document-signing-email-field';
import { DocumentSigningForm } from '~/components/general/document-signing/document-signing-form';
import { DocumentSigningInitialsField } from '~/components/general/document-signing/document-signing-initials-field';
import { DocumentSigningNameField } from '~/components/general/document-signing/document-signing-name-field';
import { DocumentSigningNumberField } from '~/components/general/document-signing/document-signing-number-field';
import { DocumentSigningRadioField } from '~/components/general/document-signing/document-signing-radio-field';
import { DocumentSigningRejectDialog } from '~/components/general/document-signing/document-signing-reject-dialog';
import { DocumentSigningSignatureField } from '~/components/general/document-signing/document-signing-signature-field';
import { DocumentSigningTextField } from '~/components/general/document-signing/document-signing-text-field';
import PDFViewerLazy from '~/components/general/pdf-viewer/pdf-viewer-lazy';
import { SIGNING_VIEWPORT_OVERLAY_ATTRIBUTE } from '~/utils/scroll-to-signing-field';
import { AccessibleFieldSummaryV1 } from './accessible-field-summary';
import { useRequiredDocumentSigningAuthContext } from './document-signing-auth-provider';
import { DocumentSigningCompleteDialog, type EsignConsentPayload } from './document-signing-complete-dialog';
import { DocumentSigningRecipientProvider } from './document-signing-recipient-provider';

type DocumentSigningBranding = {
  brandingEnabled: boolean;
  brandingLogo: string;
};

export type DocumentSigningPageViewV1Props = {
  recipient: RecipientWithFields;
  document: DocumentAndSender;
  fields: Field[];
  completedFields: CompletedField[];
  isRecipientsTurn: boolean;
  allRecipients?: RecipientWithFields[];
  /**
   * The dictatable next recipient, computed server-side over the FULL
   * recipient list — must not be re-derived from the role-scoped
   * `allRecipients`.
   */
  nextRecipient?: Pick<Recipient, 'name' | 'email'>;
  branding: DocumentSigningBranding;
  includeSenderDetails: boolean;
};

export const DocumentSigningPageViewV1 = ({
  recipient,
  document,
  fields,
  completedFields,
  isRecipientsTurn,
  allRecipients = [],
  nextRecipient,
  includeSenderDetails,
  branding,
}: DocumentSigningPageViewV1Props) => {
  const { documentData, documentMeta } = document;

  const { derivedRecipientAccessAuth, user: authUser } = useRequiredDocumentSigningAuthContext();

  const hasAuthenticator = authUser?.twoFactorEnabled
    ? authUser.twoFactorEnabled && authUser.email === recipient.email
    : false;

  const [selectedSignerId, setSelectedSignerId] = useState<number | null>(allRecipients?.[0]?.id);
  const [isExpanded, setIsExpanded] = useState(false);

  const {
    mutateAsync: completeDocumentWithToken,
    isPending,
    isSuccess,
  } = trpc.recipient.completeDocumentWithToken.useMutation();

  // Keep the loading state going if successful since the redirect may take some time.
  const isSubmitting = isPending || isSuccess;

  const evaluatedFields = useMemo(() => {
    try {
      const smartEval = evaluateEnvelopeSmartFields([...fields, ...completedFields], {
        tolerateFormulaErrors: true,
      });

      return fields
        .filter((field) => smartEval.ruleStates.get(field.id)?.visible !== false)
        .map((field) => {
          const ruleState = smartEval.ruleStates.get(field.id);
          const computed = smartEval.recomputedFormulaValues.get(field.id);
          const isFormula = extractFormulaConfigFromMeta(field.fieldMeta) !== null;
          const needsRequired = Boolean(ruleState?.required) && !field.fieldMeta?.required;
          const needsReadOnly = isFormula && !field.fieldMeta?.readOnly;

          if (computed === undefined && !needsRequired && !needsReadOnly) {
            return field;
          }

          return {
            ...field,
            ...(computed !== undefined
              ? {
                  customText: computed,
                  inserted: true,
                }
              : {}),
            ...(field.fieldMeta && (needsRequired || needsReadOnly)
              ? {
                  fieldMeta: {
                    ...field.fieldMeta,
                    ...(needsRequired ? { required: true } : {}),
                    ...(needsReadOnly ? { readOnly: true } : {}),
                  },
                }
              : {}),
          };
        });
    } catch {
      return fields;
    }
  }, [fields, completedFields]);

  const fieldsRequiringValidation = useMemo(
    () => evaluatedFields.filter(isFieldUnsignedAndRequired),
    [evaluatedFields],
  );

  const fieldsValidated = () => {
    validateFieldsInserted(fieldsRequiringValidation);
  };

  const completeDocument = async (options: {
    accessAuthOptions?: TRecipientAccessAuth;
    nextSigner?: { email: string; name: string };
    esignConsent?: EsignConsentPayload;
  }) => {
    const { accessAuthOptions, nextSigner, esignConsent } = options;

    const payload = {
      token: recipient.token,
      documentId: document.id,
      accessAuthOptions,
      esignConsent,
      ...(nextSigner?.email && nextSigner?.name ? { nextSigner } : {}),
    };

    const result = await completeDocumentWithToken(payload);
    const handoffToken = result && 'handoffToken' in result ? result.handoffToken : undefined;
    const safeRedirectUrl = buildSafeCompletionRedirectUrl(documentMeta?.redirectUrl, handoffToken);

    if (safeRedirectUrl) {
      window.location.href = safeRedirectUrl;
    } else {
      window.location.href = `/sign/${recipient.token}/complete`;
    }
  };

  let senderName = document.user.name ?? '';
  let senderEmail = `(${document.user.email})`;

  if (!includeSenderDetails) {
    senderName = document.team?.name ?? '';
    senderEmail = document.team?.teamEmail?.email ? `(${document.team.teamEmail.email})` : '';
  }

  const selectedSigner = allRecipients?.find((r) => r.id === selectedSignerId);
  const targetSigner = recipient.role === RecipientRole.ASSISTANT && selectedSigner ? selectedSigner : null;

  const visibleFields = useMemo(
    () =>
      evaluatedFields.filter(
        (field) => recipient.role !== RecipientRole.ASSISTANT || field.recipientId === selectedSigner?.id,
      ),
    [evaluatedFields, recipient.role, selectedSigner?.id],
  );

  const pendingFields = fieldsRequiringValidation.filter((field) => !field.inserted);
  const visiblePendingFields = useMemo(
    () =>
      pendingFields.filter(
        (field) => recipient.role !== RecipientRole.ASSISTANT || field.recipientId === selectedSigner?.id,
      ),
    [pendingFields, recipient.role, selectedSigner?.id],
  );
  const hasPendingFields = pendingFields.length > 0;

  const hasCustomBrandingLogo = branding.brandingEnabled && Boolean(branding.brandingLogo);

  return (
    <DocumentSigningRecipientProvider recipient={recipient} targetSigner={targetSigner}>
      <div className="mx-auto w-full max-w-screen-xl sm:px-6">
        {hasCustomBrandingLogo && (
          <BrandingLogoImage
            scope="team"
            id={document.teamId}
            alt={`${document.team.name}'s Logo`}
            surface="signing-page"
            dimensions={getBrandingLogoDimensions(branding.brandingLogo)}
            className="mb-4 md:mb-2"
          />
        )}
        <h1
          className="block max-w-[20rem] truncate font-semibold text-2xl sm:mt-4 md:max-w-[30rem] md:text-3xl"
          title={document.title}
        >
          {document.title}
        </h1>

        <div className="mt-1.5 flex flex-wrap items-center justify-between gap-y-2 sm:mt-2.5 sm:gap-y-0">
          <div className="max-w-[50ch]">
            <span className="text-muted-foreground">
              {match(recipient.role)
                .with(RecipientRole.VIEWER, () =>
                  includeSenderDetails ? (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      on behalf of "{document.team?.name}" has invited you to view this document
                    </Trans>
                  ) : (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      has invited you to view this document
                    </Trans>
                  ),
                )
                .with(RecipientRole.SIGNER, () =>
                  includeSenderDetails ? (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      on behalf of "{document.team?.name}" has invited you to sign this document
                    </Trans>
                  ) : (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      has invited you to sign this document
                    </Trans>
                  ),
                )
                .with(RecipientRole.APPROVER, () =>
                  includeSenderDetails ? (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      on behalf of "{document.team?.name}" has invited you to approve this document
                    </Trans>
                  ) : (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      has invited you to approve this document
                    </Trans>
                  ),
                )
                .with(RecipientRole.ASSISTANT, () =>
                  includeSenderDetails ? (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      on behalf of "{document.team?.name}" has invited you to assist this document
                    </Trans>
                  ) : (
                    <Trans>
                      <span className="truncate" title={senderName}>
                        {senderName} {senderEmail}
                      </span>{' '}
                      has invited you to assist this document
                    </Trans>
                  ),
                )
                .otherwise(() => null)}
            </span>
          </div>

          <div className="flex items-center gap-x-4">
            <AccessibleFieldSummaryV1 fields={visibleFields} remainingRequiredCount={visiblePendingFields.length} />
            <DocumentSigningAttachmentsPopover envelopeId={document.envelopeId} token={recipient.token} />
            {documentMeta?.allowDocumentRejection && (
              <DocumentSigningRejectDialog documentId={document.id} token={recipient.token} />
            )}
          </div>
        </div>

        <div className="relative mt-4 flex w-full flex-col gap-x-6 gap-y-8 sm:mt-8 md:flex-row lg:gap-x-8 lg:gap-y-0">
          <div className="flex-1">
            <Card className="rounded-xl before:rounded-xl" gradient>
              <CardContent className="p-2">
                <PDFViewerLazy
                  key={document.envelopeItems[0]?.id}
                  data={getDocumentDataUrlForPdfViewer({
                    envelopeId: document.envelopeId,
                    envelopeItemId: document.envelopeItems[0]?.id,
                    documentDataId: document.envelopeItems[0]?.documentData.id,
                    version: 'current',
                    token: recipient.token,
                    presignToken: undefined,
                  })}
                  scrollParentRef="window"
                />
              </CardContent>
            </Card>
          </div>

          <div
            className="group/document-widget fixed bottom-0 left-0 z-50 h-fit max-h-[calc(100dvh-2rem)] w-full flex-shrink-0 px-4 pb-[calc(1rem+env(safe-area-inset-bottom))] md:sticky md:top-4 md:bottom-[unset] md:z-auto md:w-[350px] md:px-0 md:pb-0"
            data-expanded={isExpanded || undefined}
            {...{ [SIGNING_VIEWPORT_OVERLAY_ATTRIBUTE]: '' }}
          >
            <div className="flex w-full flex-col rounded-xl border border-border bg-widget px-4 py-4 md:py-6">
              <div className="flex items-center justify-between gap-x-2">
                <h3 className="font-semibold text-foreground text-xl md:text-2xl">
                  {match(recipient.role)
                    .with(RecipientRole.VIEWER, () => <Trans>View Document</Trans>)
                    .with(RecipientRole.SIGNER, () => <Trans>Sign Document</Trans>)
                    .with(RecipientRole.APPROVER, () => <Trans>Approve Document</Trans>)
                    .with(RecipientRole.ASSISTANT, () => <Trans>Assist Document</Trans>)
                    .otherwise(() => null)}
                </h3>

                {match({ hasPendingFields, isExpanded, role: recipient.role })
                  .with(
                    {
                      hasPendingFields: false,
                      role: P.not(RecipientRole.ASSISTANT),
                      isExpanded: false,
                    },
                    () => (
                      <div className="md:hidden">
                        <DocumentSigningCompleteDialog
                          isSubmitting={isSubmitting}
                          documentTitle={document.title}
                          isComplete={!fieldsContainUnsignedRequiredField(evaluatedFields)}
                          fieldsValidated={fieldsValidated}
                          disabled={!isRecipientsTurn}
                          onSignatureComplete={async (
                            nextSigner,
                            accessAuthOptions,
                            _recipientOverride,
                            esignConsent,
                          ) => completeDocument({ nextSigner, accessAuthOptions, esignConsent })}
                          recipient={recipient}
                          allowDictateNextSigner={nextRecipient && documentMeta?.allowDictateNextSigner}
                          defaultNextSigner={
                            nextRecipient ? { name: nextRecipient.name, email: nextRecipient.email } : undefined
                          }
                        />
                      </div>
                    ),
                  )
                  .otherwise(() => (
                    <Button
                      variant="outline"
                      aria-expanded={isExpanded}
                      className="min-h-11 min-w-11 bg-background p-0 md:hidden dark:bg-foreground"
                      onClick={() => setIsExpanded((prev) => !prev)}
                      aria-label={isExpanded ? 'Collapse' : 'Expand'}
                    >
                      {isExpanded ? (
                        <LucideChevronDown className="h-5 w-5 text-muted-foreground dark:text-background" />
                      ) : (
                        <LucideChevronUp className="h-5 w-5 text-muted-foreground dark:text-background" />
                      )}
                    </Button>
                  ))}
              </div>

              <div className="hidden group-data-[expanded]/document-widget:block md:block">
                <p className="mt-2 text-muted-foreground text-sm">
                  {match(recipient.role)
                    .with(RecipientRole.VIEWER, () => <Trans>Please mark as viewed to complete.</Trans>)
                    .with(RecipientRole.SIGNER, () => <Trans>Please review the document before signing.</Trans>)
                    .with(RecipientRole.APPROVER, () => <Trans>Please review the document before approving.</Trans>)
                    .with(RecipientRole.ASSISTANT, () => <Trans>Complete the fields for the following signers.</Trans>)
                    .otherwise(() => null)}
                </p>

                <hr className="mt-4 mb-8 border-border" />
              </div>

              <div className="-mx-2 hidden px-2 group-data-[expanded]/document-widget:block md:block">
                <DocumentSigningForm
                  document={document}
                  recipient={recipient}
                  fields={evaluatedFields}
                  isRecipientsTurn={isRecipientsTurn}
                  allRecipients={allRecipients}
                  setSelectedSignerId={setSelectedSignerId}
                  completeDocument={completeDocument}
                  isSubmitting={isSubmitting}
                  fieldsValidated={fieldsValidated}
                  nextRecipient={nextRecipient}
                />
              </div>
            </div>
          </div>
        </div>

        <DocumentReadOnlyFields
          documentMeta={documentMeta || undefined}
          fields={completedFields}
          showRecipientTooltip={true}
        />

        {recipient.role !== RecipientRole.ASSISTANT && (
          <DocumentSigningAutoSign recipient={recipient} fields={evaluatedFields} />
        )}

        <ElementVisible target={PDF_VIEWER_PAGE_SELECTOR}>
          {sortFieldsInReadingOrder(
            evaluatedFields.filter(
              (field) => recipient.role !== RecipientRole.ASSISTANT || field.recipientId === selectedSigner?.id,
            ),
          ).map((field) =>
            match(field.type)
              .with(FieldType.SIGNATURE, () => (
                <DocumentSigningSignatureField
                  key={field.id}
                  field={field}
                  typedSignatureEnabled={documentMeta?.typedSignatureEnabled}
                  uploadSignatureEnabled={documentMeta?.uploadSignatureEnabled}
                  drawSignatureEnabled={documentMeta?.drawSignatureEnabled}
                />
              ))
              .with(FieldType.INITIALS, () => <DocumentSigningInitialsField key={field.id} field={field} />)
              .with(FieldType.NAME, () => <DocumentSigningNameField key={field.id} field={field} />)
              .with(FieldType.DATE, () => (
                <DocumentSigningDateField
                  key={field.id}
                  field={field}
                  dateFormat={documentMeta?.dateFormat ?? DEFAULT_DOCUMENT_DATE_FORMAT}
                  timezone={documentMeta?.timezone ?? DEFAULT_DOCUMENT_TIME_ZONE}
                />
              ))
              .with(FieldType.EMAIL, () => <DocumentSigningEmailField key={field.id} field={field} />)
              .with(FieldType.TEXT, () => {
                const fieldWithMeta: FieldWithSignatureAndFieldMeta = {
                  ...field,
                  fieldMeta: field.fieldMeta ? ZTextFieldMeta.parse(field.fieldMeta) : null,
                };
                return <DocumentSigningTextField key={field.id} field={fieldWithMeta} />;
              })
              .with(FieldType.NUMBER, () => {
                const fieldWithMeta: FieldWithSignatureAndFieldMeta = {
                  ...field,
                  fieldMeta: field.fieldMeta ? ZNumberFieldMeta.parse(field.fieldMeta) : null,
                };
                return <DocumentSigningNumberField key={field.id} field={fieldWithMeta} />;
              })
              .with(FieldType.RADIO, () => {
                const fieldWithMeta: FieldWithSignatureAndFieldMeta = {
                  ...field,
                  fieldMeta: field.fieldMeta ? ZRadioFieldMeta.parse(field.fieldMeta) : null,
                };
                return <DocumentSigningRadioField key={field.id} field={fieldWithMeta} />;
              })
              .with(FieldType.CHECKBOX, () => {
                const fieldWithMeta: FieldWithSignatureAndFieldMeta = {
                  ...field,
                  fieldMeta: field.fieldMeta ? ZCheckboxFieldMeta.parse(field.fieldMeta) : null,
                };
                return <DocumentSigningCheckboxField key={field.id} field={fieldWithMeta} />;
              })
              .with(FieldType.DROPDOWN, () => {
                const fieldWithMeta: FieldWithSignatureAndFieldMeta = {
                  ...field,
                  fieldMeta: field.fieldMeta ? ZDropdownFieldMeta.parse(field.fieldMeta) : null,
                };
                return <DocumentSigningDropdownField key={field.id} field={fieldWithMeta} />;
              })
              .otherwise(() => null),
          )}
        </ElementVisible>
      </div>
    </DocumentSigningRecipientProvider>
  );
};
