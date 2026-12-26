import { useCurrentEnvelopeRender } from '@documenso/lib/client-only/providers/envelope-render-provider';
import { ZFullFieldSchema } from '@documenso/lib/types/field';
import {
  buildAccessibleFieldLabel,
  formatFieldTypeName,
  isFieldMetaRequired,
  type OrderableFieldLike,
  sortFieldsInReadingOrder,
} from '@documenso/lib/utils/accessible-field-order';
import { extractFullInitials } from '@documenso/lib/utils/recipient-formatter';
import { Button } from '@documenso/ui/primitives/button';
import { Trans, useLingui } from '@lingui/react/macro';
import { type Field, FieldType, RecipientRole } from '@prisma/client';
import { CheckCircle2Icon, CircleIcon, ListChecksIcon, XIcon } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { match } from 'ts-pattern';

import { handleCheckboxFieldClick } from '~/utils/field-signing/checkbox-field';
import { handleDropdownFieldClick } from '~/utils/field-signing/dropdown-field';
import { handleEmailFieldClick } from '~/utils/field-signing/email-field';
import { handleInitialsFieldClick } from '~/utils/field-signing/initial-field';
import { handleNameFieldClick } from '~/utils/field-signing/name-field';
import { handleNumberFieldClick } from '~/utils/field-signing/number-field';
import { handleSignatureFieldClick } from '~/utils/field-signing/signature-field';
import { handleTextFieldClick } from '~/utils/field-signing/text-field';
import { scrollToSigningField } from '~/utils/scroll-to-signing-field';

import { useRequiredDocumentSigningAuthContext } from './document-signing-auth-provider';
import { useRequiredEnvelopeSigningContext } from './envelope-signing-provider';

type AccessibleFieldSummaryShellProps<T extends OrderableFieldLike> = {
  fields: T[];
  remainingRequiredCount: number;
  liveAnnouncement: string;
  validationError: string | null;
  onActivateField: (field: T) => void | Promise<void>;
};

const AccessibleFieldSummaryShell = <T extends OrderableFieldLike>({
  fields,
  remainingRequiredCount,
  liveAnnouncement,
  validationError,
  onActivateField,
}: AccessibleFieldSummaryShellProps<T>) => {
  const { t } = useLingui();
  const [isOpen, setIsOpen] = useState(false);
  const toggleButtonRef = useRef<HTMLButtonElement>(null);

  const orderedFields = useMemo(() => sortFieldsInReadingOrder(fields), [fields]);
  const completedCount = useMemo(() => orderedFields.filter((field) => field.inserted).length, [orderedFields]);

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        event.preventDefault();
        setIsOpen(false);
        toggleButtonRef.current?.focus();
      }
    };

    window.addEventListener('keydown', handleKeyDown);

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  return (
    <div className="relative">
      {/* Polite ARIA live region for field progress & navigation updates */}
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        data-testid="signing-aria-live-polite"
        className="sr-only"
      >
        {liveAnnouncement ||
          (remainingRequiredCount === 0
            ? t`All required fields are completed.`
            : t`${remainingRequiredCount} required fields remaining.`)}
      </div>

      {/* Assertive ARIA live region for validation and signing errors */}
      <div
        role="alert"
        aria-live="assertive"
        aria-atomic="true"
        data-testid="signing-aria-live-assertive"
        className="sr-only"
      >
        {validationError ?? ''}
      </div>

      <Button
        ref={toggleButtonRef}
        type="button"
        variant="outline"
        aria-expanded={isOpen}
        aria-controls={isOpen ? 'accessible-field-summary-drawer' : undefined}
        data-testid="accessible-field-summary-toggle"
        className="min-h-11 gap-2 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2"
        onClick={() => setIsOpen((prev) => !prev)}
      >
        <ListChecksIcon className="h-4 w-4" aria-hidden="true" />
        <span>
          <Trans>
            Fields ({completedCount}/{orderedFields.length})
          </Trans>
        </span>
      </Button>

      {isOpen && (
        <aside
          id="accessible-field-summary-drawer"
          aria-label={t`Accessible document field summary`}
          data-testid="accessible-field-summary-drawer"
          className="fixed top-16 right-2 z-50 flex max-h-[calc(100dvh-6rem)] w-[min(22rem,calc(100vw-1rem))] flex-col rounded-xl border border-border bg-card p-4 shadow-xl"
        >
          <div className="mb-3 flex items-center justify-between gap-2 border-border border-b pb-2">
            <div>
              <h2 className="font-semibold text-foreground text-sm">
                <Trans>Document Fields</Trans>
              </h2>
              <p className="text-muted-foreground text-xs">
                {remainingRequiredCount === 0 ? (
                  <Trans>All required fields completed</Trans>
                ) : (
                  <Trans>{remainingRequiredCount} required remaining</Trans>
                )}
              </p>
            </div>

            <Button
              type="button"
              variant="ghost"
              aria-label={t`Close field summary`}
              className="min-h-11 min-w-11 p-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2"
              onClick={() => setIsOpen(false)}
            >
              <XIcon className="h-4 w-4" aria-hidden="true" />
            </Button>
          </div>

          {validationError && (
            <div className="mb-3 rounded-md border border-destructive/40 bg-destructive/10 p-2 text-destructive text-xs">
              {validationError}
            </div>
          )}

          {orderedFields.length === 0 ? (
            <p className="py-4 text-muted-foreground text-xs">
              <Trans>No fields are assigned to you on this document.</Trans>
            </p>
          ) : (
            <ol className="space-y-2 overflow-y-auto pr-1">
              {orderedFields.map((field, index) => {
                const required = isFieldMetaRequired(field.fieldMeta, field.type);
                const accessibleLabel = buildAccessibleFieldLabel(field, index, orderedFields.length);

                return (
                  <li key={field.id}>
                    <button
                      type="button"
                      data-testid={`accessible-field-item-${field.id}`}
                      aria-label={accessibleLabel}
                      onClick={() => void onActivateField(field)}
                      className="flex min-h-11 w-full items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2 text-left text-sm transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        {field.inserted ? (
                          <CheckCircle2Icon className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
                        ) : (
                          <CircleIcon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                        )}
                        <span className="truncate font-medium text-foreground">{formatFieldTypeName(field.type)}</span>
                      </span>

                      <span className="shrink-0 text-muted-foreground text-xs">
                        <Trans>Page {field.page}</Trans>
                        {required && !field.inserted ? ' • *' : ''}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          )}
        </aside>
      )}
    </div>
  );
};

export const AccessibleFieldSummaryV2 = () => {
  const { t } = useLingui();
  const { currentEnvelopeItem, setCurrentEnvelopeItem } = useCurrentEnvelopeRender();
  const { executeActionAuthProcedure } = useRequiredDocumentSigningAuthContext();
  const {
    envelope,
    recipient,
    recipientFields,
    selectedAssistantRecipient,
    selectedAssistantRecipientFields,
    recipientFieldsRemaining,
    fullName,
    email,
    signature,
    setFullName,
    setEmail,
    setSignature,
    signField,
  } = useRequiredEnvelopeSigningContext();

  const [liveAnnouncement, setLiveAnnouncement] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);

  const isAssistant = recipient.role === RecipientRole.ASSISTANT;
  const activeFields = isAssistant ? selectedAssistantRecipientFields : recipientFields;
  const activeRemainingRequiredCount = isAssistant
    ? activeFields.filter((field) => !field.inserted && isFieldMetaRequired(field.fieldMeta, field.type)).length
    : recipientFieldsRemaining.length;

  const targetFullName = isAssistant ? (selectedAssistantRecipient?.name ?? '') : fullName;
  const targetEmail = isAssistant ? (selectedAssistantRecipient?.email ?? '') : email;

  const handleActivateField = async (field: Field) => {
    setValidationError(null);

    scrollToSigningField({
      field,
      currentEnvelopeItemId: currentEnvelopeItem?.id,
      setCurrentEnvelopeItem,
    });

    setLiveAnnouncement(t`Navigated to ${formatFieldTypeName(field.type)} field on page ${field.page}.`);

    const parsed = ZFullFieldSchema.safeParse(field);

    if (!parsed.success) {
      return;
    }

    const parsedField = parsed.data;

    if (parsedField.fieldMeta?.readOnly) {
      setLiveAnnouncement(t`${formatFieldTypeName(parsedField.type)} field on page ${parsedField.page} is read-only.`);
      return;
    }

    try {
      const signValue = await match(parsedField)
        .with({ type: FieldType.SIGNATURE }, async (f) => {
          const val = await handleSignatureFieldClick({
            field: f,
            fullName: targetFullName,
            signature,
            typedSignatureEnabled: envelope.documentMeta.typedSignatureEnabled,
            uploadSignatureEnabled: envelope.documentMeta.uploadSignatureEnabled,
            drawSignatureEnabled: envelope.documentMeta.drawSignatureEnabled,
          });

          if (val?.value && !isAssistant) {
            setSignature(val.value);
          }

          return val;
        })
        .with({ type: FieldType.INITIALS }, async (f) =>
          handleInitialsFieldClick({
            field: f,
            initials: targetFullName ? extractFullInitials(targetFullName) : '',
          }),
        )
        .with({ type: FieldType.NAME }, async (f) => {
          const val = await handleNameFieldClick({
            field: f,
            name: targetFullName || null,
          });

          if (val?.value && !isAssistant) {
            setFullName(val.value);
          }

          return val;
        })
        .with({ type: FieldType.EMAIL }, async (f) => {
          const val = await handleEmailFieldClick({
            field: f,
            email: targetEmail || null,
            placeholderEmail: (isAssistant ? selectedAssistantRecipient?.email : recipient.email) || null,
          });

          if (val?.value && !isAssistant) {
            setEmail(val.value);
          }

          return val;
        })
        .with({ type: FieldType.DATE }, async (f) => ({
          type: FieldType.DATE,
          value: !f.inserted,
        }))
        .with({ type: FieldType.CHECKBOX }, async (f) => {
          const optionCount = Math.max(1, f.fieldMeta?.values?.length ?? 1);
          const currentChecked = f.customText
            ? f.customText
                .split(',')
                .map((item) => Number(item.trim()))
                .filter((index) => Number.isInteger(index) && index >= 0 && index < optionCount)
            : [];

          if (optionCount === 1) {
            return handleCheckboxFieldClick({
              field: f,
              clickedCheckboxIndex: 0,
            });
          }

          const nextUncheckedIndex = Array.from({ length: optionCount }, (_, idx) => idx).find(
            (idx) => !currentChecked.includes(idx),
          );

          if (nextUncheckedIndex === undefined) {
            return {
              type: FieldType.CHECKBOX,
              value: [],
            };
          }

          return handleCheckboxFieldClick({
            field: f,
            clickedCheckboxIndex: nextUncheckedIndex,
          });
        })
        .with({ type: FieldType.RADIO }, async (f) => {
          const optionCount = Math.max(1, f.fieldMeta?.values?.length ?? 1);
          const currentIndex = f.inserted && f.customText !== '' ? Number(f.customText) : -1;
          const nextIndex = Number.isInteger(currentIndex) && currentIndex >= 0 ? currentIndex + 1 : 0;

          return {
            type: FieldType.RADIO,
            value: nextIndex < optionCount ? nextIndex : null,
          };
        })
        .with({ type: FieldType.TEXT }, async (f) =>
          handleTextFieldClick({
            field: f,
            text: null,
          }),
        )
        .with({ type: FieldType.NUMBER }, async (f) =>
          handleNumberFieldClick({
            field: f,
            number: null,
          }),
        )
        .with({ type: FieldType.DROPDOWN }, async (f) =>
          handleDropdownFieldClick({
            field: f,
            text: null,
          }),
        )
        .otherwise(async () => null);

      if (!signValue) {
        return;
      }

      if (parsedField.type === FieldType.SIGNATURE && signValue.value !== null) {
        await executeActionAuthProcedure({
          onReauthFormSubmit: async (authOptions) => {
            await signField(parsedField.id, signValue, authOptions);
          },
          actionTarget: parsedField.type,
        });
      } else {
        await signField(parsedField.id, signValue);
      }

      setLiveAnnouncement(t`${formatFieldTypeName(parsedField.type)} field on page ${parsedField.page} updated.`);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : t`Unable to update this field. Please try again.`);
    }
  };

  return (
    <AccessibleFieldSummaryShell
      fields={activeFields}
      remainingRequiredCount={activeRemainingRequiredCount}
      liveAnnouncement={liveAnnouncement}
      validationError={validationError}
      onActivateField={handleActivateField}
    />
  );
};

export const AccessibleFieldSummaryV1 = ({
  fields,
  remainingRequiredCount,
}: {
  fields: Field[];
  remainingRequiredCount: number;
}) => {
  const { t } = useLingui();
  const [liveAnnouncement, setLiveAnnouncement] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);

  const handleActivateField = (field: Field) => {
    setValidationError(null);

    const fieldElement = document.querySelector<HTMLButtonElement>(`[data-accessible-field-id="${field.id}"]`);

    if (fieldElement) {
      fieldElement.scrollIntoView({
        behavior: 'smooth',
        block: 'center',
      });
      fieldElement.focus();
      setLiveAnnouncement(t`Focused ${formatFieldTypeName(field.type)} field on page ${field.page}.`);
      return;
    }

    setValidationError(t`Field on page ${field.page} is still loading.`);
  };

  return (
    <AccessibleFieldSummaryShell
      fields={fields}
      remainingRequiredCount={remainingRequiredCount}
      liveAnnouncement={liveAnnouncement}
      validationError={validationError}
      onActivateField={handleActivateField}
    />
  );
};
