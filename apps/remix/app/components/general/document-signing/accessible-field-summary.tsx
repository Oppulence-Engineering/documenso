import { useCurrentEnvelopeRender } from '@documenso/lib/client-only/providers/envelope-render-provider';
import { PDF_VIEWER_CONTENT_SELECTOR } from '@documenso/lib/constants/pdf-viewer';
import { ZFullFieldSchema } from '@documenso/lib/types/field';
import { extractFormulaConfigFromMeta } from '@documenso/lib/universal/formula-ast';
import {
  buildAccessibleFieldLabel,
  type EnvelopeItemOrderLike,
  formatFieldTypeName,
  isFieldMetaReadOnly,
  isFieldMetaRequired,
  type OrderableFieldLike,
  sortFieldsInReadingOrder,
} from '@documenso/lib/utils/accessible-field-order';
import { parseCheckboxCustomText } from '@documenso/lib/utils/fields';
import { extractFullInitials } from '@documenso/lib/utils/recipient-formatter';
import { Button } from '@documenso/ui/primitives/button';
import { Trans, useLingui } from '@lingui/react/macro';
import { type Field, FieldType, RecipientRole } from '@prisma/client';
import { CheckCircle2Icon, CircleIcon, ListChecksIcon, XIcon } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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

type ChoiceOptionItem = {
  index: number;
  label: string;
  selected: boolean;
};

type AccessibleFieldSummaryShellProps<T extends OrderableFieldLike> = {
  fields: T[];
  envelopeItems?: EnvelopeItemOrderLike[];
  incompleteFieldIds?: Set<number>;
  remainingRequiredCount: number;
  liveAnnouncement: string;
  validationError: string | null;
  onActivateField: (field: T, closeDrawer: () => void) => void | Promise<void>;
  getChoiceOptions?: (field: T) => ChoiceOptionItem[] | null;
  onToggleChoiceOption?: (field: T, optionIndex: number) => void | Promise<void>;
};

const AccessibleFieldSummaryShell = <T extends OrderableFieldLike>({
  fields,
  envelopeItems,
  incompleteFieldIds,
  remainingRequiredCount,
  liveAnnouncement,
  validationError,
  onActivateField,
  getChoiceOptions,
  onToggleChoiceOption,
}: AccessibleFieldSummaryShellProps<T>) => {
  const { t } = useLingui();
  const [isOpen, setIsOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement>(null);
  const toggleButtonRef = useRef<HTMLButtonElement>(null);

  const orderedFields = useMemo(() => sortFieldsInReadingOrder(fields, envelopeItems), [fields, envelopeItems]);
  const completedCount = useMemo(
    () => orderedFields.filter((field) => field.inserted && !incompleteFieldIds?.has(field.id)).length,
    [orderedFields, incompleteFieldIds],
  );

  const itemTitleById = useMemo(() => {
    const map = new Map<string, string>();
    if (envelopeItems && envelopeItems.length > 1) {
      for (const item of envelopeItems) {
        if (item.title) {
          map.set(item.id, item.title);
        }
      }
    }
    return map;
  }, [envelopeItems]);

  const closeDrawer = useCallback(() => {
    setIsOpen(false);
    toggleButtonRef.current?.focus();
  }, []);

  useEffect(() => {
    if (!isOpen) {
      return;
    }

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key !== 'Escape' || event.defaultPrevented) {
        return;
      }

      if (containerRef.current && event.target instanceof Node && containerRef.current.contains(event.target)) {
        event.preventDefault();
        closeDrawer();
      }
    };

    window.addEventListener('keydown', handleKeyDown);

    return () => {
      window.removeEventListener('keydown', handleKeyDown);
    };
  }, [closeDrawer, isOpen]);

  return (
    <div ref={containerRef} className="relative">
      {/* Polite ARIA live region for required-field progress updates */}
      <div
        role="status"
        aria-live="polite"
        aria-atomic="true"
        data-testid="signing-aria-live-polite"
        className="sr-only"
      >
        {liveAnnouncement
          ? `${liveAnnouncement} ${
              remainingRequiredCount === 0
                ? t`All required fields are completed.`
                : t`${remainingRequiredCount} required fields remaining.`
            }`
          : remainingRequiredCount === 0
            ? t`All required fields are completed.`
            : t`${remainingRequiredCount} required fields remaining.`}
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
        <section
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
              onClick={closeDrawer}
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
                const readOnly =
                  isFieldMetaReadOnly(field.fieldMeta) || extractFormulaConfigFromMeta(field.fieldMeta) !== null;
                const isIncompleteGroup = Boolean(incompleteFieldIds?.has(field.id));
                const documentTitle = field.envelopeItemId ? itemTitleById.get(field.envelopeItemId) : undefined;
                const choiceOptions = !readOnly && getChoiceOptions ? getChoiceOptions(field) : null;
                const selectedLabels = choiceOptions
                  ?.filter((opt) => opt.selected)
                  .map((opt) => opt.label)
                  .join(', ');
                const accessibleLabel = buildAccessibleFieldLabel(field, index, orderedFields.length, {
                  documentTitle,
                  isIncompleteGroup,
                  selectionSummary: selectedLabels ? `Selected: ${selectedLabels}` : undefined,
                });
                const isFieldComplete = Boolean(field.inserted && !isIncompleteGroup);

                return (
                  <li key={field.id} className="space-y-1">
                    <button
                      type="button"
                      data-testid={`accessible-field-item-${field.id}`}
                      aria-description={accessibleLabel}
                      onClick={() => void onActivateField(field, closeDrawer)}
                      className="flex min-h-11 w-full items-center justify-between gap-2 rounded-lg border border-border bg-background px-3 py-2 text-left text-sm transition-colors hover:bg-muted/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2"
                    >
                      <span className="flex min-w-0 items-center gap-2">
                        {isFieldComplete ? (
                          <CheckCircle2Icon className="h-4 w-4 shrink-0 text-emerald-600" aria-hidden="true" />
                        ) : (
                          <CircleIcon className="h-4 w-4 shrink-0 text-muted-foreground" aria-hidden="true" />
                        )}
                        <span className="truncate font-medium text-foreground">
                          {formatFieldTypeName(field.type)}
                          {documentTitle ? ` · ${documentTitle}` : ''}
                        </span>
                      </span>

                      <span className="shrink-0 text-muted-foreground text-xs">
                        <Trans>Page {field.page}</Trans>
                        {required && !isFieldComplete && !readOnly ? ' • *' : ''}
                      </span>
                    </button>

                    {choiceOptions && choiceOptions.length > 1 && onToggleChoiceOption && (
                      <div className="flex flex-wrap gap-1.5 pl-4" role="group" aria-label={accessibleLabel}>
                        {choiceOptions.map((option) => (
                          <button
                            key={option.index}
                            type="button"
                            aria-pressed={option.selected}
                            onClick={() => void onToggleChoiceOption(field, option.index)}
                            className={`inline-flex min-h-11 min-w-11 items-center justify-center rounded-md border px-2.5 py-1 text-xs transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary focus-visible:ring-offset-2 ${
                              option.selected
                                ? 'border-primary bg-primary/10 font-medium text-foreground'
                                : 'border-border bg-background text-muted-foreground hover:bg-muted/60'
                            }`}
                          >
                            {option.label}
                          </button>
                        ))}
                      </div>
                    )}
                  </li>
                );
              })}
            </ol>
          )}
        </section>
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
    pendingRecipientSigningItems,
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
  const announcementTickRef = useRef(0);

  const announcePolite = useCallback((message: string) => {
    announcementTickRef.current += 1;
    // Alternate trailing NBSP so repeated identical announcements still trigger screen-reader output.
    setLiveAnnouncement(announcementTickRef.current % 2 === 0 ? `${message}\u00A0` : message);
  }, []);

  const isAssistant = recipient.role === RecipientRole.ASSISTANT;
  const activeFields = isAssistant ? selectedAssistantRecipientFields : recipientFields;
  const activeRemainingRequiredCount = isAssistant
    ? activeFields.filter((field) => !field.inserted && isFieldMetaRequired(field.fieldMeta, field.type)).length
    : recipientFieldsRemaining.length;

  const incompleteFieldIds = useMemo(() => {
    if (isAssistant) {
      return new Set<number>();
    }

    const ids = new Set<number>();
    for (const item of pendingRecipientSigningItems) {
      for (const field of item.fields) {
        ids.add(field.id);
      }
    }
    return ids;
  }, [isAssistant, pendingRecipientSigningItems]);

  const targetFullName = isAssistant ? (selectedAssistantRecipient?.name ?? '') : fullName;
  const targetEmail = isAssistant ? (selectedAssistantRecipient?.email ?? '') : email;

  const getChoiceOptions = useCallback((field: Field): ChoiceOptionItem[] | null => {
    if (field.type !== FieldType.CHECKBOX && field.type !== FieldType.RADIO) {
      return null;
    }

    const parsed = ZFullFieldSchema.safeParse(field);
    if (!parsed.success) {
      return null;
    }

    if (parsed.data.type === FieldType.CHECKBOX) {
      const values = parsed.data.fieldMeta?.values ?? [{ id: 1, value: 'Option 1', checked: false }];
      let checkedIndices: number[] = [];
      try {
        checkedIndices = parsed.data.customText ? parseCheckboxCustomText(parsed.data.customText) : [];
      } catch {
        checkedIndices = [];
      }

      return values.map((item, idx) => ({
        index: idx,
        label: item.value?.trim() || `Option ${idx + 1}`,
        selected: checkedIndices.includes(idx),
      }));
    }

    if (parsed.data.type === FieldType.RADIO) {
      const values = parsed.data.fieldMeta?.values ?? [{ id: 1, value: 'Option 1', checked: false }];
      const selectedIdx = parsed.data.inserted && parsed.data.customText !== '' ? Number(parsed.data.customText) : -1;

      return values.map((item, idx) => ({
        index: idx,
        label: item.value?.trim() || `Option ${idx + 1}`,
        selected: idx === selectedIdx,
      }));
    }

    return null;
  }, []);

  const handleToggleChoiceOption = useCallback(
    async (field: Field, optionIndex: number) => {
      setValidationError(null);
      const parsed = ZFullFieldSchema.safeParse(field);

      if (!parsed.success || parsed.data.fieldMeta?.readOnly) {
        return;
      }

      try {
        if (parsed.data.type === FieldType.CHECKBOX) {
          const payload = handleCheckboxFieldClick({
            field: parsed.data,
            clickedCheckboxIndex: optionIndex,
          });
          await signField(parsed.data.id, payload);
          const optLabel = parsed.data.fieldMeta?.values?.[optionIndex]?.value?.trim() || `Option ${optionIndex + 1}`;
          const isNowChecked = payload.value.includes(optionIndex);
          announcePolite(
            isNowChecked
              ? t`Checked ${optLabel} on page ${parsed.data.page}.`
              : t`Unchecked ${optLabel} on page ${parsed.data.page}.`,
          );
          return;
        }

        if (parsed.data.type === FieldType.RADIO) {
          const hasSelectedValue = parsed.data.inserted && parsed.data.customText !== '';
          const isAlreadySelected = hasSelectedValue && optionIndex === Number(parsed.data.customText);
          const nextValue = isAlreadySelected ? null : optionIndex;
          await signField(parsed.data.id, {
            type: FieldType.RADIO,
            value: nextValue,
          });
          const optLabel = parsed.data.fieldMeta?.values?.[optionIndex]?.value?.trim() || `Option ${optionIndex + 1}`;
          announcePolite(
            nextValue === null
              ? t`Cleared ${optLabel} on page ${parsed.data.page}.`
              : t`Selected ${optLabel} on page ${parsed.data.page}.`,
          );
        }
      } catch (err) {
        setValidationError(err instanceof Error ? err.message : t`Unable to update this field. Please try again.`);
      }
    },
    [announcePolite, signField, t],
  );

  const handleActivateField = async (field: Field) => {
    setValidationError(null);

    scrollToSigningField({
      field,
      currentEnvelopeItemId: currentEnvelopeItem?.id,
      setCurrentEnvelopeItem,
    });

    announcePolite(t`Navigated to ${formatFieldTypeName(field.type)} field on page ${field.page}.`);

    const parsed = ZFullFieldSchema.safeParse(field);

    if (!parsed.success) {
      return;
    }

    const parsedField = parsed.data;

    if (parsedField.fieldMeta?.readOnly || extractFormulaConfigFromMeta(parsedField.fieldMeta) !== null) {
      announcePolite(t`${formatFieldTypeName(parsedField.type)} field on page ${parsedField.page} is read-only.`);
      return;
    }

    try {
      const signValue = await match(parsedField)
        .with({ type: FieldType.SIGNATURE }, async (f) =>
          handleSignatureFieldClick({
            field: f,
            fullName: targetFullName,
            signature,
            typedSignatureEnabled: envelope.documentMeta.typedSignatureEnabled,
            uploadSignatureEnabled: envelope.documentMeta.uploadSignatureEnabled,
            drawSignatureEnabled: envelope.documentMeta.drawSignatureEnabled,
          }),
        )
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
          const values = f.fieldMeta?.values ?? [{ id: 1, value: 'Option 1', checked: false }];
          let currentChecked: number[] = [];
          try {
            currentChecked = f.customText ? parseCheckboxCustomText(f.customText) : [];
          } catch {
            currentChecked = [];
          }

          if (values.length <= 1) {
            return handleCheckboxFieldClick({
              field: f,
              clickedCheckboxIndex: 0,
            });
          }

          const nextUncheckedIndex = values.findIndex((_item, idx) => !currentChecked.includes(idx));
          if (nextUncheckedIndex === -1) {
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
            if (!isAssistant && typeof signValue.value === 'string') {
              setSignature(signValue.value);
            }
            announcePolite(t`Signature field on page ${parsedField.page} updated.`);
          },
          actionTarget: parsedField.type,
        });
        return;
      }

      await signField(parsedField.id, signValue);
      announcePolite(t`${formatFieldTypeName(parsedField.type)} field on page ${parsedField.page} updated.`);
    } catch (err) {
      setValidationError(err instanceof Error ? err.message : t`Unable to update this field. Please try again.`);
    }
  };

  return (
    <AccessibleFieldSummaryShell
      fields={activeFields}
      envelopeItems={envelope.envelopeItems}
      incompleteFieldIds={incompleteFieldIds}
      remainingRequiredCount={activeRemainingRequiredCount}
      liveAnnouncement={liveAnnouncement}
      validationError={validationError}
      onActivateField={handleActivateField}
      getChoiceOptions={getChoiceOptions}
      onToggleChoiceOption={handleToggleChoiceOption}
    />
  );
};

const findFocusableV1FieldElement = (fieldId: number): HTMLElement | null => {
  const direct = document.querySelector<HTMLElement>(`[data-accessible-field-id="${fieldId}"]`);
  if (direct) {
    return direct;
  }

  const root = document.getElementById(`field-${fieldId}`);
  if (!root) {
    return null;
  }

  return root.querySelector<HTMLElement>(
    '[role="checkbox"], [role="radio"], [role="combobox"], input:not([disabled]), button:not([disabled])',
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
  const announcementTickRef = useRef(0);
  const pollIntervalRef = useRef<number | null>(null);

  const clearPendingPoll = useCallback(() => {
    if (pollIntervalRef.current !== null) {
      window.clearInterval(pollIntervalRef.current);
      pollIntervalRef.current = null;
    }
  }, []);

  useEffect(() => {
    return () => {
      clearPendingPoll();
    };
  }, [clearPendingPoll]);

  const announcePolite = useCallback((message: string) => {
    announcementTickRef.current += 1;
    setLiveAnnouncement(announcementTickRef.current % 2 === 0 ? `${message}\u00A0` : message);
  }, []);

  const handleActivateField = (field: Field, closeDrawer: () => void) => {
    clearPendingPoll();
    setValidationError(null);

    if (isFieldMetaReadOnly(field.fieldMeta) || extractFormulaConfigFromMeta(field.fieldMeta) !== null) {
      announcePolite(t`${formatFieldTypeName(field.type)} field on page ${field.page} is read-only.`);
      return;
    }

    const focusTarget = (element: HTMLElement) => {
      closeDrawer();
      element.scrollIntoView({
        behavior: 'smooth',
        block: 'center',
      });
      element.focus();
      announcePolite(t`Focused ${formatFieldTypeName(field.type)} field on page ${field.page}.`);
    };

    const existing = findFocusableV1FieldElement(field.id);
    if (existing) {
      focusTarget(existing);
      return;
    }

    // Trigger PDF viewer virtualization to scroll the target page into the DOM before focusing.
    const pdfContent = document.querySelector<HTMLElement>(PDF_VIEWER_CONTENT_SELECTOR);
    if (pdfContent) {
      pdfContent.setAttribute('data-scroll-to-page', String(field.page));

      let attempts = 0;
      pollIntervalRef.current = window.setInterval(() => {
        attempts += 1;
        const mounted = findFocusableV1FieldElement(field.id);
        if (mounted) {
          clearPendingPoll();
          focusTarget(mounted);
        } else if (attempts >= 15) {
          clearPendingPoll();
          setValidationError(t`Field on page ${field.page} is still loading.`);
        }
      }, 100);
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
