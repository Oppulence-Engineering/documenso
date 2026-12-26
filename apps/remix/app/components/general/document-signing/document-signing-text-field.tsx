import { validateTextField } from '@documenso/lib/advanced-fields-validation/validate-text';
import { useAnalytics } from '@documenso/lib/client-only/hooks/use-analytics';
import { DO_NOT_INVALIDATE_QUERY_ON_MUTATION } from '@documenso/lib/constants/trpc';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import type { TRecipientActionAuth } from '@documenso/lib/types/document-auth';
import { ZTextFieldMeta } from '@documenso/lib/types/field-meta';
import {
  computeLineItemTableTotals,
  formatLineItemTableSummaryText,
  type LineItemSignerSelection,
  parseAndRecomputeLineItemTableValue,
} from '@documenso/lib/universal/line-item-table';
import { formatCurrencyMinorDisplay } from '@documenso/lib/universal/typed-fields';
import type { FieldWithSignatureAndFieldMeta } from '@documenso/prisma/types/field-with-signature-and-fieldmeta';
import { trpc } from '@documenso/trpc/react';
import type {
  TRemovedSignedFieldWithTokenMutationSchema,
  TSignFieldWithTokenMutationSchema,
} from '@documenso/trpc/server/field-router/schema';
import { cn } from '@documenso/ui/lib/utils';
import { Button } from '@documenso/ui/primitives/button';
import { Checkbox } from '@documenso/ui/primitives/checkbox';
import { Dialog, DialogContent, DialogFooter, DialogTitle } from '@documenso/ui/primitives/dialog';
import { Input } from '@documenso/ui/primitives/input';
import { Textarea } from '@documenso/ui/primitives/textarea';
import { useToast } from '@documenso/ui/primitives/use-toast';
import { msg } from '@lingui/core/macro';
import { useLingui } from '@lingui/react';
import { Plural, Trans } from '@lingui/react/macro';
import { useEffect, useState } from 'react';
import { useRevalidator } from 'react-router';

import { useRequiredDocumentSigningAuthContext } from './document-signing-auth-provider';
import { DocumentSigningFieldContainer } from './document-signing-field-container';
import {
  DocumentSigningFieldsInserted,
  DocumentSigningFieldsLoader,
  DocumentSigningFieldsUninserted,
} from './document-signing-fields';
import { useDocumentSigningRecipientContext } from './document-signing-recipient-provider';

export type DocumentSigningTextFieldProps = {
  field: FieldWithSignatureAndFieldMeta;
  onSignField?: (value: TSignFieldWithTokenMutationSchema) => Promise<void> | void;
  onUnsignField?: (value: TRemovedSignedFieldWithTokenMutationSchema) => Promise<void> | void;
};

type ValidationErrors = {
  required: string[];
  characterLimit: string[];
  typedFormat: string[];
};

export type TextFieldProps = {
  field: FieldWithSignatureAndFieldMeta;
  onSignField?: (value: TSignFieldWithTokenMutationSchema) => Promise<void> | void;
  onUnsignField?: (value: TRemovedSignedFieldWithTokenMutationSchema) => Promise<void> | void;
};

export const DocumentSigningTextField = ({ field, onSignField, onUnsignField }: DocumentSigningTextFieldProps) => {
  const { _ } = useLingui();
  const { toast } = useToast();
  const { revalidate } = useRevalidator();
  const analytics = useAnalytics();

  const { recipient, isAssistantMode } = useDocumentSigningRecipientContext();

  const initialErrors: ValidationErrors = {
    required: [],
    characterLimit: [],
    typedFormat: [],
  };
  const [errors, setErrors] = useState(initialErrors);
  const userInputHasErrors = Object.values(errors).some((error) => error.length > 0);

  const splitValidationErrors = (validationErrors: string[]): ValidationErrors => {
    const required = validationErrors.filter((error) => error.includes('required'));
    const characterLimit = validationErrors.filter((error) => error.includes('character limit'));
    const typedFormat = validationErrors.filter(
      (error) => !error.includes('required') && !error.includes('character limit'),
    );

    return {
      required,
      characterLimit,
      typedFormat,
    };
  };

  const { executeActionAuthProcedure } = useRequiredDocumentSigningAuthContext();

  const { mutateAsync: signFieldWithToken, isPending: isSignFieldWithTokenLoading } =
    trpc.field.signFieldWithToken.useMutation(DO_NOT_INVALIDATE_QUERY_ON_MUTATION);

  const { mutateAsync: removeSignedFieldWithToken, isPending: isRemoveSignedFieldWithTokenLoading } =
    trpc.field.removeSignedFieldWithToken.useMutation(DO_NOT_INVALIDATE_QUERY_ON_MUTATION);

  const safeFieldMeta = ZTextFieldMeta.safeParse(field.fieldMeta);
  const parsedFieldMeta = safeFieldMeta.success ? safeFieldMeta.data : null;
  const isFormulaField = Boolean(parsedFieldMeta?.formula);
  const lineItemTableConfig = parsedFieldMeta?.lineItemTable ?? null;

  const isLoading = isSignFieldWithTokenLoading || isRemoveSignedFieldWithTokenLoading;
  const shouldAutoSignField =
    !isFormulaField &&
    !lineItemTableConfig &&
    ((!field.inserted && parsedFieldMeta?.text) ||
      (!field.inserted && parsedFieldMeta?.text && parsedFieldMeta?.readOnly));

  const [showCustomTextModal, setShowCustomTextModal] = useState(false);
  const [localText, setLocalCustomText] = useState(parsedFieldMeta?.text ?? '');
  const [tableRowsState, setTableRowsState] = useState<
    Record<string, { selected: boolean; quantity: number; quantityInput: string }>
  >({});

  useEffect(() => {
    if (!showCustomTextModal) {
      setLocalCustomText(parsedFieldMeta?.text ?? '');
      setErrors(initialErrors);
    } else if (lineItemTableConfig) {
      let computed = computeLineItemTableTotals(lineItemTableConfig, []);

      if (field.inserted && field.customText) {
        try {
          computed = parseAndRecomputeLineItemTableValue(lineItemTableConfig, field.customText, {
            allowExistingComputed: true,
          });
        } catch {
          computed = computeLineItemTableTotals(lineItemTableConfig, []);
        }
      }

      const initialRows: Record<string, { selected: boolean; quantity: number; quantityInput: string }> = {};

      for (const item of computed.items) {
        const def = lineItemTableConfig.rows.find((row) => row.itemKey === item.itemKey);
        const qty = item.selected ? item.quantity : (def?.defaultQty ?? 1);
        initialRows[item.itemKey] = {
          selected: item.selected,
          quantity: qty,
          quantityInput: String(qty),
        };
      }

      setTableRowsState(initialRows);
    }
  }, [showCustomTextModal]);

  const handleTextChange = (e: React.ChangeEvent<HTMLTextAreaElement>) => {
    const text = e.target.value;
    setLocalCustomText(text);

    if (parsedFieldMeta) {
      const validationErrors = validateTextField(text, parsedFieldMeta, true);
      setErrors(splitValidationErrors(validationErrors));
    }
  };

  /**
   * When the user clicks the sign button in the dialog where they enter the text field.
   */
  const onDialogSignClick = () => {
    if (lineItemTableConfig) {
      const selections: LineItemSignerSelection[] = lineItemTableConfig.rows.map((row) => {
        const state = tableRowsState[row.itemKey] ?? {
          selected: row.selectedDefault,
          quantity: row.defaultQty,
          quantityInput: String(row.defaultQty),
        };
        const parsed = Number.parseInt(state.quantityInput, 10);
        const clampedQty = Number.isNaN(parsed) ? row.defaultQty : Math.min(row.maxQty, Math.max(row.minQty, parsed));

        return {
          itemKey: row.itemKey,
          ...(row.selectable ? { selected: state.selected } : {}),
          ...(row.quantityEditable && state.selected ? { quantity: clampedQty } : {}),
        };
      });

      const serialized = JSON.stringify({ selections });
      setLocalCustomText(serialized);
      setShowCustomTextModal(false);

      void executeActionAuthProcedure({
        onReauthFormSubmit: async (authOptions) => await onSign(authOptions, serialized),
        actionTarget: field.type,
      });

      return;
    }

    if (parsedFieldMeta) {
      const validationErrors = validateTextField(localText, parsedFieldMeta, true);

      if (validationErrors.length > 0) {
        setErrors(splitValidationErrors(validationErrors));
        return;
      }
    }

    setShowCustomTextModal(false);

    void executeActionAuthProcedure({
      onReauthFormSubmit: async (authOptions) => await onSign(authOptions),
      actionTarget: field.type,
    });
  };

  const onPreSign = () => {
    if (isFormulaField) {
      return false;
    }

    setShowCustomTextModal(true);

    if (!lineItemTableConfig && localText && parsedFieldMeta) {
      const validationErrors = validateTextField(localText, parsedFieldMeta, true);
      setErrors(splitValidationErrors(validationErrors));
    }

    return false;
  };

  const onSign = async (authOptions?: TRecipientActionAuth, overrideValue?: string) => {
    try {
      const valueToSubmit = overrideValue ?? localText;

      if (!valueToSubmit || (!overrideValue && userInputHasErrors)) {
        return;
      }

      const payload: TSignFieldWithTokenMutationSchema = {
        token: recipient.token,
        fieldId: field.id,
        value: valueToSubmit,
        isBase64: true,
        authOptions,
      };

      if (onSignField) {
        await onSignField(payload);
        return;
      }

      await signFieldWithToken(payload);

      setLocalCustomText('');

      await revalidate();
    } catch (err) {
      const error = AppError.parseError(err);

      if (error.code === AppErrorCode.UNAUTHORIZED) {
        throw error;
      }

      console.error(err);

      analytics.captureException(err, {
        source: 'signing',
        location: 'sign_field',
        fieldType: field.type,
        recipientId: field.recipientId,
      });

      toast({
        title: _(msg`Error`),
        description: isAssistantMode
          ? _(msg`An error occurred while signing as assistant.`)
          : _(msg`An error occurred while signing the document.`),
        variant: 'destructive',
      });
    }
  };

  const onRemove = async () => {
    if (isFormulaField) {
      return;
    }

    try {
      const payload: TRemovedSignedFieldWithTokenMutationSchema = {
        token: recipient.token,
        fieldId: field.id,
      };

      if (onUnsignField) {
        await onUnsignField(payload);
        return;
      }

      await removeSignedFieldWithToken(payload);

      setLocalCustomText(parsedFieldMeta?.text ?? '');

      await revalidate();
    } catch (err) {
      console.error(err);

      analytics.captureException(err, {
        source: 'signing',
        location: 'remove_field',
        fieldType: field.type,
        recipientId: field.recipientId,
      });

      toast({
        title: _(msg`Error`),
        description: _(msg`An error occurred while removing the field.`),
        variant: 'destructive',
      });
    }
  };

  useEffect(() => {
    if (shouldAutoSignField) {
      void executeActionAuthProcedure({
        onReauthFormSubmit: async (authOptions) => await onSign(authOptions),
        actionTarget: field.type,
      });
    }
  }, []);

  const parsedField = field.fieldMeta ? ZTextFieldMeta.parse(field.fieldMeta) : undefined;

  const labelDisplay = parsedField?.label;
  const textDisplay = parsedField?.text;

  const fieldDisplayName = labelDisplay ? labelDisplay : textDisplay;
  const charactersRemaining = (parsedFieldMeta?.characterLimit ?? 0) - (localText.length ?? 0);

  let insertedDisplayText = field.customText;

  if (field.inserted && lineItemTableConfig) {
    try {
      insertedDisplayText = formatLineItemTableSummaryText(
        parseAndRecomputeLineItemTableValue(lineItemTableConfig, field.customText, {
          allowExistingComputed: true,
        }),
        {
          noItemsSelected: _(msg`No items selected`),
          subtotal: _(msg`Subtotal`),
          tax: _(msg`Tax`),
          total: _(msg`Total`),
        },
      );
    } catch {
      insertedDisplayText = field.customText;
    }
  }

  return (
    <DocumentSigningFieldContainer field={field} onPreSign={onPreSign} onSign={onSign} onRemove={onRemove} type="Text">
      {isLoading && <DocumentSigningFieldsLoader />}

      {!field.inserted && (
        <DocumentSigningFieldsUninserted>{fieldDisplayName || <Trans>Text</Trans>}</DocumentSigningFieldsUninserted>
      )}

      {field.inserted && (
        <DocumentSigningFieldsInserted textAlign={parsedFieldMeta?.textAlign}>
          {insertedDisplayText}
        </DocumentSigningFieldsInserted>
      )}

      <Dialog open={showCustomTextModal} onOpenChange={setShowCustomTextModal}>
        <DialogContent>
          <DialogTitle>
            {parsedFieldMeta?.label ? (
              parsedFieldMeta.label
            ) : lineItemTableConfig ? (
              <Trans>Select Line Items</Trans>
            ) : (
              <Trans>Text</Trans>
            )}
          </DialogTitle>

          {lineItemTableConfig ? (
            <div className="space-y-3">
              {lineItemTableConfig.rows.map((row) => {
                const state = tableRowsState[row.itemKey] ?? {
                  selected: row.selectedDefault,
                  quantity: row.defaultQty,
                  quantityInput: String(row.defaultQty),
                };

                return (
                  <div
                    key={row.itemKey}
                    className="flex items-center justify-between gap-3 rounded-md border border-border p-3"
                  >
                    <div className="flex items-center gap-3">
                      <Checkbox
                        checked={state.selected}
                        disabled={!row.selectable}
                        onCheckedChange={(checked) => {
                          setTableRowsState((prev) => {
                            const current = prev[row.itemKey] ?? {
                              selected: row.selectedDefault,
                              quantity: row.defaultQty,
                              quantityInput: String(row.defaultQty),
                            };

                            return {
                              ...prev,
                              [row.itemKey]: {
                                ...current,
                                selected: checked === true,
                              },
                            };
                          });
                        }}
                      />
                      <div>
                        <p className="font-medium text-sm">{row.label}</p>
                        <p className="text-muted-foreground text-xs">
                          {formatCurrencyMinorDisplay(row.unitAmountMinor, row.currency)}
                        </p>
                      </div>
                    </div>

                    {row.quantityEditable ? (
                      <Input
                        type="number"
                        className="w-20"
                        min={row.minQty}
                        max={row.maxQty}
                        disabled={!state.selected}
                        value={state.quantityInput}
                        onChange={(event) => {
                          const rawInput = event.target.value;
                          const parsed = Number.parseInt(rawInput, 10);

                          setTableRowsState((prev) => {
                            const current = prev[row.itemKey] ?? {
                              selected: row.selectedDefault,
                              quantity: row.defaultQty,
                              quantityInput: String(row.defaultQty),
                            };
                            const nextQty =
                              !Number.isNaN(parsed) && parsed >= row.minQty && parsed <= row.maxQty
                                ? parsed
                                : current.quantity;

                            return {
                              ...prev,
                              [row.itemKey]: {
                                ...current,
                                quantity: nextQty,
                                quantityInput: rawInput,
                              },
                            };
                          });
                        }}
                      />
                    ) : (
                      <span className="text-muted-foreground text-xs">x{state.selected ? state.quantity : 0}</span>
                    )}
                  </div>
                );
              })}
            </div>
          ) : (
            <>
              <div>
                <Textarea
                  id="custom-text"
                  placeholder={parsedFieldMeta?.placeholder ?? _(msg`Enter your text here`)}
                  className={cn('mt-2 w-full rounded-md', {
                    'border-2 border-red-300 text-left ring-2 ring-red-200 ring-offset-2 ring-offset-red-200 focus-visible:border-red-400 focus-visible:ring-4 focus-visible:ring-red-200 focus-visible:ring-offset-2 focus-visible:ring-offset-red-200':
                      userInputHasErrors,
                    'text-center': parsedFieldMeta?.textAlign === 'center',
                    'text-right': parsedFieldMeta?.textAlign === 'right',
                  })}
                  value={localText}
                  onChange={handleTextChange}
                />
              </div>

              {parsedFieldMeta?.characterLimit !== undefined &&
                parsedFieldMeta?.characterLimit > 0 &&
                !userInputHasErrors && (
                  <div className="text-muted-foreground text-sm">
                    <Plural
                      value={charactersRemaining}
                      one="1 character remaining"
                      other={`${charactersRemaining} characters remaining`}
                    />
                  </div>
                )}

              {userInputHasErrors && (
                <div className="text-sm">
                  {errors.required.map((error, index) => (
                    <p key={index} className="text-red-500">
                      {error}
                    </p>
                  ))}
                  {errors.characterLimit.map((error, index) => (
                    <p key={index} className="text-red-500">
                      {error}{' '}
                      {charactersRemaining < 0 && (
                        <Plural
                          value={Math.abs(charactersRemaining)}
                          one="(1 character over)"
                          other="(# characters over)"
                        />
                      )}
                    </p>
                  ))}
                  {errors.typedFormat.map((_error, index) => (
                    <p key={index} className="text-red-500">
                      {_(msg`Please enter a valid formatted value`)}
                    </p>
                  ))}
                </div>
              )}
            </>
          )}

          <DialogFooter>
            <div className="mt-4 flex w-full flex-1 flex-nowrap gap-4">
              <Button
                type="button"
                variant="secondary"
                className="flex-1"
                onClick={() => {
                  setShowCustomTextModal(false);
                  setLocalCustomText('');
                }}
              >
                <Trans>Cancel</Trans>
              </Button>

              <Button
                type="button"
                className="flex-1"
                disabled={!lineItemTableConfig && (!localText || userInputHasErrors)}
                onClick={() => onDialogSignClick()}
              >
                <Trans>Save</Trans>
              </Button>
            </div>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </DocumentSigningFieldContainer>
  );
};
