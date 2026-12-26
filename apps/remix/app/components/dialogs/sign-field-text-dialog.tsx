import type { TTextFieldMeta } from '@documenso/lib/types/field-meta';
import {
  computeLineItemTableTotals,
  type LineItemSignerSelection,
  type LineItemTableConfig,
  parseAndRecomputeLineItemTableValue,
} from '@documenso/lib/universal/line-item-table';
import {
  formatCurrencyMinorDisplay,
  type TypedFieldFormat,
  validateTypedFieldValue,
} from '@documenso/lib/universal/typed-fields';
import { cn } from '@documenso/ui/lib/utils';
import { Button } from '@documenso/ui/primitives/button';
import { Checkbox } from '@documenso/ui/primitives/checkbox';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@documenso/ui/primitives/dialog';
import { Form, FormControl, FormField, FormItem, FormMessage } from '@documenso/ui/primitives/form/form';
import { Input } from '@documenso/ui/primitives/input';
import { Textarea } from '@documenso/ui/primitives/textarea';
import { zodResolver } from '@hookform/resolvers/zod';
import { msg, plural } from '@lingui/core/macro';
import { Plural, Trans, useLingui } from '@lingui/react/macro';
import { useMemo, useState } from 'react';
import { createCallable } from 'react-call';
import { useForm } from 'react-hook-form';
import { z } from 'zod';

const createSignFieldTextFormSchema = ({
  isInserted,
  characterLimit,
  typedFormat,
  invalidFormatMessage,
}: {
  isInserted: boolean;
  characterLimit?: number;
  typedFormat?: TypedFieldFormat;
  invalidFormatMessage: string;
}) =>
  z.object({
    text: z.string().superRefine((text, ctx) => {
      // Inserted text can be cleared, which removes it from the field.
      if (!isInserted && text.trim().length === 0) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: msg`Text is required`.id,
        });

        return;
      }

      let effectiveLength = text.length;

      if (typedFormat && text.trim().length > 0) {
        const typedResult = validateTypedFieldValue(text, typedFormat);

        if (!typedResult.valid) {
          ctx.addIssue({
            code: z.ZodIssueCode.custom,
            message: invalidFormatMessage,
          });
          return;
        }

        effectiveLength = typedResult.normalizedValue.length;
      }

      if (characterLimit !== undefined && effectiveLength > characterLimit) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          message: plural(effectiveLength - characterLimit, {
            one: '# character over the limit',
            other: '# characters over the limit',
          }),
        });
      }
    }),
  });

type TSignFieldTextFormSchema = z.infer<ReturnType<typeof createSignFieldTextFormSchema>>;

export type SignFieldTextDialogProps = {
  fieldMeta?: TTextFieldMeta;
  /**
   * The text currently inserted into the field.
   *
   * When provided, the dialog is prefilled with this text and the user can remove it
   * by either clearing the text or clicking the remove button.
   */
  insertedText?: string;
};

export type SignFieldTextDialogResult = { action: 'save'; text: string } | { action: 'remove' };

const LineItemTableDialogBody = ({
  tableConfig,
  insertedText,
  label,
  onSave,
  onCancel,
}: {
  tableConfig: LineItemTableConfig;
  insertedText?: string;
  label?: string;
  onSave: (serializedSelections: string) => void;
  onCancel: () => void;
}) => {
  const initialComputed = useMemo(() => {
    try {
      return parseAndRecomputeLineItemTableValue(tableConfig, insertedText ?? '', {
        allowExistingComputed: true,
      });
    } catch {
      return computeLineItemTableTotals(tableConfig, []);
    }
  }, [tableConfig, insertedText]);

  const [rowsState, setRowsState] = useState<
    Record<string, { selected: boolean; quantity: number; quantityInput: string }>
  >(() => {
    const map: Record<string, { selected: boolean; quantity: number; quantityInput: string }> = {};

    for (const item of initialComputed.items) {
      const def = tableConfig.rows.find((row) => row.itemKey === item.itemKey);
      const qty = item.selected ? item.quantity : (def?.defaultQty ?? 1);
      map[item.itemKey] = {
        selected: item.selected,
        quantity: qty,
        quantityInput: String(qty),
      };
    }

    return map;
  });

  const clampQuantity = (raw: string, row: LineItemTableConfig['rows'][number]): number => {
    const parsed = Number.parseInt(raw, 10);

    if (Number.isNaN(parsed)) {
      return row.defaultQty;
    }

    return Math.min(row.maxQty, Math.max(row.minQty, parsed));
  };

  const selections: LineItemSignerSelection[] = useMemo(() => {
    return tableConfig.rows.map((row) => {
      const state = rowsState[row.itemKey] ?? {
        selected: row.selectedDefault,
        quantity: row.defaultQty,
        quantityInput: String(row.defaultQty),
      };

      return {
        itemKey: row.itemKey,
        ...(row.selectable ? { selected: state.selected } : {}),
        ...(row.quantityEditable && state.selected ? { quantity: state.quantity } : {}),
      };
    });
  }, [tableConfig.rows, rowsState]);

  const liveTotals = useMemo(() => {
    try {
      return computeLineItemTableTotals(tableConfig, selections);
    } catch {
      return initialComputed;
    }
  }, [tableConfig, selections, initialComputed]);

  const handleSave = () => {
    const normalizedSelections: LineItemSignerSelection[] = tableConfig.rows.map((row) => {
      const state = rowsState[row.itemKey] ?? {
        selected: row.selectedDefault,
        quantity: row.defaultQty,
        quantityInput: String(row.defaultQty),
      };
      const normalizedQty = row.quantityEditable ? clampQuantity(state.quantityInput, row) : row.defaultQty;

      return {
        itemKey: row.itemKey,
        ...(row.selectable ? { selected: state.selected } : {}),
        ...(row.quantityEditable && state.selected ? { quantity: normalizedQty } : {}),
      };
    });

    onSave(JSON.stringify({ selections: normalizedSelections }));
  };

  return (
    <Dialog open={true} onOpenChange={(value) => (!value ? onCancel() : null)}>
      <DialogContent className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{label || <Trans>Select Line Items</Trans>}</DialogTitle>
          <DialogDescription>
            <Trans>Select optional items and adjust quantities within allowed limits.</Trans>
          </DialogDescription>
        </DialogHeader>

        <div className="space-y-3">
          {tableConfig.rows.map((row) => {
            const state = rowsState[row.itemKey] ?? {
              selected: row.selectedDefault,
              quantity: row.defaultQty,
              quantityInput: String(row.defaultQty),
            };
            const computedRow = liveTotals.items.find((item) => item.itemKey === row.itemKey);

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
                      setRowsState((prev) => {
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

                <div className="flex items-center gap-3">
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

                        setRowsState((prev) => {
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
                      onBlur={() => {
                        setRowsState((prev) => {
                          const current = prev[row.itemKey] ?? {
                            selected: row.selectedDefault,
                            quantity: row.defaultQty,
                            quantityInput: String(row.defaultQty),
                          };
                          const clamped = clampQuantity(current.quantityInput, row);

                          return {
                            ...prev,
                            [row.itemKey]: {
                              ...current,
                              quantity: clamped,
                              quantityInput: String(clamped),
                            },
                          };
                        });
                      }}
                    />
                  ) : (
                    <span className="text-muted-foreground text-xs">x{state.selected ? state.quantity : 0}</span>
                  )}

                  <span className="min-w-24 text-right font-medium text-sm">
                    {formatCurrencyMinorDisplay(computedRow?.lineTotalMinor ?? 0, row.currency)}
                  </span>
                </div>
              </div>
            );
          })}

          <div className="space-y-1 rounded-md bg-muted/40 p-3 text-sm">
            <div className="flex justify-between">
              <span className="text-muted-foreground">
                <Trans>Subtotal</Trans>
              </span>
              <span>{formatCurrencyMinorDisplay(liveTotals.subtotalMinor, liveTotals.currency)}</span>
            </div>
            {liveTotals.taxTotalMinor > 0 && (
              <div className="flex justify-between">
                <span className="text-muted-foreground">
                  <Trans>Tax</Trans>
                </span>
                <span>{formatCurrencyMinorDisplay(liveTotals.taxTotalMinor, liveTotals.currency)}</span>
              </div>
            )}
            <div className="flex justify-between font-semibold">
              <span>
                <Trans>Total</Trans>
              </span>
              <span>{formatCurrencyMinorDisplay(liveTotals.grandTotalMinor, liveTotals.currency)}</span>
            </div>
          </div>
        </div>

        <DialogFooter>
          <Button type="button" variant="secondary" onClick={onCancel}>
            <Trans>Cancel</Trans>
          </Button>
          <Button type="button" onClick={handleSave}>
            <Trans>Save</Trans>
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export const SignFieldTextDialog = createCallable<SignFieldTextDialogProps, SignFieldTextDialogResult | null>(
  ({ call, fieldMeta, insertedText }) => {
    const { t } = useLingui();

    const isInserted = insertedText !== undefined;

    // A limit of 0 means the field has no limit.
    const characterLimit = fieldMeta?.characterLimit || undefined;

    const invalidFormatMessage = t`Please enter a valid formatted value`;

    const form = useForm<TSignFieldTextFormSchema>({
      resolver: zodResolver(
        createSignFieldTextFormSchema({
          isInserted,
          characterLimit,
          typedFormat: fieldMeta?.typedFormat,
          invalidFormatMessage,
        }),
      ),
      defaultValues: {
        text: insertedText ?? '',
      },
    });

    if (fieldMeta?.lineItemTable) {
      return (
        <LineItemTableDialogBody
          tableConfig={fieldMeta.lineItemTable}
          insertedText={insertedText}
          label={fieldMeta.label}
          onSave={(serializedSelections) => call.end({ action: 'save', text: serializedSelections })}
          onCancel={() => call.end(null)}
        />
      );
    }

    const onFormSubmit = ({ text }: TSignFieldTextFormSchema) => {
      if (isInserted && text.trim().length === 0) {
        call.end({ action: 'remove' });
        return;
      }

      call.end({ action: 'save', text });
    };

    return (
      <Dialog open={true} onOpenChange={(value) => (!value ? call.end(null) : null)}>
        <DialogContent
          onOpenAutoFocus={(event) => {
            // Radix only selects prefilled <input>s on open, not textareas.
            event.preventDefault();
            form.setFocus('text', { shouldSelect: true });
          }}
        >
          <DialogHeader>
            <DialogTitle>{fieldMeta?.label || <Trans>Enter Text</Trans>}</DialogTitle>

            <DialogDescription className="mt-4">
              <Trans>Please enter a value</Trans>
            </DialogDescription>
          </DialogHeader>

          <Form {...form}>
            <form onSubmit={form.handleSubmit(onFormSubmit)}>
              <fieldset className="flex h-full flex-col space-y-4" disabled={form.formState.isSubmitting}>
                <FormField
                  control={form.control}
                  name="text"
                  render={({ field, fieldState }) => {
                    const isCounterVisible = characterLimit !== undefined && !fieldState.error;

                    return (
                      <FormItem>
                        {/* The dialog doesn't scroll, so the max height leaves 20rem for its title and buttons. */}
                        <FormControl>
                          <Textarea
                            id="custom-text"
                            placeholder={fieldMeta?.placeholder ?? t`Enter your text here`}
                            className={cn(
                              'h-auto max-h-[calc(100dvh-20rem)] min-h-20 w-full rounded-md [field-sizing:content]',
                              {
                                'border-2 border-red-300 text-left ring-2 ring-red-200 ring-offset-2 ring-offset-red-200 focus-visible:border-red-400 focus-visible:ring-4 focus-visible:ring-red-200 focus-visible:ring-offset-2 focus-visible:ring-offset-red-200':
                                  fieldState.error,
                              },
                            )}
                            {...field}
                          />
                        </FormControl>

                        {(fieldState.error !== undefined || isCounterVisible || isInserted) && (
                          <div className="flex items-center gap-x-4 text-sm">
                            <FormMessage className="text-sm" />

                            {isCounterVisible &&
                              (field.value.length <= characterLimit ? (
                                <span className="text-muted-foreground">
                                  <Plural
                                    value={characterLimit - field.value.length}
                                    one="# character remaining"
                                    other="# characters remaining"
                                  />
                                </span>
                              ) : (
                                <span className="text-destructive">
                                  <Plural
                                    value={field.value.length - characterLimit}
                                    one="# character over the limit"
                                    other="# characters over the limit"
                                  />
                                </span>
                              ))}

                            {isInserted && (
                              <Button
                                type="button"
                                variant="link"
                                className="ml-auto h-auto p-0 text-destructive"
                                onClick={() => call.end({ action: 'remove' })}
                              >
                                <Trans>Remove</Trans>
                              </Button>
                            )}
                          </div>
                        )}
                      </FormItem>
                    );
                  }}
                />

                <DialogFooter>
                  <Button type="button" variant="secondary" onClick={() => call.end(null)}>
                    <Trans>Cancel</Trans>
                  </Button>

                  <Button type="submit">{isInserted ? <Trans>Save</Trans> : <Trans>Enter</Trans>}</Button>
                </DialogFooter>
              </fieldset>
            </form>
          </Form>
        </DialogContent>
      </Dialog>
    );
  },
);
