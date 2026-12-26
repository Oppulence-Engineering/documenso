import { useAnalytics } from '@documenso/lib/client-only/hooks/use-analytics';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { type TRecipientAccessAuth, ZDocumentAccessAuthSchema } from '@documenso/lib/types/document-auth';
import {
  FIELD_VALIDATION_FAILED_CODE,
  type FieldValidationErrorItem,
  parseFieldValidationUserMessage,
} from '@documenso/lib/utils/field-validation-errors';
import { zEmail } from '@documenso/lib/utils/zod';
import { Button } from '@documenso/ui/primitives/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@documenso/ui/primitives/dialog';
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from '@documenso/ui/primitives/form/form';
import { Input } from '@documenso/ui/primitives/input';
import { useToast } from '@documenso/ui/primitives/use-toast';
import { zodResolver } from '@hookform/resolvers/zod';
import { Trans, useLingui } from '@lingui/react/macro';
import type { Recipient } from '@prisma/client';
import { RecipientRole } from '@prisma/client';
import type { ReactNode } from 'react';
import { useMemo, useRef, useState } from 'react';
import { useForm } from 'react-hook-form';
import { match } from 'ts-pattern';
import { z } from 'zod';

import { useEmbedSigningContext } from '~/components/embed/embed-signing-context';
import { AccessAuth2FAForm } from '~/components/general/document-signing/access-auth-2fa-form';
import { DocumentSigningDisclosure } from '~/components/general/document-signing/document-signing-disclosure';

import { getSigningCompletionErrorMessage } from '~/utils/toast-error-messages';

import { useRequiredDocumentSigningAuthContext } from './document-signing-auth-provider';

export type EsignConsentPayload = {
  accepted: true;
  consentedAtIso: string;
  disclosureVersion: string;
};

export type DocumentSigningCompleteDialogProps = {
  isSubmitting: boolean;
  documentTitle: string;
  /**
   * Whether the recipient has filled in everything needed to complete. Callers decide,
   * since V1 and V2 envelopes have different rules.
   */
  isComplete: boolean;
  remainingRequiredCount?: number;
  fieldsValidated: () => void | Promise<void>;
  onSignatureComplete: (
    nextSigner?: { name: string; email: string },
    accessAuthOptions?: TRecipientAccessAuth,
    directRecipient?: { name: string; email: string },
    esignConsent?: EsignConsentPayload,
  ) => void | Promise<void>;
  recipient: Pick<Recipient, 'name' | 'email' | 'role' | 'token'>;
  disabled?: boolean;
  allowDictateNextSigner?: boolean;
  defaultNextSigner?: {
    name: string;
    email: string;
  };
  recipientPayload?: {
    name: string;
    email: string;
  };
  buttonSize?: 'sm' | 'lg';
  position?: 'start' | 'end' | 'center';
  disableNameInput?: boolean;

  /** When provided, replaces the confirmation form (and 2FA step) as the dialog body. */
  children?: ReactNode;

  onOpenChange?: (open: boolean) => void;
};

const ZNextSignerFormSchema = z.object({
  name: z.string().min(1, 'Name is required'),
  email: zEmail('Invalid email address'),
  accessAuthOptions: ZDocumentAccessAuthSchema.optional(),
});

type TNextSignerFormSchema = z.infer<typeof ZNextSignerFormSchema>;

const ZDirectRecipientFormSchema = z.object({
  name: z.string(),
  email: zEmail('Invalid email address'),
});

type TDirectRecipientFormSchema = z.infer<typeof ZDirectRecipientFormSchema>;

export const DocumentSigningCompleteDialog = ({
  isSubmitting,
  documentTitle,
  isComplete,
  remainingRequiredCount,
  fieldsValidated,
  onSignatureComplete,
  recipient,
  disabled = false,
  allowDictateNextSigner = false,
  recipientPayload,
  defaultNextSigner,
  buttonSize = 'lg',
  position,
  disableNameInput = false,
  children,
  onOpenChange,
}: DocumentSigningCompleteDialogProps) => {
  const analytics = useAnalytics();
  const { t, i18n } = useLingui();
  const { toast } = useToast();

  const [showDialog, setShowDialog] = useState(false);

  const [showTwoFactorForm, setShowTwoFactorForm] = useState(false);
  const [twoFactorValidationError, setTwoFactorValidationError] = useState<string | null>(null);
  const [fieldValidationErrors, setFieldValidationErrors] = useState<FieldValidationErrorItem[]>([]);
  const fieldValidationAlertRef = useRef<HTMLDivElement | null>(null);
  const [hasEsignConsent, setHasEsignConsent] = useState(false);
  const [esignConsentedAtIso, setEsignConsentedAtIso] = useState<string | null>(null);
  const requiresEsignConsent = recipient.role === RecipientRole.SIGNER;

  const { derivedRecipientAccessAuth } = useRequiredDocumentSigningAuthContext();

  const { isNameLocked, isEmailLocked } = useEmbedSigningContext() || {};

  const canDictateNextSigner = allowDictateNextSigner && Boolean(defaultNextSigner);

  const form = useForm<TNextSignerFormSchema>({
    resolver: canDictateNextSigner ? zodResolver(ZNextSignerFormSchema) : undefined,
    defaultValues: {
      name: defaultNextSigner?.name ?? '',
      email: defaultNextSigner?.email ?? '',
    },
  });

  const recipientForm = useForm<TDirectRecipientFormSchema>({
    resolver: zodResolver(ZDirectRecipientFormSchema),
    values: {
      name: recipientPayload?.name ?? '',
      email: recipientPayload?.email ?? '',
    },
  });

  const completionRequires2FA = useMemo(
    () =>
      derivedRecipientAccessAuth.includes('TWO_FACTOR_AUTH') ||
      derivedRecipientAccessAuth.includes('EXTERNAL_TWO_FACTOR_AUTH'),
    [derivedRecipientAccessAuth],
  );

  const handleOpenChange = (open: boolean) => {
    if (form.formState.isSubmitting || !isComplete) {
      return;
    }

    if (open) {
      form.reset({
        name: defaultNextSigner?.name ?? '',
        email: defaultNextSigner?.email ?? '',
      });
      setHasEsignConsent(false);
      setEsignConsentedAtIso(null);
      setShowTwoFactorForm(false);
      setTwoFactorValidationError(null);
      setFieldValidationErrors([]);
    }

    setShowDialog(open);
    onOpenChange?.(open);
  };

  const onFormSubmit = async (data: TNextSignerFormSchema) => {
    if (requiresEsignConsent && !hasEsignConsent) {
      return;
    }

    setFieldValidationErrors([]);

    try {
      let recipientOverridePayload: { name: string; email: string } | undefined;

      if (recipientPayload && !recipientPayload.email) {
        const isFormValid = await recipientForm.trigger();

        if (!isFormValid) {
          return;
        }

        recipientOverridePayload = recipientForm.getValues();
      } else if (recipientPayload && recipientPayload.email && !recipient.email) {
        // Form is hidden because we have an email (e.g. from embed context),
        // but the DB recipient doesn't have one yet — send the override.
        recipientOverridePayload = recipientPayload;
      }

      // Pre-view OTP gate already established a verified HttpOnly access cookie before the signing
      // view loaded. Only open the inline 2FA fallback modal if the server reports expired/missing 2FA.
      const nextSigner =
        allowDictateNextSigner && data.name && data.email ? { name: data.name, email: data.email } : undefined;

      const esignConsent: EsignConsentPayload | undefined =
        requiresEsignConsent && hasEsignConsent
          ? {
              accepted: true,
              consentedAtIso: esignConsentedAtIso ?? new Date().toISOString(),
              disclosureVersion: 'esign-ueta-v1',
            }
          : undefined;

      await onSignatureComplete(nextSigner, data.accessAuthOptions, recipientOverridePayload, esignConsent);
    } catch (error) {
      const err = AppError.parseError(error);

      if (err.code === FIELD_VALIDATION_FAILED_CODE) {
        const parsedFieldErrors = parseFieldValidationUserMessage(err.userMessage);
        setFieldValidationErrors(parsedFieldErrors.length > 0 ? parsedFieldErrors : [{ message: err.message }]);
        requestAnimationFrame(() => {
          fieldValidationAlertRef.current?.focus();
        });
        return;
      }

      if (
        AppErrorCode.TWO_FACTOR_AUTH_FAILED === err.code ||
        (completionRequires2FA && AppErrorCode.UNAUTHORIZED === err.code)
      ) {
        // This was a 2FA validation failure or expired pre-view OTP session — show the 2FA dialog.
        form.setValue('accessAuthOptions', undefined);

        setTwoFactorValidationError(
          AppErrorCode.TWO_FACTOR_AUTH_FAILED === err.code ? 'Invalid verification code. Please try again.' : null,
        );
        setShowTwoFactorForm(true);

        return;
      }

      if (AppErrorCode.TOO_MANY_REQUESTS === err.code && data.accessAuthOptions) {
        form.setValue('accessAuthOptions', undefined);

        setTwoFactorValidationError(t`Too many verification attempts. Please wait 15 minutes and try again.`);
        setShowTwoFactorForm(true);

        return;
      }

      analytics.captureException(error, {
        source: 'signing',
        location: 'complete_document',
      });

      // This dialog owns the completion error toast for every signing surface
      // so the user gets a specific, actionable message. Callers should run
      // their own side effects (e.g. embeds posting document-error) and
      // rethrow rather than toasting themselves.
      const toastMessage = getSigningCompletionErrorMessage(err.code);

      toast({
        title: i18n._(toastMessage.title),
        description: i18n._(toastMessage.description),
        variant: 'destructive',
      });
    }
  };

  const onTwoFactorFormSubmit = (validatedAuthOptions: TRecipientAccessAuth) => {
    form.setValue('accessAuthOptions', validatedAuthOptions);

    setShowTwoFactorForm(false);
    setTwoFactorValidationError(null);

    // Now trigger the form submission with auth options
    void form.handleSubmit(onFormSubmit)();
  };

  return (
    <Dialog open={showDialog} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        <Button
          className="min-h-11 w-full min-w-11"
          type="button"
          size={buttonSize}
          aria-description={
            !isComplete && remainingRequiredCount && remainingRequiredCount > 0
              ? t`${remainingRequiredCount} required fields remaining`
              : undefined
          }
          onClick={fieldsValidated}
          loading={isSubmitting}
          disabled={disabled}
        >
          {match({ isComplete, role: recipient.role })
            .with({ isComplete: false }, () => <Trans>Next Field</Trans>)
            .with({ isComplete: true, role: RecipientRole.APPROVER }, () => <Trans>Approve</Trans>)
            .with({ isComplete: true, role: RecipientRole.VIEWER }, () => <Trans>Mark as viewed</Trans>)
            .with({ isComplete: true }, () => <Trans>Complete</Trans>)
            .exhaustive()}
        </Button>
      </DialogTrigger>

      <DialogContent position={position} className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            <Trans>Are you sure?</Trans>
          </DialogTitle>
          <DialogDescription>
            <div className="max-w-[50ch] text-muted-foreground">
              {match(recipient.role)
                .with(RecipientRole.VIEWER, () => (
                  <span className="inline-flex flex-wrap">
                    <Trans>You are about to complete viewing the following document</Trans>
                  </span>
                ))
                .with(RecipientRole.SIGNER, () => (
                  <span className="inline-flex flex-wrap">
                    <Trans>You are about to complete signing the following document</Trans>
                  </span>
                ))
                .with(RecipientRole.APPROVER, () => (
                  <span className="inline-flex flex-wrap">
                    <Trans>You are about to complete approving the following document</Trans>
                  </span>
                ))
                .with(RecipientRole.ASSISTANT, () => (
                  <span className="inline-flex flex-wrap">
                    <Trans>You are about to complete assisting the following document</Trans>
                  </span>
                ))
                .with(RecipientRole.CC, () => null)
                .exhaustive()}
            </div>
          </DialogDescription>
        </DialogHeader>

        <p className="min-w-0 rounded-lg border border-border bg-muted/50 p-4 text-center font-medium text-muted-foreground text-sm [overflow-wrap:anywhere]">
          {documentTitle}
        </p>

        {match({ hasChildren: Boolean(children), showTwoFactorForm })
          .with({ hasChildren: true }, () => children)
          .with({ showTwoFactorForm: true }, () => (
            <AccessAuth2FAForm
              token={recipient.token}
              error={twoFactorValidationError}
              onSubmit={onTwoFactorFormSubmit}
            />
          ))
          .otherwise(() => (
            <fieldset disabled={form.formState.isSubmitting} className="border-none p-0">
              {recipientPayload && !recipientPayload.email && (
                <Form {...recipientForm}>
                  <div className="mb-4 flex flex-col gap-4">
                    <div className="flex flex-col gap-4 md:flex-row">
                      <FormField
                        control={recipientForm.control}
                        name="name"
                        render={({ field }) => (
                          <FormItem className="flex-1">
                            <FormLabel>
                              <Trans>Your Name</Trans>
                            </FormLabel>
                            <FormControl>
                              <Input
                                {...field}
                                className="mt-2"
                                placeholder={t`Enter your name`}
                                disabled={isNameLocked || disableNameInput}
                              />
                            </FormControl>

                            <FormMessage />
                          </FormItem>
                        )}
                      />

                      <FormField
                        control={recipientForm.control}
                        name="email"
                        render={({ field }) => (
                          <FormItem className="flex-1">
                            <FormLabel>
                              <Trans>Your Email</Trans>
                            </FormLabel>
                            <FormControl>
                              <Input
                                {...field}
                                type="email"
                                className="mt-2"
                                placeholder={t`Enter your email`}
                                disabled={!!field.value && isEmailLocked}
                              />
                            </FormControl>
                            <FormMessage />
                          </FormItem>
                        )}
                      />
                    </div>
                  </div>
                </Form>
              )}

              <Form {...form}>
                <form onSubmit={form.handleSubmit(onFormSubmit)}>
                  {canDictateNextSigner && (
                    <div className="mb-4 flex flex-col gap-4">
                      <div className="flex flex-col gap-4 md:flex-row">
                        <FormField
                          control={form.control}
                          name="name"
                          render={({ field }) => (
                            <FormItem className="flex-1">
                              <FormLabel>
                                <Trans>Next Recipient Name</Trans>
                              </FormLabel>
                              <FormControl>
                                <Input {...field} className="mt-2" placeholder={t`Enter the next signer's name`} />
                              </FormControl>

                              <FormMessage />
                            </FormItem>
                          )}
                        />

                        <FormField
                          control={form.control}
                          name="email"
                          render={({ field }) => (
                            <FormItem className="flex-1">
                              <FormLabel>
                                <Trans>Next Recipient Email</Trans>
                              </FormLabel>
                              <FormControl>
                                <Input
                                  {...field}
                                  type="email"
                                  className="mt-2"
                                  placeholder={t`Enter the next signer's email`}
                                />
                              </FormControl>
                              <FormMessage />
                            </FormItem>
                          )}
                        />
                      </div>
                    </div>
                  )}

                  <div
                    ref={fieldValidationAlertRef}
                    tabIndex={fieldValidationErrors.length > 0 ? -1 : undefined}
                    role="alert"
                    aria-live="assertive"
                    aria-atomic="true"
                  >
                    {fieldValidationErrors.length > 0 && (
                      <div
                        data-testid="field-validation-errors"
                        className="mt-4 rounded-md border border-destructive/40 bg-destructive/10 p-3 text-red-700 text-sm dark:text-red-200"
                      >
                        <p className="font-medium">
                          <Trans>Please correct the following field errors before signing:</Trans>
                        </p>
                        <ul className="mt-1 list-disc space-y-1 pl-5">
                          {fieldValidationErrors.map((item, idx) => (
                            <li key={`${item.fieldId ?? item.externalId ?? 'err'}-${idx}`}>
                              {item.externalId || item.fieldId ? `${item.externalId ?? item.fieldId}: ` : ''}
                              {item.message}
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </div>

                  <DocumentSigningDisclosure
                    requireExplicitConsent={requiresEsignConsent}
                    consented={hasEsignConsent}
                    onConsentedChange={(checked) => {
                      setHasEsignConsent(checked);
                      setEsignConsentedAtIso(checked ? new Date().toISOString() : null);
                    }}
                  />

                  <DialogFooter className="mt-4 gap-2">
                    <Button
                      type="button"
                      variant="secondary"
                      className="min-h-11"
                      onClick={() => setShowDialog(false)}
                      disabled={form.formState.isSubmitting}
                    >
                      <Trans>Cancel</Trans>
                    </Button>

                    <Button
                      type="submit"
                      className="min-h-11"
                      disabled={!isComplete || (requiresEsignConsent && !hasEsignConsent)}
                      loading={form.formState.isSubmitting}
                    >
                      {match(recipient.role)
                        .with(RecipientRole.VIEWER, () => <Trans>Mark as Viewed</Trans>)
                        .with(RecipientRole.SIGNER, () => <Trans>Sign</Trans>)
                        .with(RecipientRole.APPROVER, () => <Trans>Approve</Trans>)
                        .with(RecipientRole.CC, () => <Trans>Mark as Viewed</Trans>)
                        .with(RecipientRole.ASSISTANT, () => <Trans>Complete</Trans>)
                        .exhaustive()}
                    </Button>
                  </DialogFooter>
                </form>
              </Form>
            </fieldset>
          ))}
      </DialogContent>
    </Dialog>
  );
};
