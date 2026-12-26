import { useCurrentEnvelopeRender } from '@documenso/lib/client-only/providers/envelope-render-provider';
import { cn } from '@documenso/ui/lib/utils';
import { Button } from '@documenso/ui/primitives/button';

import { Plural, Trans } from '@lingui/react/macro';
import { FieldType, RecipientRole } from '@prisma/client';
import { motion } from 'framer-motion';
import { LucideChevronDown, LucideChevronUp } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { match } from 'ts-pattern';

import { useEmbedSigningContext } from '~/components/embed/embed-signing-context';
import { useSigningDraftAutosave } from '~/hooks/use-signing-draft-autosave';
import { SIGNING_VIEWPORT_OVERLAY_ATTRIBUTE, scrollToSigningField } from '~/utils/scroll-to-signing-field';

import EnvelopeSignerForm from '../envelope-signing/envelope-signer-form';
import { EnvelopeSignerCompleteDialog } from '../envelope-signing/envelope-signing-complete-dialog';
import { useRequiredEnvelopeSigningContext } from './envelope-signing-provider';

export const DocumentSigningMobileWidget = () => {
  const [isExpanded, setIsExpanded] = useState(false);
  const [isVirtualKeyboardOpen, setIsVirtualKeyboardOpen] = useState(false);
  const [hasInternalFocus, setHasInternalFocus] = useState(false);
  const hasAutoResumedRef = useRef(false);
  const containerRef = useRef<HTMLDivElement>(null);

  const { currentEnvelopeItem, setCurrentEnvelopeItem } = useCurrentEnvelopeRender();
  const {
    envelope,
    recipientFields,
    recipientFieldsRemaining,
    pendingRecipientSigningItems,
    recipient,
    requiredRecipientFields,
    fullName,
    email,
    setFullName,
    setEmail,
  } = useRequiredEnvelopeSigningContext();

  // Only count non-DATE inserted fields as returning-signer progress since V2 prefills DATE fields on mount.
  const initialHasReturningProgressRef = useRef(
    recipientFields.some((field) => field.inserted && field.type !== FieldType.DATE),
  );

  const { isNameLocked, isEmailLocked } = useEmbedSigningContext() || {};

  const { isOffline } = useSigningDraftAutosave({
    envelopeId: envelope.id,
    recipientId: recipient.id,
    fullName,
    email,
    onRestoreIdentity: ({ fullName: savedName, email: savedEmail }) => {
      if (savedName && !isNameLocked) {
        setFullName(savedName);
      }

      if (savedEmail && !isEmailLocked && !email) {
        setEmail(savedEmail);
      }
    },
  });

  /**
   * Pre open the widget for assistants to let them know it's there.
   */
  useEffect(() => {
    if (recipient.role === RecipientRole.ASSISTANT) {
      setIsExpanded(true);
    }
  }, [recipient.role]);

  // Resume returning signers directly at the next uncompleted required field once the PDF DOM mounts.
  useEffect(() => {
    if (hasAutoResumedRef.current) {
      return;
    }

    if (!initialHasReturningProgressRef.current) {
      hasAutoResumedRef.current = true;
      return;
    }

    const nextField = pendingRecipientSigningItems[0]?.primaryField;

    if (!nextField) {
      hasAutoResumedRef.current = true;
      return;
    }

    const attemptResume = (): boolean => {
      if (typeof document === 'undefined' || !document.querySelector('[data-pdf-content]')) {
        return false;
      }

      hasAutoResumedRef.current = true;
      scrollToSigningField({
        field: nextField,
        currentEnvelopeItemId: currentEnvelopeItem?.id,
        setCurrentEnvelopeItem,
      });

      return true;
    };

    if (attemptResume()) {
      return;
    }

    const interval = window.setInterval(() => {
      if (attemptResume()) {
        window.clearInterval(interval);
      }
    }, 100);

    const stopTimer = window.setTimeout(() => {
      window.clearInterval(interval);
      hasAutoResumedRef.current = true;
    }, 5_000);

    return () => {
      window.clearInterval(interval);
      window.clearTimeout(stopTimer);
    };
  }, [currentEnvelopeItem?.id, pendingRecipientSigningItems, setCurrentEnvelopeItem]);

  // Avoid obscuring active inputs when mobile virtual keyboards open.
  useEffect(() => {
    if (typeof window === 'undefined' || !window.visualViewport) {
      return;
    }

    const viewport = window.visualViewport;
    const handleViewportResize = () => {
      const isPinchZoomed = (viewport.scale ?? 1) > 1.05;
      const keyboardHeight = window.innerHeight - viewport.height;
      setIsVirtualKeyboardOpen(!isPinchZoomed && keyboardHeight > 150);
    };

    viewport.addEventListener('resize', handleViewportResize);

    return () => {
      viewport.removeEventListener('resize', handleViewportResize);
    };
  }, []);

  const shouldHideForVirtualKeyboard = isVirtualKeyboardOpen && !isExpanded && !hasInternalFocus;

  return (
    <div
      ref={containerRef}
      onFocus={() => setHasInternalFocus(true)}
      onBlur={(event) => {
        if (!event.currentTarget.contains(event.relatedTarget as Node | null)) {
          setHasInternalFocus(false);
        }
      }}
      className={cn(
        'pointer-events-none fixed right-0 bottom-0 left-0 z-50 flex justify-center px-2 pb-[calc(0.5rem+env(safe-area-inset-bottom))] sm:px-4 sm:pb-[calc(1.5rem+env(safe-area-inset-bottom))]',
        shouldHideForVirtualKeyboard && 'hidden',
      )}
    >
      <div className="pointer-events-auto w-full max-w-[760px]" {...{ [SIGNING_VIEWPORT_OVERLAY_ATTRIBUTE]: '' }}>
        <div className="overflow-hidden rounded-xl border border-border bg-card shadow-2xl">
          {isOffline && (
            <div
              role="status"
              aria-live="polite"
              className="bg-amber-500/15 px-4 py-1.5 text-amber-800 text-xs dark:text-amber-200"
            >
              <Trans>Offline — draft identity saved locally. Reconnect to save fields and finish signing.</Trans>
            </div>
          )}
          {/* Main Header Bar */}
          <div className="flex items-center justify-between gap-4 p-4">
            <div className="flex-1">
              <div className="flex items-center gap-3">
                {recipient.role !== RecipientRole.VIEWER && (
                  <Button
                    type="button"
                    variant="outline"
                    onClick={() => setIsExpanded(!isExpanded)}
                    className="flex min-h-11 min-w-11 items-center justify-center p-0"
                    aria-label={isExpanded ? 'Collapse' : 'Expand'}
                    aria-expanded={isExpanded}
                  >
                    {isExpanded ? (
                      <LucideChevronDown className="h-5 w-5 flex-shrink-0 text-muted-foreground" aria-hidden="true" />
                    ) : (
                      <LucideChevronUp className="h-5 w-5 flex-shrink-0 text-muted-foreground" aria-hidden="true" />
                    )}
                  </Button>
                )}

                <div>
                  <h2 className="font-semibold text-foreground text-lg">
                    {match(recipient.role)
                      .with(RecipientRole.VIEWER, () => <Trans>View Document</Trans>)
                      .with(RecipientRole.SIGNER, () => <Trans>Sign Document</Trans>)
                      .with(RecipientRole.APPROVER, () => <Trans>Approve Document</Trans>)
                      .with(RecipientRole.ASSISTANT, () => <Trans>Assist Document</Trans>)
                      .otherwise(() => null)}
                  </h2>

                  <p className="-mt-0.5 text-muted-foreground text-sm">
                    {recipientFieldsRemaining.length === 0 ? (
                      match(recipient.role)
                        .with(RecipientRole.VIEWER, () => <Trans>Please mark as viewed to complete</Trans>)
                        .with(RecipientRole.SIGNER, () => <Trans>Please complete the document once reviewed</Trans>)
                        .with(RecipientRole.APPROVER, () => <Trans>Please complete the document once reviewed</Trans>)
                        .with(RecipientRole.ASSISTANT, () => <Trans>Please complete the document once reviewed</Trans>)
                        .otherwise(() => null)
                    ) : (
                      <Plural
                        value={recipientFieldsRemaining.length}
                        one="1 Field Remaining"
                        other="# Fields Remaining"
                      />
                    )}
                  </p>
                </div>
              </div>
            </div>

            <div>
              <EnvelopeSignerCompleteDialog />
            </div>
          </div>

          {/* Progress Bar */}
          {recipient.role !== RecipientRole.VIEWER && recipient.role !== RecipientRole.ASSISTANT && (
            <div className="px-4 pb-3">
              <div className="relative h-[4px] rounded-md bg-muted">
                <motion.div
                  layout="size"
                  layoutId="document-signing-mobile-widget-progress-bar"
                  className="absolute inset-y-0 left-0 bg-primary"
                  style={{
                    width: `${requiredRecipientFields.length === 0 ? 100 : 100 - (100 / requiredRecipientFields.length) * (recipientFieldsRemaining.length ?? 0)}%`,
                  }}
                />
              </div>
            </div>
          )}

          {/* Expandable Content */}
          {isExpanded && (
            <div className="slide-in-from-bottom-2 animate-in border-border border-t p-4 duration-200">
              <EnvelopeSignerForm />
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
