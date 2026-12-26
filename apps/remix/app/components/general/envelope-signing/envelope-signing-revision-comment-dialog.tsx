import { useCurrentEnvelopeRender } from '@documenso/lib/client-only/providers/envelope-render-provider';
import { AppError, AppErrorCode } from '@documenso/lib/errors/app-error';
import { trpc } from '@documenso/trpc/react';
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
import { Input } from '@documenso/ui/primitives/input';
import { Label } from '@documenso/ui/primitives/label';
import { Textarea } from '@documenso/ui/primitives/textarea';
import { useToast } from '@documenso/ui/primitives/use-toast';
import { Trans, useLingui } from '@lingui/react/macro';
import { MessageSquarePlusIcon } from 'lucide-react';
import { type ReactNode, useId, useRef, useState } from 'react';

import { useRequiredEnvelopeSigningContext } from '../document-signing/envelope-signing-provider';

export type EnvelopeSignerRevisionCommentDialogProps = {
  trigger?: ReactNode;
};

type RevisionFormError = {
  field: 'page' | 'comment' | 'form';
  message: string;
};

export const EnvelopeSignerRevisionCommentDialog = ({ trigger }: EnvelopeSignerRevisionCommentDialogProps) => {
  const { envelope, recipient, isDirectTemplate } = useRequiredEnvelopeSigningContext();
  const { currentEnvelopeItem } = useCurrentEnvelopeRender();
  const { t } = useLingui();
  const { toast } = useToast();

  const pageInputId = useId();
  const commentTextareaId = useId();
  const errorAlertId = useId();
  const errorAlertRef = useRef<HTMLDivElement | null>(null);

  const [isOpen, setIsOpen] = useState(false);
  const [pageInput, setPageInput] = useState('1');
  const [commentText, setCommentText] = useState('');
  const [formError, setFormError] = useState<RevisionFormError | null>(null);

  const { mutateAsync: submitRevisionComments, isPending } = trpc.envelope.revisionComment.submit.useMutation();

  if (isDirectTemplate || !envelope.allowNegotiation) {
    return null;
  }

  const handleOpenChange = (open: boolean) => {
    setFormError(null);
    setIsOpen(open);
  };

  const announceError = (field: RevisionFormError['field'], message: string) => {
    setFormError({ field, message });
    requestAnimationFrame(() => {
      errorAlertRef.current?.focus();
    });
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setFormError(null);

    const parsedPage = Number.parseInt(pageInput.trim(), 10);

    if (!Number.isInteger(parsedPage) || parsedPage < 1) {
      announceError('page', t`Please enter a valid page number of 1 or greater.`);
      return;
    }

    const trimmed = commentText.trim();

    if (!trimmed) {
      announceError('comment', t`Please describe the revision you are requesting.`);
      return;
    }

    try {
      await submitRevisionComments({
        token: recipient.token,
        comments: [
          {
            envelopeItemId: currentEnvelopeItem?.id ?? envelope.envelopeItems[0]?.id ?? null,
            page: parsedPage,
            bbox: {
              x: 0.1,
              y: 0.1,
              w: 0.8,
              h: 0.15,
            },
            text: trimmed,
          },
        ],
      });

      toast({
        title: t`Revision comment sent`,
        description: t`Your requested changes have been recorded without rejecting the document.`,
      });

      setCommentText('');
      setPageInput('1');
      setFormError(null);
      setIsOpen(false);
    } catch (err) {
      const error = AppError.parseError(err);

      const localizedError =
        error.code === AppErrorCode.FORBIDDEN || error.code === AppErrorCode.RECIPIENT_OUT_OF_TURN
          ? t`Revision comments are currently unavailable for this document.`
          : error.code === AppErrorCode.UNAUTHORIZED
            ? t`Please verify your access before submitting a revision comment.`
            : t`An error occurred while submitting your comment. Please try again.`;

      announceError('form', localizedError);
    }
  };

  return (
    <Dialog open={isOpen} onOpenChange={handleOpenChange}>
      <DialogTrigger asChild>
        {trigger ?? (
          <Button type="button" variant="outline" className="min-h-11" data-testid="request-revision-button">
            <MessageSquarePlusIcon className="mr-2 h-4 w-4" />
            <Trans>Request revision</Trans>
          </Button>
        )}
      </DialogTrigger>

      <DialogContent className="max-h-[90dvh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle>
            <Trans>Request a revision</Trans>
          </DialogTitle>
          <DialogDescription>
            <Trans>
              Highlight a page and describe the change you need. The document will remain open while the sender reviews
              your comment.
            </Trans>
          </DialogDescription>
        </DialogHeader>

        <form onSubmit={handleSubmit} noValidate>
          <fieldset disabled={isPending} className="space-y-4">
            <div
              id={errorAlertId}
              ref={errorAlertRef}
              tabIndex={formError ? -1 : undefined}
              role="alert"
              aria-live="assertive"
              aria-atomic="true"
            >
              {formError && (
                <div className="rounded-md border border-destructive/40 bg-destructive/10 p-3 text-red-700 text-sm dark:text-red-200">
                  {formError.message}
                </div>
              )}
            </div>

            <div className="space-y-2">
              <Label htmlFor={pageInputId}>
                <Trans>Page number</Trans>
              </Label>
              <Input
                id={pageInputId}
                type="number"
                inputMode="numeric"
                min={1}
                value={pageInput}
                onChange={(e) => setPageInput(e.target.value)}
                onBlur={() => {
                  const parsed = Number.parseInt(pageInput.trim(), 10);
                  if (Number.isInteger(parsed) && parsed >= 1) {
                    setPageInput(String(parsed));
                  }
                }}
                aria-invalid={formError?.field === 'page'}
                aria-describedby={formError?.field === 'page' ? errorAlertId : undefined}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor={commentTextareaId}>
                <Trans>Requested change</Trans>
              </Label>
              <Textarea
                id={commentTextareaId}
                rows={4}
                maxLength={2000}
                value={commentText}
                onChange={(e) => setCommentText(e.target.value)}
                placeholder={t`Describe the clause or field that needs revision...`}
                aria-invalid={formError?.field === 'comment'}
                aria-describedby={formError?.field === 'comment' ? errorAlertId : undefined}
                required
              />
            </div>

            <DialogFooter className="gap-2">
              <Button type="button" variant="secondary" className="min-h-11" onClick={() => handleOpenChange(false)}>
                <Trans>Cancel</Trans>
              </Button>
              <Button type="submit" className="min-h-11" loading={isPending}>
                <Trans>Submit comment</Trans>
              </Button>
            </DialogFooter>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  );
};
