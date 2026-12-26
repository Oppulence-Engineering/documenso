import { AppError } from '@documenso/lib/errors/app-error';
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
import { useState } from 'react';

import { useRequiredEnvelopeSigningContext } from '../document-signing/envelope-signing-provider';

export const EnvelopeSignerRevisionCommentDialog = () => {
  const { envelope, recipient } = useRequiredEnvelopeSigningContext();
  const { t } = useLingui();
  const { toast } = useToast();

  const [isOpen, setIsOpen] = useState(false);
  const [page, setPage] = useState(1);
  const [commentText, setCommentText] = useState('');

  const { mutateAsync: submitRevisionComments, isPending } = trpc.envelope.revisionComment.submit.useMutation();

  if (!envelope.allowNegotiation) {
    return null;
  }

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();

    const trimmed = commentText.trim();

    if (!trimmed) {
      return;
    }

    try {
      await submitRevisionComments({
        token: recipient.token,
        comments: [
          {
            envelopeItemId: envelope.envelopeItems[0]?.id ?? null,
            page: Math.max(1, page),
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
      setIsOpen(false);
    } catch (err) {
      const error = AppError.parseError(err);

      toast({
        title: t`Unable to submit comment`,
        description: error.message,
        variant: 'destructive',
      });
    }
  };

  return (
    <Dialog open={isOpen} onOpenChange={setIsOpen}>
      <DialogTrigger asChild>
        <Button type="button" variant="outline" size="sm" data-testid="request-revision-button">
          <MessageSquarePlusIcon className="mr-2 h-4 w-4" />
          <Trans>Request revision</Trans>
        </Button>
      </DialogTrigger>

      <DialogContent>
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

        <form onSubmit={handleSubmit}>
          <fieldset disabled={isPending} className="space-y-4">
            <div className="space-y-2">
              <Label htmlFor="revision-comment-page">
                <Trans>Page number</Trans>
              </Label>
              <Input
                id="revision-comment-page"
                type="number"
                min={1}
                value={page}
                onChange={(e) => setPage(Number(e.target.value) || 1)}
              />
            </div>

            <div className="space-y-2">
              <Label htmlFor="revision-comment-text">
                <Trans>Requested change</Trans>
              </Label>
              <Textarea
                id="revision-comment-text"
                rows={4}
                maxLength={2000}
                value={commentText}
                onChange={(e) => setCommentText(e.target.value)}
                placeholder={t`Describe the clause or field that needs revision...`}
                required
              />
            </div>

            <DialogFooter>
              <Button type="button" variant="secondary" onClick={() => setIsOpen(false)}>
                <Trans>Cancel</Trans>
              </Button>
              <Button type="submit" loading={isPending}>
                <Trans>Submit comment</Trans>
              </Button>
            </DialogFooter>
          </fieldset>
        </form>
      </DialogContent>
    </Dialog>
  );
};
