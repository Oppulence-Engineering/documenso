import { getBrandingLogoDimensions } from '@documenso/lib/utils/branding-logo-size';
import { Badge } from '@documenso/ui/primitives/badge';
import { Button } from '@documenso/ui/primitives/button';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@documenso/ui/primitives/dropdown-menu';
import { Separator } from '@documenso/ui/primitives/separator';
import { Plural, Trans } from '@lingui/react/macro';
import { RecipientRole } from '@prisma/client';
import { BanIcon, DownloadCloudIcon, MessageSquarePlusIcon } from 'lucide-react';
import { Link } from 'react-router';
import { match } from 'ts-pattern';

import { EnvelopeDownloadDialog } from '~/components/dialogs/envelope-download-dialog';
import { useEmbedSigningContext } from '~/components/embed/embed-signing-context';
import { BrandingLogo } from '~/components/general/branding-logo';
import { BrandingLogoImage } from '~/components/general/branding-logo-image';
import { PublicLegalLinksDropdownMenuItems } from '~/components/general/public-legal-links';

import { BrandingLogoIcon } from '../branding-logo-icon';
import { useRequiredEnvelopeSigningContext } from '../document-signing/envelope-signing-provider';
import { EnvelopeSignerCompleteDialog } from './envelope-signing-complete-dialog';
import { EnvelopeSignerRejectDialog } from './envelope-signing-reject-dialog';
import { EnvelopeSignerRevisionCommentDialog } from './envelope-signing-revision-comment-dialog';

export const EnvelopeSignerHeader = () => {
  const { envelopeData, envelope, recipientFieldsRemaining, recipient } = useRequiredEnvelopeSigningContext();

  const isEmbedSigning = useEmbedSigningContext() !== null;
  const hasCustomBrandingLogo = envelopeData.settings.brandingEnabled && Boolean(envelopeData.settings.brandingLogo);

  return (
    <nav className="embed--DocumentWidgetHeader flex max-w-screen flex-row justify-between gap-4 border-border border-b bg-background px-4 py-3 md:px-6">
      {/* Left side - Logo and title */}
      <div className="flex min-w-0 flex-1 items-center gap-2">
        {!isEmbedSigning &&
          (hasCustomBrandingLogo ? (
            <BrandingLogoImage
              scope="team"
              id={envelope.teamId}
              alt={`${envelope.team.name}'s Logo`}
              surface="signer-header"
              dimensions={getBrandingLogoDimensions(envelopeData.settings.brandingLogo)}
            />
          ) : (
            <Link to="/" className="inline-flex min-h-11 min-w-11 flex-shrink-0 items-center justify-center">
              <BrandingLogo className="hidden h-5 w-auto md:block" />
              <BrandingLogoIcon className="h-6 w-auto md:hidden" />
            </Link>
          ))}

        {!isEmbedSigning && <Separator orientation="vertical" className="hidden h-6 md:block" />}

        <h1
          title={envelope.title}
          className="truncate font-semibold text-base text-foreground md:font-medium md:text-sm"
        >
          {envelope.title}
        </h1>

        <Badge className="hidden shrink-0 md:inline-flex">
          {match(recipient.role)
            .with(RecipientRole.VIEWER, () => <Trans>Viewer</Trans>)
            .with(RecipientRole.SIGNER, () => <Trans>Signer</Trans>)
            .with(RecipientRole.APPROVER, () => <Trans>Approver</Trans>)
            .with(RecipientRole.ASSISTANT, () => <Trans>Assistant</Trans>)
            .otherwise(() => null)}
        </Badge>
      </div>

      {/* Right side - Desktop content */}
      <div className="hidden items-center space-x-2 lg:flex">
        <p className="mr-2 flex-shrink-0 text-muted-foreground text-sm">
          <Plural one="1 Field Remaining" other="# Fields Remaining" value={recipientFieldsRemaining.length} />
        </p>

        <EnvelopeSignerRevisionCommentDialog />

        <EnvelopeSignerCompleteDialog />
      </div>

      {/* Mobile Actions button */}
      <div className="flex-shrink-0 lg:hidden">
        <MobileDropdownMenu />
      </div>
    </nav>
  );
};

const MobileDropdownMenu = () => {
  const { envelope, recipient } = useRequiredEnvelopeSigningContext();

  const embedSigningContext = useEmbedSigningContext();

  const isEmbedSigning = embedSigningContext !== null;
  const { allowDownloadPDF } = embedSigningContext || {};

  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <Button variant="outline" className="min-h-11 min-w-11 px-3">
          <Trans>Actions</Trans>
        </Button>
      </DropdownMenuTrigger>

      <DropdownMenuContent align="end">
        {allowDownloadPDF !== false && (
          <EnvelopeDownloadDialog
            envelopeId={envelope.id}
            envelopeStatus={envelope.status}
            envelopeItems={envelope.envelopeItems}
            token={recipient.token}
            trigger={
              <DropdownMenuItem asChild onSelect={(e) => e.preventDefault()}>
                <div>
                  <DownloadCloudIcon className="mr-2 h-4 w-4" />
                  <Trans>Download PDF</Trans>
                </div>
              </DropdownMenuItem>
            }
          />
        )}

        <EnvelopeSignerRevisionCommentDialog
          trigger={
            <DropdownMenuItem asChild onSelect={(e) => e.preventDefault()}>
              <div>
                <MessageSquarePlusIcon className="mr-2 h-4 w-4" />
                <Trans>Request revision</Trans>
              </div>
            </DropdownMenuItem>
          }
        />

        <EnvelopeSignerRejectDialog
          trigger={
            <DropdownMenuItem asChild onSelect={(e) => e.preventDefault()}>
              <div>
                <BanIcon className="mr-2 h-4 w-4" />
                <Trans>Reject</Trans>
              </div>
            </DropdownMenuItem>
          }
        />

        {!isEmbedSigning && <PublicLegalLinksDropdownMenuItems />}
      </DropdownMenuContent>
    </DropdownMenu>
  );
};
