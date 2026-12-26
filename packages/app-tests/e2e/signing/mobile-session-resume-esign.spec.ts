import { DOCUMENT_AUDIT_LOG_TYPE } from '@documenso/lib/types/document-audit-logs';
import { prisma } from '@documenso/prisma';
import { seedPendingDocumentWithFullFields } from '@documenso/prisma/seed/documents';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';
import { FieldType } from '@prisma/client';

import { acceptEsignConsentIfVisible } from '../fixtures/envelope-signing';

const MOBILE_VIEWPORTS = [
  { name: '375x812', width: 375, height: 812 },
  { name: '390x844', width: 390, height: 844 },
] as const;

test.describe('Mobile signing session resume, offline resilience & ESIGN/UETA consent clarity', () => {
  for (const viewport of MOBILE_VIEWPORTS) {
    test(`preserves state across tab reload, displays offline banner, and captures explicit ESIGN consent on ${viewport.name}`, async ({
      page,
      context,
    }) => {
      await page.setViewportSize({
        width: viewport.width,
        height: viewport.height,
      });

      const { user, team } = await seedUser();
      const { document: seededEnvelope, recipients } = await seedPendingDocumentWithFullFields({
        owner: user,
        teamId: team.id,
        recipients: [`resume-${viewport.name}@example.com`],
        fields: [FieldType.DATE],
        updateDocumentOptions: {
          internalVersion: 2,
        },
      });

      await page.goto(`/sign/${recipients[0].token}`);
      await page.waitForLoadState('networkidle');

      // Zero horizontal overflow.
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      expect(overflow).toBeLessThanOrEqual(1);

      // Sticky mobile CTA is visible and unobstructed.
      const mobileOverlay = page.locator('[data-signing-viewport-overlay]').first();
      await expect(mobileOverlay).toBeVisible();
      const overlayBox = await mobileOverlay.boundingBox();
      expect(overlayBox).not.toBeNull();
      expect(overlayBox!.y + overlayBox!.height).toBeLessThanOrEqual(viewport.height + 2);

      // Enter draft identity state before reload to verify sessionStorage resume persistence.
      const customSignerName = `Draft Signer ${viewport.name}`;
      await mobileOverlay.getByRole('button', { name: 'Expand', exact: true }).click();
      await mobileOverlay.getByLabel('Full Name').fill(customSignerName);

      // Verify offline resilience banner appears when offline and clears when back online.
      await context.setOffline(true);
      await page.evaluate(() => window.dispatchEvent(new Event('offline')));
      await expect(mobileOverlay).toContainText('Offline');

      await context.setOffline(false);
      await page.evaluate(() => window.dispatchEvent(new Event('online')));
      await expect(mobileOverlay).not.toContainText('Offline');

      // Reload the tab to simulate mobile browser tab eviction and verify draft identity is restored.
      await page.reload();
      await page.waitForLoadState('networkidle');
      await expect(mobileOverlay).toBeVisible();
      await mobileOverlay.getByRole('button', { name: 'Expand', exact: true }).click();
      await expect(mobileOverlay.getByLabel('Full Name')).toHaveValue(customSignerName);

      // Open completion dialog, verify explicit ESIGN consent disclosure gates signing, submit, and check audit log.
      await mobileOverlay.getByRole('button', { name: 'Complete', exact: true }).click();
      await expect(page.getByTestId('esign-consent-disclosure')).toBeVisible();

      const signButton = page.getByRole('button', { name: 'Sign', exact: true });
      await expect(signButton).toBeDisabled();

      await acceptEsignConsentIfVisible(page);
      await expect(signButton).toBeEnabled();
      await signButton.click();

      await page.waitForURL(`/sign/${recipients[0].token}/complete`, { timeout: 15_000 });

      const completedLog = await prisma.documentAuditLog.findFirst({
        where: {
          envelopeId: seededEnvelope.id,
          type: DOCUMENT_AUDIT_LOG_TYPE.DOCUMENT_RECIPIENT_COMPLETED,
        },
        orderBy: {
          createdAt: 'desc',
        },
      });

      expect(completedLog).not.toBeNull();
      const logData = completedLog?.data as { esignConsent?: { accepted?: boolean } } | null;
      expect(logData?.esignConsent?.accepted).toBe(true);
    });
  }
});
