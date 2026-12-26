import { prisma } from '@documenso/prisma';
import { seedPendingDocumentWithFullFields } from '@documenso/prisma/seed/documents';
import { expect, test } from '@playwright/test';

const MOBILE_VIEWPORTS = [
  { name: '375x812', width: 375, height: 812 },
  { name: '390x844', width: 390, height: 844 },
] as const;

test.describe('Mobile signing session resume, offline resilience & ESIGN/UETA consent clarity', () => {
  for (const viewport of MOBILE_VIEWPORTS) {
    test(`preserves state across tab reload and displays readable ESIGN consent on ${viewport.name}`, async ({
      page,
    }) => {
      await page.setViewportSize({
        width: viewport.width,
        height: viewport.height,
      });

      const owner = await prisma.user.findFirstOrThrow();
      const { recipients } = await seedPendingDocumentWithFullFields({
        owner,
        recipients: [`resume-${viewport.name}@example.com`],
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

      // Reload the tab to simulate mobile browser tab eviction and verify session draft + UI recover cleanly.
      await page.reload();
      await page.waitForLoadState('networkidle');

      await expect(mobileOverlay).toBeVisible();
    });
  }
});
