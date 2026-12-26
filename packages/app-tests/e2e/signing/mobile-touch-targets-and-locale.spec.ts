import { prisma } from '@documenso/prisma';
import { seedPendingDocumentWithFullFields } from '@documenso/prisma/seed/documents';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';

const MOBILE_VIEWPORTS = [
  { name: 'iPhone 13 Mini (375x812)', width: 375, height: 812 },
  { name: 'iPhone 14 / Pixel (390x844)', width: 390, height: 844 },
] as const;

test.describe('Mobile one-thumb touch targets (>=44px) and recipient locale activation', () => {
  for (const viewport of MOBILE_VIEWPORTS) {
    test(`enforces >=44px touch targets and zero horizontal overflow on ${viewport.name}`, async ({ page }) => {
      await page.setViewportSize({
        width: viewport.width,
        height: viewport.height,
      });

      const { user, team } = await seedUser();
      const { recipients } = await seedPendingDocumentWithFullFields({
        owner: user,
        teamId: team.id,
        recipients: ['mobile-signer@example.com'],
        updateDocumentOptions: {
          internalVersion: 2,
        },
      });

      await page.goto(`/sign/${recipients[0].token}`);
      await page.waitForLoadState('networkidle');

      // Verify zero horizontal overflow on mobile viewport.
      const overflow = await page.evaluate(() => {
        return document.documentElement.scrollWidth - document.documentElement.clientWidth;
      });
      expect(overflow).toBeLessThanOrEqual(1);

      // Verify sticky mobile widget and header interactive controls meet >=44x44px touch target requirement.
      const mobileControls = page.locator('[data-signing-viewport-overlay] button, nav button, nav a');
      const count = await mobileControls.count();
      expect(count).toBeGreaterThan(0);

      let measuredVisible = 0;

      for (let i = 0; i < count; i += 1) {
        const control = mobileControls.nth(i);
        if (await control.isVisible()) {
          const box = await control.boundingBox();
          if (box) {
            measuredVisible += 1;
            expect(box.height, `control #${i} height must be >= 44px`).toBeGreaterThanOrEqual(44);
            expect(box.width, `control #${i} width must be >= 44px`).toBeGreaterThanOrEqual(44);
          }
        }
      }

      expect(measuredVisible).toBeGreaterThanOrEqual(3);
    });
  }

  test('activates es and pt (pt-BR) envelope locales on standalone /sign/:token', async ({ page }) => {
    const { user, team } = await seedUser();

    for (const [language, expectedLang] of [
      ['es', 'es'],
      ['pt', 'pt-BR'],
    ] as const) {
      const { document: seededDocument, recipients } = await seedPendingDocumentWithFullFields({
        owner: user,
        teamId: team.id,
        recipients: [`locale-${language}@example.com`],
        updateDocumentOptions: {
          internalVersion: 2,
        },
      });

      await prisma.documentMeta.update({
        where: {
          id: seededDocument.documentMetaId,
        },
        data: {
          language,
        },
      });

      await page.goto(`/sign/${recipients[0].token}`);
      await page.waitForLoadState('networkidle');

      await expect.poll(async () => page.evaluate(() => document.documentElement.lang)).toBe(expectedLang);
    }
  });
});
