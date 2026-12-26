import { prisma } from '@documenso/prisma';
import { seedPendingDocumentWithFullFields } from '@documenso/prisma/seed/documents';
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

      const { recipients } = await seedPendingDocumentWithFullFields({
        owner: await prisma.user.findFirstOrThrow(),
        recipients: ['mobile-signer@example.com'],
      });

      await page.goto(`/sign/${recipients[0].token}`);
      await page.waitForLoadState('networkidle');

      // Verify zero horizontal overflow on mobile viewport.
      const overflow = await page.evaluate(() => {
        return document.documentElement.scrollWidth - document.documentElement.clientWidth;
      });
      expect(overflow).toBeLessThanOrEqual(1);

      // Verify sticky mobile widget interactive controls meet >=44x44px touch target requirement.
      const mobileButtons = page.locator('[data-signing-viewport-overlay] button, nav button');
      const count = await mobileButtons.count();
      expect(count).toBeGreaterThan(0);

      for (let i = 0; i < count; i += 1) {
        const button = mobileButtons.nth(i);
        if (await button.isVisible()) {
          const box = await button.boundingBox();
          if (box) {
            expect(box.height, `button #${i} height must be >= 44px`).toBeGreaterThanOrEqual(44);
            expect(box.width, `button #${i} width must be >= 44px`).toBeGreaterThanOrEqual(44);
          }
        }
      }
    });
  }

  test('activates es and pt (pt-BR) envelope locales on standalone /sign/:token', async ({ page }) => {
    const owner = await prisma.user.findFirstOrThrow();

    for (const [language, expectedLang] of [
      ['es', 'es'],
      ['pt', 'pt-BR'],
    ] as const) {
      const { envelope, recipients } = await seedPendingDocumentWithFullFields({
        owner,
        recipients: [`locale-${language}@example.com`],
      });

      await prisma.documentMeta.update({
        where: {
          id: envelope.documentMetaId,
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
