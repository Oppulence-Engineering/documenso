import AxeBuilder from '@axe-core/playwright';
import { seedPendingDocumentWithFullFields } from '@documenso/prisma/seed/documents';
import { seedUser } from '@documenso/prisma/seed/users';
import { expect, test } from '@playwright/test';

test.describe('WCAG 2.1 AA keyboard field traversal, ARIA live regions & axe-core audit', () => {
  test('reports zero serious or critical WCAG 2.1 AA axe-core violations and supports keyboard-only field traversal on /sign/:token', async ({
    page,
  }) => {
    const { user, team } = await seedUser();
    const { recipients } = await seedPendingDocumentWithFullFields({
      owner: user,
      teamId: team.id,
      recipients: ['wcag-keyboard@example.com'],
      updateDocumentOptions: {
        internalVersion: 2,
      },
    });

    await page.goto(`/sign/${recipients[0].token}`);
    await page.waitForLoadState('networkidle');

    // Verify ARIA live regions exist for remaining count and validation errors.
    await expect(page.getByTestId('signing-aria-live-polite')).toBeAttached();
    await expect(page.getByTestId('signing-aria-live-assertive')).toBeAttached();

    // Open accessible HTML field summary drawer using keyboard focus + Enter.
    const summaryToggle = page.getByTestId('accessible-field-summary-toggle');
    await summaryToggle.focus();
    await page.keyboard.press('Enter');

    const drawer = page.getByTestId('accessible-field-summary-drawer');
    await expect(drawer).toBeVisible();

    // Traverse summary field buttons with keyboard Tab and verify focus moves cleanly.
    const fieldButtons = drawer.locator('ol button');
    const fieldCount = await fieldButtons.count();
    expect(fieldCount).toBeGreaterThan(0);

    await fieldButtons.first().focus();
    const firstFocusedTestId = await page.evaluate(() => document.activeElement?.getAttribute('data-testid') ?? '');
    expect(firstFocusedTestId).toMatch(/^accessible-field-item-\d+$/);

    if (fieldCount > 1) {
      await page.keyboard.press('Tab');
      const secondFocusedTestId = await page.evaluate(() => document.activeElement?.getAttribute('data-testid') ?? '');
      expect(secondFocusedTestId).toMatch(/^accessible-field-item-\d+$/);
      expect(secondFocusedTestId).not.toBe(firstFocusedTestId);
    }

    // Run axe-core WCAG 2.1 AA audit and assert zero serious or critical violations.
    const axeResults = await new AxeBuilder({ page }).withTags(['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa']).analyze();

    const blockingViolations = axeResults.violations.filter(
      (violation) => violation.impact === 'serious' || violation.impact === 'critical',
    );

    expect(
      blockingViolations,
      `Found WCAG 2.1 AA serious/critical violations: ${JSON.stringify(blockingViolations, null, 2)}`,
    ).toEqual([]);
  });
});
