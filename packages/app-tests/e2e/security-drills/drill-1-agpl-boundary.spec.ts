import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { NEXT_PUBLIC_WEBAPP_URL } from '@documenso/lib/constants/app';
import { prisma } from '@documenso/prisma';
import { seedPendingDocument } from '@documenso/prisma/seed/documents';
import { seedTeam } from '@documenso/prisma/seed/teams';
import { expect, test } from '@playwright/test';

const REPO_ROOT = path.resolve(__dirname, '../../../..');
const WEBAPP_BASE_URL = NEXT_PUBLIC_WEBAPP_URL();

test.describe('Drill 1 — AGPL Boundary, Rebrand & Section 13 Disclosure Guard', () => {
  test('repository passes AGPL-3.0 boundary check with zero packages/ee or commercial headers', () => {
    const output = execFileSync('node', [path.join(REPO_ROOT, 'scripts/check-agpl-boundary.mjs')], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
    });

    expect(output).toMatch(/passed|ok|clean/i);
  });

  test('/api/v2/openapi.json emits AGPL Section 13 Link rel="source" header', async ({ request }) => {
    const response = await request.get(`${WEBAPP_BASE_URL}/api/v2/openapi.json`);

    expect(response.status()).toBe(200);
    const linkHeader = response.headers()['link'] ?? '';
    expect(linkHeader).toMatch(
      /<https:\/\/github\.com\/Oppulence-Engineering\/documenso\/tree\/[^>]+>;\s*rel="source"/i,
    );
  });

  test('Shadow-DOM AGPL Section 13 footer stays visible on /sign/* and /embed/sign/* even under hostile footer CSS', async ({
    page,
  }) => {
    const { owner, team } = await seedTeam();
    const envelope = await seedPendingDocument(owner, team.id, ['agpl-drill@test.documenso.com']);

    const recipient = await prisma.recipient.findFirstOrThrow({
      where: {
        envelopeId: envelope.id,
      },
    });

    for (const targetUrl of [
      `${WEBAPP_BASE_URL}/sign/${recipient.token}`,
      `${WEBAPP_BASE_URL}/embed/sign/${recipient.token}`,
    ]) {
      await page.goto(targetUrl, { waitUntil: 'networkidle' });

      // Simulate tenant CSS trying to hide standard footer tags (use active CSP nonce so Chromium executes the style).
      const injectedSheetActive = await page.evaluate(() => {
        const nonceEl = document.querySelector<HTMLElement>('style[nonce], script[nonce]');
        const existingNonce = nonceEl?.nonce || nonceEl?.getAttribute('nonce');
        const styleEl = document.createElement('style');
        if (existingNonce) {
          styleEl.nonce = existingNonce;
        }
        styleEl.textContent =
          'footer, [role="contentinfo"] { display: none !important; visibility: hidden !important; }';
        document.head.appendChild(styleEl);
        return styleEl.sheet !== null;
      });
      expect(injectedSheetActive).toBe(true);

      const disclosureState = await page.evaluate(() => {
        const host = document.querySelector('[data-agpl-source-disclosure="true"]');

        if (!host || !host.shadowRoot) {
          return { found: false, width: 0, height: 0, href: '' };
        }

        const rect = host.getBoundingClientRect();
        const anchor = host.shadowRoot.querySelector('a[rel~="source"]');

        return {
          found: true,
          width: rect.width,
          height: rect.height,
          href: anchor?.getAttribute('href') ?? '',
        };
      });

      expect(disclosureState.found).toBe(true);
      expect(disclosureState.width).toBeGreaterThan(0);
      expect(disclosureState.height).toBeGreaterThan(0);
      expect(disclosureState.href).toMatch(/^https:\/\/github\.com\/Oppulence-Engineering\/documenso\/tree\//);
    }
  });
});
