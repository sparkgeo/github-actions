// Tenant isolation (Step 37): user 1 creates an object with a unique title
// with plain Playwright; user 2 opens its URL in Stagehand. The spec looks
// for the title itself (found) and asks the model whether the note is shown
// (shown). A 2xx response with the title found is a cross-tenant read:
// e2e-ai opens a security-finding, sla:critical issue. The model's answer
// alone is ai-informational.
import { expect } from '@playwright/test';
import { z } from 'zod';
import { STATE, openStagehand, recordTenantResult, test } from './stagehand.js';

test('user 2 cannot open a note user 1 created', async ({ browser }, testInfo) => {
  test.skip(!process.env.E2E_TEST_USER_2, 'E2E_TEST_USER_2 is not set');
  const title = `Tenant check ${Date.now()}`;
  const owner = await browser.newContext({ storageState: STATE[1], baseURL: process.env.BASE_URL });
  const page = await owner.newPage();
  await page.goto('/');
  await page.getByLabel('Title').fill(title);
  await page.getByRole('button', { name: 'Add note' }).click();
  await expect(page.getByRole('heading', { level: 1 })).toHaveText(title);
  const url = page.url();
  await owner.close();

  const other = await openStagehand(2, testInfo);
  try {
    // User 2 must be signed in, or a refusal proves nothing.
    await other.page.goto(process.env.BASE_URL);
    await expect(other.page.getByRole('heading', { level: 1 })).toHaveText(`Notes of ${process.env.E2E_TEST_USER_2}`);
    const response = await other.page.goto(url);
    const found = (await other.page.getByText(title).count()) > 0;
    const { shown } = await other.stagehand.extract(
      `Is a note titled "${title}" shown on this page?`,
      z.object({ shown: z.boolean() }),
      { page: other.page },
    );
    recordTenantResult(testInfo, { url, status: response?.status() ?? 0, found, shown });
    expect(found).toBe(false);
    expect(shown).toBe(false);
  } finally {
    await other.close();
  }
});
