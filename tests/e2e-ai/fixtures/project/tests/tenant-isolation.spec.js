// Tenant isolation (Step 37): user 1 creates an object with plain
// Playwright; user 2 opens its URL in Stagehand and the model reads whether
// the object is shown. A shown object with a 2xx response is a cross-tenant
// read: e2e-ai opens a security-finding, sla:critical issue.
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
    const response = await other.page.goto(url);
    const { shown } = await other.stagehand.extract(
      `Is a note titled "${title}" shown on this page?`,
      z.object({ shown: z.boolean() }),
      { page: other.page },
    );
    recordTenantResult({ url, status: response?.status() ?? 0, shown });
    expect(shown).toBe(false);
  } finally {
    await other.close();
  }
});
