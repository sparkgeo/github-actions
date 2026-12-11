// Signs both test users in with plain Playwright and saves their storage
// state. Stagehand gets the cookies, never the passwords.
import { test as setup, expect } from '@playwright/test';
import { STATE } from './stagehand.js';

for (const [n, user, password] of [
  [1, process.env.E2E_TEST_USER, process.env.E2E_TEST_PASSWORD],
  [2, process.env.E2E_TEST_USER_2, process.env.E2E_TEST_PASSWORD_2],
]) {
  setup(`sign in user ${n}`, async ({ page }) => {
    setup.skip(!user, `E2E_TEST_USER${n === 1 ? '' : '_2'} is not set`);
    await page.goto('/');
    await page.getByLabel('User name').fill(user);
    await page.getByLabel('Password').fill(password);
    await page.getByRole('button', { name: 'Sign in' }).click();
    await expect(page.getByRole('heading', { level: 1 })).toHaveText(`Notes of ${user}`);
    await page.context().storageState({ path: STATE[n] });
  });
}
