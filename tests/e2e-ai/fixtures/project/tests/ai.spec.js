// Sample AI-assisted specs: Stagehand acts and reads the page; Playwright
// navigates, types and asserts. Typing stays deterministic so test data and
// secrets are not sent to the model as instructions.
import { expect } from '@playwright/test';
import { z } from 'zod';
import { test } from './stagehand.js';

const user = process.env.E2E_TEST_USER;

test('the notes page greets the signed-in user', async ({ ai }) => {
  await ai.page.goto(process.env.BASE_URL);
  const { greeted } = await ai.stagehand.extract(
    `Does the page heading say "Notes of ${user}"?`,
    z.object({ greeted: z.boolean() }),
    { page: ai.page },
  );
  expect(greeted).toBe(true);
});

test('a note added through the form is listed', async ({ ai }) => {
  await ai.page.goto(process.env.BASE_URL);
  await ai.page.getByLabel('Title').fill('Quarterly plan');
  await ai.stagehand.act('click the "Add note" button', { page: ai.page });
  await ai.stagehand.act('click the "Back to my notes" link', { page: ai.page });
  const { listed } = await ai.stagehand.extract(
    'Is a note titled "Quarterly plan" listed?',
    z.object({ listed: z.boolean() }),
    { page: ai.page },
  );
  expect(listed).toBe(true);
});
