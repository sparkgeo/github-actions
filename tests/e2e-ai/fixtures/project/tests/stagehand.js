// Stagehand on a Playwright page, for the AI-assisted specs. Stagehand
// launches Playwright's Chromium with a fresh profile; Playwright connects to
// it over CDP, takes the signed-in user's cookies from the setup project, and
// records a trace (screenshots and actions). Stagehand writes what it sent to
// the model and what came back to ./inference_summary. Both go into the
// artefact as the audit log (security-agent rule 7).
import fs from 'node:fs';
import { test as base, chromium } from '@playwright/test';
import { Stagehand } from '@browserbasehq/stagehand';

export const STATE = { 1: 'playwright/.auth/user1.json', 2: 'playwright/.auth/user2.json' };

export async function openStagehand(user, testInfo) {
  const stagehand = new Stagehand({
    env: 'LOCAL',
    model: process.env.STAGEHAND_MODEL,
    verbose: 0,
    disablePino: true,
    logInferenceToFile: true,
    localBrowserLaunchOptions: { executablePath: chromium.executablePath(), headless: true, chromiumSandbox: false },
  });
  await stagehand.init();
  const browser = await chromium.connectOverCDP(stagehand.connectURL());
  const context = browser.contexts()[0];
  await context.addCookies(JSON.parse(fs.readFileSync(STATE[user], 'utf8')).cookies);
  await context.tracing.start({ screenshots: true, snapshots: true, title: testInfo.title });
  const page = context.pages()[0];
  const close = async () => {
    await context.tracing.stop({ path: testInfo.outputPath(`trace-user${user}.zip`) }).catch(() => {});
    await browser.close().catch(() => {});
    await stagehand.close().catch(() => {});
  };
  return { stagehand, page, close };
}

// `ai`: Stagehand signed in as user 1.
export const test = base.extend({
  ai: async ({}, use, testInfo) => {
    const session = await openStagehand(1, testInfo);
    await use(session);
    await session.close();
  },
});

// One line per object user 2 tried to open; e2e-ai's report.py reads it and
// keeps only each test's last attempt. found: the spec's own check that user
// 1's data is on the page; shown: the model's answer.
export function recordTenantResult(testInfo, { url, status, found, shown }) {
  const dir = process.env.E2E_AI_RESULTS;
  if (!dir) return;
  fs.mkdirSync(dir, { recursive: true });
  const line = { test: testInfo.testId, retry: testInfo.retry, url, status, found, shown };
  fs.appendFileSync(`${dir}/tenant-isolation.jsonl`, `${JSON.stringify(line)}\n`);
}
