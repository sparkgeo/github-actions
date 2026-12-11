// Pre-release exploratory sweep (e2e-ai-playwright.yml, issue #182). A
// Stagehand agent runs SWEEP_PROMPT against TARGET_URL with browser tools
// only: no shell and no code execution. Stagehand adds a web search tool only
// with a Browserbase key or BRAVE_API_KEY; neither is set. The run is capped at
// MAX_STEPS steps; the job's timeout caps the time. sandbox.sh runs this as
// a separate user whose egress reaches only the target, the model and DNS.
//
// Writes E2E_AI_RESULTS/sweep.json. The agent's text is the model's output:
// it goes to a file, never into a workflow command (security-agent rule 11).
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { Stagehand } from '@browserbasehq/stagehand';

const env = process.env;
const target = new URL(env.TARGET_URL);
const maxSteps = Number.parseInt(env.MAX_STEPS, 10);
delete env.BRAVE_API_KEY; // would add Stagehand's web search tool
if (!(maxSteps > 0)) throw new Error('MAX_STEPS must be a positive whole number');

const stagehand = new Stagehand({
  env: 'LOCAL',
  model: env.STAGEHAND_MODEL,
  verbose: 1,
  disablePino: true,
  logInferenceToFile: true,
  localBrowserLaunchOptions: {
    executablePath: chromium.executablePath(),
    headless: true,
    chromiumSandbox: false,
  },
});

const result = { completed: false, steps: 0, message: '', actions: [] };
const save = () => {
  fs.mkdirSync(env.E2E_AI_RESULTS, { recursive: true });
  fs.writeFileSync(path.join(env.E2E_AI_RESULTS, 'sweep.json'), JSON.stringify(result, null, 2));
};
// run-minutes ends the run with SIGTERM: keep the report so far (finally does not run on a signal).
process.once('SIGTERM', () => {
  result.message ||= 'stopped after run-minutes';
  save();
  process.exit(143);
});
try {
  await stagehand.init();
  const page = stagehand.context.pages()[0];
  await page.goto(target.href);
  // dom: the accessibility tree, no screenshot per step (Claude models default to hybrid).
  const agent = stagehand.agent({
    mode: 'dom',
    model: env.STAGEHAND_MODEL,
    systemPrompt:
      `You are testing the web application at ${target.origin} before a release. Stay on that origin. ` +
      'Never make a payment, delete data, invite users or change account settings. ' +
      'Report every error, dead end and unexpected piece of data you find, with the page URL.',
  });
  const run = await agent.execute({ instruction: env.SWEEP_PROMPT, maxSteps });
  result.completed = run.completed === true;
  result.message = String(run.message ?? '');
  result.actions = Array.isArray(run.actions) ? run.actions : [];
  result.steps = result.actions.length;
} catch (error) {
  // To the file only: an error can quote the model's reply.
  result.message = `sweep failed: ${error?.name ?? 'Error'}: ${error?.message ?? ''}`;
  process.exitCode = 1;
} finally {
  await stagehand.close().catch(() => {});
  save();
}
