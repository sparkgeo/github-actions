// Playwright config for the e2e-ai fixture. e2e-ai-playwright.yml runs the
// ai and tenant-isolation projects; both depend on setup, which signs the two
// test users in with plain Playwright and saves their storage state, so the
// specs never hand a password to Stagehand. The webServer entries start the notes app
// and, for CI, the mock Anthropic endpoint; a real run points BASE_URL at
// staging and ANTHROPIC_BASE_URL is unset.
import { defineConfig } from '@playwright/test';

const baseURL = process.env.BASE_URL || 'http://127.0.0.1:4173';
const mock = (process.env.ANTHROPIC_BASE_URL || '').startsWith('http://127.0.0.1:4174');

export default defineConfig({
  testDir: './tests',
  // One Stagehand browser at a time.
  workers: 1,
  reporter: 'list',
  use: { baseURL },
  projects: [
    // No trace here: a trace records what fill() typed, the password included.
    { name: 'setup', testMatch: /auth\.setup\.js/, use: { trace: 'off' } },
    { name: 'ai', testMatch: /ai\.spec\.js/, dependencies: ['setup'] },
    { name: 'tenant-isolation', testMatch: /tenant-isolation\.spec\.js/, dependencies: ['setup'] },
  ],
  webServer: [
    { command: 'node server.js', url: 'http://127.0.0.1:4173', reuseExistingServer: true, timeout: 30_000 },
    ...(mock ? [{ command: 'python3 -I ../../mock_anthropic.py --port 4174', url: 'http://127.0.0.1:4174/health', reuseExistingServer: true, timeout: 30_000 }] : []),
  ],
});
