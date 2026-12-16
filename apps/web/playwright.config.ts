import { defineConfig } from '@playwright/test';

export default defineConfig({
  testDir: '../../tests/e2e',
  fullyParallel: false,
  workers: 1,
  timeout: 45_000,
  use: {
    baseURL: 'http://127.0.0.1:3099',
    trace: 'on-first-retry',
  },
  webServer: {
    command: 'npm run start -- --port 3099',
    cwd: import.meta.dirname,
    url: 'http://127.0.0.1:3099/api/health',
    reuseExistingServer: false,
    timeout: 60_000,
  },
});
