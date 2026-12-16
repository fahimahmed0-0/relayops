import { defineConfig } from 'vitest/config';
import path from 'node:path';

export default defineConfig({
  resolve: {
    alias: {
      '@relayops/core': path.resolve(import.meta.dirname, 'packages/core/src/index.ts'),
      '@': path.resolve(import.meta.dirname, 'apps/web/src'),
    },
  },
  test: {
    environment: 'node',
    include: ['tests/**/*.test.ts'],
    testTimeout: 15000,
  },
});
