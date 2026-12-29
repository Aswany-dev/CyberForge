import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['apps/web/src/**/*.test.ts'],
    testTimeout: 15000,
    exclude: [
      '**/node_modules/**',
      '**/dist/**',
      '**/target/**',
      '**/src-tauri/**',
      '**/release-dist/**',
    ],
  },
});
