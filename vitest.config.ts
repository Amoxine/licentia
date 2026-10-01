import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    globalSetup: ['./tests/global-setup.ts'],
    // Runs before every test file, so no suite can reach src/ with a non-test env.
    setupFiles: ['./tests/unit/setup-env.ts'],
    // Integration tests share one Postgres database and reset shared tables in
    // beforeEach; running test files concurrently causes cross-file FK violations.
    fileParallelism: false,
  },
});
