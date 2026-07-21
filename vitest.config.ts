import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    // Integration tests share one Postgres database and reset shared tables in
    // beforeEach; running test files concurrently causes cross-file FK violations.
    fileParallelism: false,
  },
});
