import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: ['test/**/*.test.js'],
    // Each file boots its own API on its own port against one in-memory MongoDB,
    // so they run one at a time rather than racing for the database.
    fileParallelism: false,
    testTimeout: 60000,
    hookTimeout: 60000,
  },
});
