import base from '../../../vitest.config.js';
import { defineConfig } from 'vitest/config';

// NOTE: mergeConfig() would CONCATENATE test.include arrays, re-running the whole monorepo suite.
// Spread `base` manually so this config only picks up the TS-RLS adversarial corpus.
export default defineConfig({
  ...base,
  test: {
    ...base.test,
    include: ['test/adversarial/ts-rls/**/*.test.ts'],
    coverage: { enabled: false },
  },
});
