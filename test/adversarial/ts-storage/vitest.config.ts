import base from '../../../vitest.config.js';
import { defineConfig } from 'vitest/config';

// NOTE: mergeConfig() would CONCATENATE test.include arrays (root config carries the
// monorepo glob), re-running the whole suite. Spread `base` manually so this config only
// picks up the TS-STORAGE adversarial corpus.
export default defineConfig({
  ...base,
  test: {
    ...base.test,
    include: ['test/adversarial/ts-storage/**/*.test.ts'],
    coverage: { enabled: false },
  },
});
