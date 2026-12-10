import base from '../../../vitest.config.js';
import { defineConfig, mergeConfig } from 'vitest/config';

const merged = mergeConfig(
  base,
  defineConfig({
    test: {
      include: ['test/adversarial/ts-storage/**/*.test.ts'],
      coverage: { enabled: false },
    },
  }),
);
// mergeConfig concatenates include arrays (root carries the monorepo glob); re-pin so this
// config only collects the TS-STORAGE corpus.
merged.test!.include = ['test/adversarial/ts-storage/**/*.test.ts'];

export default merged;