/**
 * Corpus-local vitest config, following the family-level approach of
 * test/adversarial/ts-rls/vitest.config.ts: merge the root config (which carries the
 * @tenantshield/* aliases) and narrow the include to this family's tests only.
 *
 * mergeConfig concatenates include arrays, so the merged include is re-pinned after the
 * merge; without this the run would collect the whole packages/apps suite as well.
 *
 * Run: pnpm vitest run --config test/adversarial/ts-ft/vitest.config.ts
 */
import base from '../../../vitest.config.js';
import { defineConfig, mergeConfig } from 'vitest/config';

const merged = mergeConfig(
  base,
  defineConfig({
    test: {
      include: ['test/adversarial/ts-ft/**/*.test.ts'],
      coverage: { enabled: false },
    },
  }),
);
merged.test!.include = ['test/adversarial/ts-ft/**/*.test.ts'];

export default merged;
