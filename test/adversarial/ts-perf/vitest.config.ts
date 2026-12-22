import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

// Standalone config (does not merge the root include list, unlike the ts-rls scaffold) so
// `vitest run --config test/adversarial/ts-perf/vitest.config.ts` executes only this corpus.
export default defineConfig({
  resolve: {
    alias: {
      '@tenantshield/catalog': fileURLToPath(
        new URL('../../../packages/catalog/src/index.ts', import.meta.url),
      ),
      '@tenantshield/config': fileURLToPath(
        new URL('../../../packages/config/src/index.ts', import.meta.url),
      ),
      '@tenantshield/findings': fileURLToPath(
        new URL('../../../packages/findings/src/index.ts', import.meta.url),
      ),
      '@tenantshield/rules': fileURLToPath(
        new URL('../../../packages/rules/src/index.ts', import.meta.url),
      ),
    },
  },
  test: {
    include: ['test/adversarial/ts-perf/**/*.test.ts'],
    coverage: { enabled: false },
  },
});
