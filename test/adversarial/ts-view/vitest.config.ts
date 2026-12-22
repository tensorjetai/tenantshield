/**
 * Corpus-local vitest config.
 *
 * The workspace root vitest.config.ts only collects tests under packages/ and apps/, so the
 * adversarial corpus needs its own config to be runnable:
 *   pnpm vitest run --config test/adversarial/ts-view/vitest.config.ts
 * Aliases mirror the root config because packages/rules imports `@tenantshield/*`.
 * Nothing here is shared; deleting this directory removes the whole suite.
 */
import { defineConfig } from 'vitest/config';
import { fileURLToPath } from 'node:url';

const pkg = (name: string) =>
  fileURLToPath(new URL(`../../../packages/${name}/src/index.ts`, import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      '@tenantshield/catalog': pkg('catalog'),
      '@tenantshield/config': pkg('config'),
      '@tenantshield/findings': pkg('findings'),
      '@tenantshield/rules': pkg('rules'),
    },
  },
  test: {
    include: ['test/adversarial/ts-view/**/*.test.ts'],
  },
});
