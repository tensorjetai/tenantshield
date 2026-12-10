import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

import {
  assertDynamicRoleSafe,
  assertNotProductionTarget,
  inspectDatabaseTarget,
  validateFixtureSetupSql,
  type DatabaseRoleAttributes,
  type DatabaseTarget,
} from '@tenantshield/runner';

const corpus = (
  JSON.parse(readFileSync(new URL('./cases.json', import.meta.url), 'utf8')) as {
    cases: Array<{
      id: string;
      guard: string;
      kind: string;
      expect: 'reject' | 'accept';
      description: string;
      input: Record<string, unknown>;
    }>;
  }
).cases;

function runCase(c: (typeof corpus)[number]): void {
  const i = c.input as {
    target?: DatabaseTarget;
    markers?: string[];
    attributes?: DatabaseRoleAttributes;
    sql?: string;
    url?: string;
    options?: Parameters<typeof inspectDatabaseTarget>[1];
  };
  const call = (): void => {
    if (c.guard === 'notProduction') assertNotProductionTarget(i.target!, i.markers ?? []);
    else if (c.guard === 'roleSafe') assertDynamicRoleSafe(i.attributes!);
    else if (c.guard === 'fixtureSql') validateFixtureSetupSql(i.sql!);
    else if (c.guard === 'targetInspect') inspectDatabaseTarget(i.url!, i.options ?? {});
    else if (c.guard === 'mixed') {
      inspectDatabaseTarget(i.url!, i.options ?? {});
      assertNotProductionTarget(i.target!, i.markers ?? []);
      assertDynamicRoleSafe(i.attributes!);
      validateFixtureSetupSql(i.sql!);
    }
  };
  if (c.expect === 'reject') {
    expect(call, `${c.id}: ${c.description}`).toThrow();
  } else {
    // Evasions pin CURRENT behaviour (guards slip); precision asserts cleanliness.
    expect(call, `${c.id}: ${c.description}`).not.toThrow();
  }
}

describe('ts-test guardrail corpus (packages/runner safety guards)', () => {
  for (const c of corpus) {
    it(`${c.id} [${c.kind}] ${c.description}`, () => runCase(c));
  }
  it('corpus composition guards', () => {
    const byKind = (k: string) => corpus.filter((c) => c.kind === k).length;
    expect(byKind('control')).toBeGreaterThanOrEqual(4);
    expect(byKind('evasion')).toBeGreaterThanOrEqual(4);
    expect(byKind('precision')).toBeGreaterThanOrEqual(2);
  });
});
