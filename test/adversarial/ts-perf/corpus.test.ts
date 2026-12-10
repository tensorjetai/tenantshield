import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { runStaticRules } from '@tenantshield/rules';
import type { CatalogSnapshot } from '@tenantshield/catalog';
import type { TenantShieldConfig } from '@tenantshield/config';

/**
 * Adversarial corpus for the TS-PERF rule family (TS-PERF-001, TS-PERF-002).
 *
 * Each case ships fixture.json (a minimal CatalogSnapshot + config) and meta.json
 * { family, kind, description, expected: { ruleIds, gap? } }. The suite asserts the exact
 * multiset of TS-PERF-* findings runStaticRules produces for every case:
 *   - control/precision mismatches fail (harness bug or rule regression),
 *   - evasion cases assert the *current* miss; when a gap is fixed the suite must be updated
 *     (flip expected.ruleIds and delete expected.gap) — see GAP-REPORT.md.
 */

const CASES_DIR = join(import.meta.dirname, 'cases');

type Meta = {
  family: string;
  kind: 'control' | 'evasion' | 'precision';
  description: string;
  expected: { ruleIds: string[]; gap?: string };
};

const caseIds = readdirSync(CASES_DIR).filter((entry) =>
  readdirSync(join(CASES_DIR, entry)).includes('fixture.json'),
);

function loadCase(id: string) {
  const dir = join(CASES_DIR, id);
  const meta: Meta = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8'));
  const fixture = JSON.parse(readFileSync(join(dir, 'fixture.json'), 'utf8')) as {
    config: TenantShieldConfig;
    snapshot: CatalogSnapshot;
  };
  return { meta, fixture };
}

describe('TS-PERF adversarial corpus', () => {
  it('discovers the full case list', () => {
    expect(caseIds.length).toBeGreaterThanOrEqual(12);
    const kinds = caseIds.map((id) => loadCase(id).meta.kind);
    expect(kinds.filter((k) => k === 'control').length).toBeGreaterThanOrEqual(4);
    expect(kinds.filter((k) => k === 'evasion').length).toBeGreaterThanOrEqual(6);
    expect(kinds.filter((k) => k === 'precision').length).toBeGreaterThanOrEqual(2);
  });

  for (const id of caseIds) {
    const { meta, fixture } = loadCase(id);
    it(`${id} (${meta.kind}): ${meta.description}`, () => {
      const findings = runStaticRules(fixture.snapshot, fixture.config);
      const perfIds = findings
        .map((finding) => finding.ruleId)
        .filter((ruleId) => ruleId.startsWith('TS-PERF-'))
        .sort();
      expect(perfIds).toEqual([...meta.expected.ruleIds].sort());
      if (meta.kind === 'evasion') {
        // Evasion cases document a known gap; meta.expected.gap carries the root cause.
        expect(meta.expected.gap, 'evasion case must document its root cause').toBeTruthy();
      }
    });
  }
});
