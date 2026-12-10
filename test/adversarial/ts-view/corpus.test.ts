/**
 * Adversarial corpus for the TS-VIEW rule family (TS-VIEW-001).
 *
 * No database is required: each case ships the schema SQL a tenant would run plus the
 * CatalogSnapshot the catalog would derive from it, and the scanner is driven through the
 * unit-level entry point `runStaticRules(snapshot, config)` (same approach as
 * packages/rules/src/static/static-rules.test.ts).
 *
 * Case kinds:
 *   control   - vulnerable shape the family MUST flag (a failure here is a harness bug/regression)
 *   precision - secure shape that MUST NOT be flagged
 *   evasion   - shape that leaks but is not flagged today; `meta.json.want` records the desired
 *               behaviour, so closing a gap makes this test fail loudly ("GAP CLOSED") instead of
 *               silently passing forever.
 *
 * Run: pnpm vitest run --config test/adversarial/ts-view/vitest.config.ts
 */
import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { catalogSnapshotSchema, type CatalogSnapshot } from '@tenantshield/catalog';
import { parseConfigYaml, type TenantShieldConfig } from '@tenantshield/config';
import { runStaticRules } from '@tenantshield/rules';

const FAMILY = 'ts-view';
const RULE_ID = 'TS-VIEW-001';
const CASE_ROOT = import.meta.dirname;

interface Expectation {
  ruleIds: string[];
  views?: string[];
  count?: number;
}

interface CaseMeta {
  family: string;
  id: string;
  kind: 'control' | 'evasion' | 'precision';
  ruleFamily: string;
  description: string;
  files: { schema: string; snapshot: string; config: string };
  assert: Expectation;
  want: Expectation | null;
  gap: {
    class: string;
    rootCause: string;
    currentBehavior: string;
    desiredBehavior: string;
    verification?: string;
  } | null;
}

interface LoadedCase {
  meta: CaseMeta;
  dir: string;
}

async function loadCases(): Promise<LoadedCase[]> {
  const entries = (await readdir(CASE_ROOT, { withFileTypes: true }))
    .filter((entry) => entry.isDirectory() && /^\d\d-/.test(entry.name))
    .map((entry) => entry.name)
    .sort();
  const loaded: LoadedCase[] = [];
  for (const name of entries) {
    const dir = resolve(CASE_ROOT, name);
    const meta = JSON.parse(await readFile(resolve(dir, 'meta.json'), 'utf8')) as CaseMeta;
    // Fixtures must stay honest about their own family declaration.
    expect(meta.family, `${name}/meta.json family`).toBe(FAMILY);
    expect(meta.ruleFamily, `${name}/meta.json ruleFamily`).toBe(RULE_ID);
    loaded.push({ meta, dir });
  }
  if (loaded.length === 0) throw new Error(`no cases discovered under ${CASE_ROOT}`);
  return loaded;
}

async function loadFixture(
  caseRoot: string,
  meta: CaseMeta,
): Promise<{ snapshot: CatalogSnapshot; config: TenantShieldConfig }> {
  const snapshotPath = resolve(caseRoot, meta.files.snapshot);
  // Validate against the real catalog schema: a hand-written snapshot that drifts from
  // CatalogSnapshot must fail loudly instead of quietly exercising a different shape.
  const snapshot = catalogSnapshotSchema.parse(
    JSON.parse(await readFile(snapshotPath, 'utf8')),
  ) as CatalogSnapshot;
  const config = parseConfigYaml(await readFile(resolve(caseRoot, meta.files.config), 'utf8'));
  return { snapshot, config };
}

function viewFindings(snapshot: CatalogSnapshot, config: TenantShieldConfig) {
  return runStaticRules(snapshot, config)
    .filter((finding) => finding.ruleId === RULE_ID)
    .map((finding) => ({ ruleId: finding.ruleId, view: finding.table, role: finding.role }))
    .sort(
      (a, b) =>
        (a.view ?? '').localeCompare(b.view ?? '') || (a.role ?? '').localeCompare(b.role ?? ''),
    );
}

function matches(actual: ReturnType<typeof viewFindings>, expected: Expectation): boolean {
  if (actual.length !== expected.ruleIds.length) return false;
  if (expected.count !== undefined && actual.length !== expected.count) return false;
  if (
    expected.views &&
    JSON.stringify([...new Set(actual.map((f) => f.view))].sort()) !==
      JSON.stringify([...expected.views].sort())
  ) {
    return false;
  }
  return (
    JSON.stringify(actual.map((f) => f.ruleId)) === JSON.stringify([...expected.ruleIds].sort())
  );
}

function expectFindings(actual: ReturnType<typeof viewFindings>, expected: Expectation): void {
  expect(actual.map((finding) => finding.ruleId)).toEqual(expected.ruleIds);
  if (expected.views) {
    expect([...new Set(actual.map((finding) => finding.view))].sort()).toEqual(
      [...expected.views].sort(),
    );
  }
  if (expected.count !== undefined) expect(actual).toHaveLength(expected.count);
}

const cases = await loadCases();

describe('TS-VIEW adversarial corpus', () => {
  it('discovers the expected case counts', () => {
    const byKind = cases.reduce<Record<string, number>>((acc, item) => {
      acc[item.meta.kind] = (acc[item.meta.kind] ?? 0) + 1;
      return acc;
    }, {});
    expect(byKind).toEqual({ control: 6, evasion: 6, precision: 5 });
  });

  for (const { meta, dir } of cases) {
    const label = `${meta.id} ${meta.kind} ${dir.slice(dir.lastIndexOf('/') + 1)}`;

    it(label, async () => {
      const { snapshot, config } = await loadFixture(dir, meta);
      const actual = viewFindings(snapshot, config);

      if (meta.want && !matches(actual, meta.want)) {
        // Documented gap: pin today's (leaky) behaviour so the corpus stays a regression net.
        expectFindings(actual, meta.assert);
        return;
      }

      expectFindings(actual, meta.assert);
    });

    if (meta.gap) {
      it(`${meta.id} gap is still open (${meta.gap.class})`, async () => {
        const { snapshot, config } = await loadFixture(dir, meta);
        const actual = viewFindings(snapshot, config);
        if (meta.want && matches(actual, meta.want)) {
          throw new Error(
            `GAP CLOSED for ${meta.id}: ${meta.gap?.desiredBehavior ?? 'see GAP-REPORT'}. ` +
              `Promote ${dir.slice(dir.lastIndexOf('/') + 1)} from evasion to control and update GAP-REPORT.md.`,
          );
        }
        expect(actual.map((finding) => finding.ruleId)).toEqual(meta.assert.ruleIds);
      });
    }
  }
});
