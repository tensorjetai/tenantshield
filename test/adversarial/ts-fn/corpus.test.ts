/**
 * Adversarial corpus for the TS-FN rule family
 * (TS-FN-001 packages/rules/src/index.ts:1265-1276, TS-FN-002 packages/rules/src/index.ts:836-874).
 *
 * No database is required: each case ships the schema SQL a tenant would run (fixture.sql),
 * the CatalogSnapshot the catalog would derive from it (snapshot.json, validated against the
 * real catalog schema), and the TenantShield config that frames the scan. The scanner is
 * driven through `runStaticRules(snapshot, config)` (same approach as test/adversarial/ts-ft).
 *
 * Case kinds:
 *   control   - vulnerable shape the family MUST flag (a failure here is a harness bug/regression)
 *   precision - secure shape that MUST NOT be flagged
 *   evasion   - shape that leaks foreign data but is not flagged today; meta.want records the
 *               desired behaviour, so closing a gap makes the suite fail loudly ("GAP CLOSED")
 *               instead of silently passing forever.
 *
 * Run: pnpm vitest run --config test/adversarial/ts-fn/vitest.config.ts
 */
import { readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { catalogSnapshotSchema, type CatalogSnapshot } from '@tenantshield/catalog';
import { parseConfigYaml, type TenantShieldConfig } from '@tenantshield/config';
import { runStaticRules } from '@tenantshield/rules';
import {
  loadCaseDirs,
  loadCaseMeta,
  parseFixtureSearchPaths,
  readFixtureSql,
  snapshotSearchPath,
  sortFindings,
  type CaseMeta,
  type FnFinding,
} from './corpus.js';

interface LoadedCase {
  meta: CaseMeta;
  dir: string;
}

async function loadCases(): Promise<LoadedCase[]> {
  const slugs = await loadCaseDirs();
  if (slugs.length === 0) throw new Error('no cases discovered under test/adversarial/ts-fn/cases');
  return slugs.map((slug: string) => ({
    meta: loadCaseMeta(slug),
    dir: resolve(import.meta.dirname, 'cases', slug),
  }));
}

async function loadFixture(
  dir: string,
  meta: CaseMeta,
): Promise<{ snapshot: CatalogSnapshot; config: TenantShieldConfig }> {
  // Validate against the real catalog schema: a hand-written snapshot that drifts from
  // CatalogSnapshot must fail loudly instead of quietly exercising a different shape.
  const snapshot = catalogSnapshotSchema.parse(
    JSON.parse(await readFile(resolve(dir, meta.files.snapshot), 'utf8')),
  );
  const config = parseConfigYaml(await readFile(resolve(dir, meta.files.config), 'utf8'));
  return { snapshot, config };
}

function tsFnFindings(snapshot: CatalogSnapshot, config: TenantShieldConfig): FnFinding[] {
  return sortFindings(
    runStaticRules(snapshot, config)
      .filter((finding) => finding.ruleId.startsWith('TS-FN-'))
      .map((finding) => ({ ruleId: finding.ruleId, function: finding.function ?? '' })),
  );
}

const cases = await loadCases();

describe('fixture.sql <-> snapshot.json drift guard', () => {
  // Precedent: the ts-rls harness drift-guards fixture.sql against catalog.json. Here the
  // failure mode is narrower but the lesson is identical: ts-fn case 03 shipped a fixture
  // pinning `pg_catalog, pg_temp` while its snapshot had been re-pinned to `pg_catalog`,
  // so the control stayed green only through an unfaithful snapshot. Compare the fixture's
  // SET search_path elements against the snapshot proconfig for every captured function.
  // Fixture functions the snapshot never captured (unexposed-schema evasions) are skipped
  // on purpose — capture invisibility is the documented behaviour there.
  it('every fixture search_path pin matches the snapshot proconfig', async () => {
    for (const { meta, dir } of cases) {
      const slug = dir.slice(dir.lastIndexOf('/') + 1);
      const pins = parseFixtureSearchPaths(readFixtureSql(slug));
      const snapshot = catalogSnapshotSchema.parse(
        JSON.parse(await readFile(resolve(dir, meta.files.snapshot), 'utf8')),
      );
      const problems: string[] = [];
      for (const fn of snapshot.functions) {
        const pin = pins.find(
          (candidate) =>
            candidate.name === fn.name &&
            (candidate.schema === null || candidate.schema === fn.schema),
        );
        const fromSnapshot = snapshotSearchPath(fn.proconfig);
        if (!pin) {
          if (fromSnapshot) {
            problems.push(
              `${fn.schema}.${fn.name}: snapshot proconfig pins search_path=[${fromSnapshot.join(', ')}] but fixture.sql pins nothing`,
            );
          }
          continue;
        }
        if (JSON.stringify(pin.searchPath) !== JSON.stringify(fromSnapshot)) {
          problems.push(
            `${fn.schema}.${fn.name}: fixture search_path=[${(pin.searchPath ?? []).join(', ')}] snapshot proconfig=[${(fromSnapshot ?? []).join(', ')}]`,
          );
        }
      }
      expect(problems, `${slug} fixture<->snapshot drift`).toEqual([]);
    }
  });
});

describe('TS-FN adversarial corpus', () => {
  it('discovers the expected case counts', () => {
    const byKind = cases.reduce<Record<string, number>>((acc, item) => {
      acc[item.meta.kind] = (acc[item.meta.kind] ?? 0) + 1;
      return acc;
    }, {});
    expect(byKind).toEqual({ control: 4, evasion: 3, 'evasion-fixed': 3, precision: 3 });
  });

  for (const { meta, dir } of cases) {
    const slug = dir.slice(dir.lastIndexOf('/') + 1);
    const label = `${meta.id} ${meta.kind} ${slug}`;

    it(label, async () => {
      const { snapshot, config } = await loadFixture(dir, meta);
      const actual = tsFnFindings(snapshot, config);
      if (meta.want) {
        // Documented gap: pin today's (leaky) behaviour so the corpus stays a regression net;
        // the companion test below fails loudly once the rule starts flagging the shape.
        expect(actual, `GAP CLOSED for ${meta.id}: promote ${slug} to a control`).toEqual(
          meta.assert.findings,
        );
        return;
      }
      expect(actual).toEqual(meta.assert.findings);
    });

    const { gap: openGap, want: openWant } = meta;
    if (openGap && openWant) {
      it(`${meta.id} gap is still open (${openGap.class})`, async () => {
        const { snapshot, config } = await loadFixture(dir, meta);
        const actual = tsFnFindings(snapshot, config);
        const want = sortFindings(openWant.findings);
        const closed =
          actual.length === want.length &&
          actual.every((finding, index) => JSON.stringify(finding) === JSON.stringify(want[index]));
        if (closed) {
          throw new Error(
            `GAP CLOSED for ${meta.id}: ${openGap.desiredBehavior}. ` +
              `Promote ${slug} from evasion to control and update GAP-REPORT.md.`,
          );
        }
        expect(actual).toEqual(meta.assert.findings);
      });
    }
  }
});
