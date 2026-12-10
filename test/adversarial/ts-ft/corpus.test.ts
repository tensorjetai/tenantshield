/**
 * Adversarial corpus for the TS-FT rule family (TS-FT-001, packages/rules/src/index.ts:1197-1201).
 *
 * No database is required: each case ships the schema SQL a tenant would run (fixture.sql,
 * human-readable documentation), the CatalogSnapshot the catalog would derive from it
 * (snapshot.json, validated against the real catalog schema), and the TenantShield config that
 * frames the scan. The scanner is driven through the unit-level entry point
 * `runStaticRules(snapshot, config)` (same approach as test/adversarial/ts-view).
 *
 * Case kinds:
 *   control   - vulnerable shape the family MUST flag (a failure here is a harness bug/regression)
 *   precision - secure shape that MUST NOT be flagged
 *   evasion   - shape that leaks foreign data but is not flagged today; `meta.json.want` records
 *               the desired behaviour, so closing a gap makes the suite fail loudly ("GAP CLOSED")
 *               instead of silently passing forever.
 *
 * Run: pnpm vitest run --config test/adversarial/ts-ft/vitest.config.ts
 */
import { readdir, readFile } from 'node:fs/promises';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { catalogSnapshotSchema, type CatalogSnapshot } from '@tenantshield/catalog';
import { parseConfigYaml, type TenantShieldConfig } from '@tenantshield/config';
import { runStaticRules } from '@tenantshield/rules';

const FAMILY = 'ts-ft';
const RULE_ID = 'TS-FT-001';
const CASE_ROOT = resolve(import.meta.dirname, 'cases');

type FtFinding = { table: string | undefined; role: string | null };

interface CaseMeta {
  family: string;
  id: string;
  kind: 'control' | 'evasion' | 'precision';
  rule: string;
  description: string;
  files: { schema: string; snapshot: string; config: string };
  /** Exact multiset of TS-FT-001 findings the CURRENT rule pack must produce for this case. */
  assert: { findings: FtFinding[] };
  /** Set when the case documents a gap: what the rule pack SHOULD produce once fixed. */
  want: { findings: FtFinding[] } | null;
  gap: {
    class: string;
    rootCause: string;
    currentBehavior: string;
    desiredBehavior: string;
  } | null;
}

interface LoadedCase {
  meta: CaseMeta;
  dir: string;
}

function byTable(a: FtFinding, b: FtFinding): number {
  return (a.table ?? '').localeCompare(b.table ?? '') || (a.role ?? '').localeCompare(b.role ?? '');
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
    // Fixtures must stay honest about their own family and rule declarations.
    expect(meta.family, `${name}/meta.json family`).toBe(FAMILY);
    expect(meta.rule, `${name}/meta.json rule`).toBe(RULE_ID);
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

function ftFindings(snapshot: CatalogSnapshot, config: TenantShieldConfig): FtFinding[] {
  return runStaticRules(snapshot, config)
    .filter((finding) => finding.ruleId === RULE_ID)
    .map((finding) => ({ table: finding.table, role: finding.role ?? null }))
    .sort(byTable);
}

const cases = await loadCases();

describe('TS-FT adversarial corpus', () => {
  it('discovers the expected case counts', () => {
    const byKind = cases.reduce<Record<string, number>>((acc, item) => {
      acc[item.meta.kind] = (acc[item.meta.kind] ?? 0) + 1;
      return acc;
    }, {});
    expect(byKind).toEqual({ control: 4, evasion: 6, precision: 2 });
  });

  for (const { meta, dir } of cases) {
    const slug = dir.slice(dir.lastIndexOf('/') + 1);
    const label = `${meta.id} ${meta.kind} ${slug}`;

    it(label, async () => {
      const { snapshot, config } = await loadFixture(dir, meta);
      const actual = ftFindings(snapshot, config);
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
        const actual = ftFindings(snapshot, config);
        const closed =
          actual.length === openWant.findings.length &&
          actual.every(
            (finding, index) =>
              JSON.stringify(finding) === JSON.stringify(openWant.findings.sort(byTable)[index]),
          );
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
