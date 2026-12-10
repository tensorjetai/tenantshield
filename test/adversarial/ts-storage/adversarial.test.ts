/**
 * Adversarial corpus for the TS-STORAGE rule family (TS-STORAGE-001).
 *
 * Each case under fixtures/<case-id>/ contains:
 *   - meta.json    { family, kind, description }
 *   - fixture.sql  the SQL shape the case documents
 *   - snapshot.json a CatalogSnapshot fed straight into runStaticRules
 *
 * Expectations by kind:
 *   - control:   vulnerable shape the rule MUST catch (failure = regression in the rule)
 *   - precision: secure shape that must NOT fire (failure = false positive regression)
 *   - evasion:   vulnerable shape that currently EVades the rule; we assert the current
 *                (buggy) behavior so a future fix is intentional. Root causes and suggested
 *                fixes live in GAP-REPORT.md.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { catalogSnapshotSchema, type CatalogSnapshot } from '@tenantshield/catalog';
import type { TenantShieldConfig } from '@tenantshield/config';
import { runStaticRules } from '@tenantshield/rules';
import { describe, expect, it } from 'vitest';

const RULE_ID = 'TS-STORAGE-001';
const FIXTURES = resolve(import.meta.dirname, 'fixtures');
// TS-STORAGE-001 never consults config; an empty resource map is sufficient.
const CONFIG = { resources: {} } as unknown as TenantShieldConfig;

interface Meta {
  family: string;
  kind: 'control' | 'evasion' | 'evasion-fixed' | 'precision';
  description: string;
  expected?: { ruleIds: string[]; note?: string };
}

function loadCases() {
  const dirs = readdirSync(FIXTURES).filter((name) =>
    readdirSync(resolve(FIXTURES, name)).includes('meta.json'),
  );
  return dirs.map((name) => {
    const dir = resolve(FIXTURES, name);
    const meta = JSON.parse(readFileSync(resolve(dir, 'meta.json'), 'utf8')) as Meta;
    const snapshot = catalogSnapshotSchema.parse(
      JSON.parse(readFileSync(resolve(dir, 'snapshot.json'), 'utf8')),
    );
    return { name, meta, snapshot };
  });
}

function storageFindings(snapshot: CatalogSnapshot) {
  return runStaticRules(snapshot, CONFIG).filter((f) => f.ruleId === RULE_ID);
}

const cases = loadCases();

describe('TS-STORAGE adversarial corpus', () => {
  it('discovers a full corpus (>=4 control, >=6 evasion, >=2 precision)', () => {
    const byKind: Record<'control' | 'evasion' | 'evasion-fixed' | 'precision', number> = {
      control: 0,
      evasion: 0,
      'evasion-fixed': 0,
      precision: 0,
    };
    for (const c of cases) {
      expect(c.meta.family, `${c.name} family`).toBe('TS-STORAGE');
      byKind[c.meta.kind] += 1;
    }
    expect(byKind.control).toBeGreaterThanOrEqual(4);
    const adversarial = cases.filter(
      (c) => c.meta.kind === 'evasion' || c.meta.kind === 'evasion-fixed',
    ).length;
    expect(adversarial).toBeGreaterThanOrEqual(6);
    expect(byKind.precision).toBeGreaterThanOrEqual(2);
  });

  for (const c of cases.filter((c) => c.meta.kind === 'control')) {
    it(`control: ${c.name} — ${c.meta.description}`, () => {
      const findings = storageFindings(c.snapshot);
      // Failure here means TS-STORAGE-001 stopped catching a known-vulnerable shape:
      // treat as a rule regression, not a harness problem.
      expect(findings.length, `expected TS-STORAGE-001 to fire on ${c.name}`).toBeGreaterThan(0);
    });
  }

  for (const c of cases.filter((c) => c.meta.kind === 'precision')) {
    it(`precision: ${c.name} — ${c.meta.description}`, () => {
      const findings = storageFindings(c.snapshot);
      expect(findings, `expected no TS-STORAGE-001 false positive on ${c.name}`).toHaveLength(0);
    });
  }

  for (const c of cases.filter((c) => c.meta.kind === 'evasion-fixed')) {
    it(`evasion-fixed: ${c.name} — ${c.meta.description}`, () => {
      const findings = storageFindings(c.snapshot);
      const actual = [...new Set(findings.map((finding) => finding.ruleId))].sort();
      expect(actual, `${c.name} should now fire TS-STORAGE-001`).toEqual(
        [...(c.meta.expected?.ruleIds ?? ['TS-STORAGE-001'])].sort(),
      );
    });
  }

  for (const c of cases.filter((c) => c.meta.kind === 'evasion')) {
    it(`evasion (current behavior): ${c.name} — ${c.meta.description}`, () => {
      const findings = storageFindings(c.snapshot);
      // CURRENT BEHAVIOR: TS-STORAGE-001 misses this vulnerable shape.
      // Root cause per case is documented in GAP-REPORT.md; the dominant gap is
      // isStoragePolicyScoped (packages/rules/src/index.ts:931-940) accepting any
      // REQUEST_IDENTITY_PATTERN / storage.foldername occurrence as a tenant
      // boundary, without verifying it is correlated to the object row.
      // If this assertion starts failing, the rule was fixed — good news: update
      // the case kind to "control" and refresh GAP-REPORT.md.
      expect(findings, `${c.name} currently evades TS-STORAGE-001`).toHaveLength(0);
    });
  }
});
