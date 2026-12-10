/**
 * TS-RLS adversarial corpus suite.
 *
 * Run: npx vitest run --config test/adversarial/ts-rls/vitest.config.ts
 *
 * Three layers:
 *  1. meta guards   -- case counts and kinds meet the corpus contract (>=4 controls, >=6 evasions, >=2 precision)
 *  2. drift guard   -- fixture.sql (human artefact) agrees with catalog.json (rule input) on RLS state,
 *                      grants and policies, so the recall table cannot silently skew
 *  3. rule execution-- runStaticRules output filtered to TS-RLS-* must equal meta.expected.ruleIds:
 *       control   -> the vulnerable shape MUST be caught (failure = rule regression or harness bug)
 *       precision -> nothing may fire (failure = false positive)
 *       evasion   -> asserts the CURRENT evading behaviour, documenting the gap in meta.expected.gap.
 *                    If a rule is fixed, this test fails on purpose: flip the case to kind "control"
 *                    and move expected.ruleIds accordingly.
 */

import { describe, expect, it } from 'vitest';
import { runStaticRules } from '@tenantshield/rules';
import {
  baseConfig,
  buildSnapshot,
  loadCase,
  loadCaseDirs,
  normalizeForDrift,
  parseFixtureSql,
  rlsFindings,
  type CaseMeta,
  type FixtureFacts,
} from './corpus.js';
import type { CatalogTable } from '@tenantshield/catalog';

const slugs = await loadCaseDirs();
const loaded = new Map(slugs.map((slug) => [slug, loadCase(slug)]));
const metaOf = (slug: string): CaseMeta => loaded.get(slug)!.meta;

const uniqueSorted = (ids: readonly string[]) => [...new Set(ids)].sort();

function actualRuleIds(slug: string): string[] {
  const { catalog } = loaded.get(slug)!;
  const findings = runStaticRules(buildSnapshot(catalog), baseConfig);
  return uniqueSorted(rlsFindings(findings.map((finding) => finding.ruleId)));
}

/* ------------------------------------------------------------- 1. meta guards */

describe('corpus meta', () => {
  it('meets the case-count contract', () => {
    const kinds = slugs.map((slug) => metaOf(slug).kind);
    expect(kinds.filter((kind) => kind === 'control').length).toBeGreaterThanOrEqual(4);
    expect(
      kinds.filter((kind) => kind === 'evasion' || kind === 'evasion-fixed').length,
    ).toBeGreaterThanOrEqual(6);
    expect(kinds.filter((kind) => kind === 'precision').length).toBeGreaterThanOrEqual(2);
  });

  it('every case declares family, kind, rule and expectations', () => {
    for (const slug of slugs) {
      const meta = metaOf(slug);
      expect(meta.family, slug).toBe('ts-rls');
      expect(meta.rule, slug).toMatch(/^TS-RLS-\d{3}$/);
      expect(Array.isArray(meta.expected.ruleIds), slug).toBe(true);
      if (meta.kind === 'evasion')
        expect(meta.expected.gap, `${slug} must document its gap`).toBeTruthy();
      if (meta.kind === 'control') expect(meta.expected.ruleIds, slug).toContain(meta.rule);
    }
  });
});

/* ------------------------------------------------------------- 2. drift guard */

function driftReport(parsed: FixtureFacts, catalogTables: CatalogTable[]): string[] {
  const problems: string[] = [];
  const byKey = new Map(catalogTables.map((table) => [`${table.schema}.${table.name}`, table]));
  const seen = new Set<string>();
  for (const fixture of parsed.tables) {
    const key = `${fixture.schema}.${fixture.name}`;
    seen.add(key);
    const catalog = byKey.get(key);
    if (!catalog) {
      problems.push(`${key}: present in fixture.sql but missing from catalog.json`);
      continue;
    }
    if (catalog.rlsEnabled !== fixture.rlsEnabled) {
      problems.push(
        `${key}: rlsEnabled fixture=${fixture.rlsEnabled} catalog=${catalog.rlsEnabled}`,
      );
    }
    const fixtureGrants = fixture.grants
      .map((entry) => `${entry.role}:${[...entry.privileges].sort().join(',')}`)
      .sort();
    const catalogGrants = catalog.grants
      .map((entry) => `${entry.role}:${[...entry.privileges].sort().join(',')}`)
      .sort();
    expect(fixtureGrants, `${key} grants`).toEqual(catalogGrants);
    const fixturePolicies = fixture.policies
      .map((entry) => ({
        name: entry.name,
        command: entry.command,
        roles: [...entry.roles].sort(),
        using: normalizeForDrift(entry.using),
        check: normalizeForDrift(entry.check),
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
    const catalogPolicies = catalog.policies
      .map((entry) => ({
        name: entry.name.toLowerCase(),
        command: entry.command,
        roles: [...entry.roles].sort(),
        using: normalizeForDrift(entry.usingExpression),
        check: normalizeForDrift(entry.checkExpression),
      }))
      .sort((a, b) => a.name.localeCompare(b.name));
    expect(fixturePolicies, `${key} policies`).toEqual(catalogPolicies);
  }
  for (const key of byKey.keys()) {
    if (!seen.has(key))
      problems.push(`${key}: present in catalog.json but missing from fixture.sql`);
  }
  return problems;
}

describe('fixture.sql <-> catalog.json drift guard', () => {
  it('every fixture matches its catalog mirror', () => {
    for (const slug of slugs) {
      const { sql, catalog } = loaded.get(slug)!;
      const parsed = parseFixtureSql(sql);
      expect(parsed.tables.length, `${slug}: parsed table count`).toBe(catalog.tables.length);
      expect(driftReport(parsed, catalog.tables), slug).toEqual([]);
    }
  });
});

/* ------------------------------------------------------------- 3. rule execution */

describe('TS-RLS rule execution', () => {
  for (const slug of slugs) {
    const meta = metaOf(slug);
    it(`${slug} [${meta.kind}] ${meta.rule}: ${meta.description}`, () => {
      const actual = actualRuleIds(slug);
      const expected = uniqueSorted(meta.expected.ruleIds);
      if (meta.kind === 'evasion') {
        // Documents a known gap (root cause in meta.expected.gap and GAP-REPORT.md). The rule pack
        // currently MISSES this vulnerable shape; the assertion pins today's behaviour so a silent
        // change is noticed. When the gap is fixed this test fails on purpose -> promote the case.
        expect(actual, `${slug} expected to evade (gap documented)`).toEqual([]);
      } else {
        expect(actual, slug).toEqual(expected);
      }
    });
  }
});
