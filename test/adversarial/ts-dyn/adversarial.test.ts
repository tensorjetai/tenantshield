/**
 * Adversarial corpus for the TS-DYN dynamic rule family
 * (TS-DYN-SELECT / INSERT / UPDATE / DELETE / SUBQUERY, plus the dynamic
 * safety checks in packages/runner/src/index.ts).
 *
 * Each case under cases/<case-id>/ contains:
 *   - meta.json    { family, kind, description }
 *   - fixture.json the simulated database shape (rows, policy strategy,
 *                  config flags) and the expectations for the case kind
 *
 * The runner is driven through a fake DynamicSqlClient (harness/fake-db.ts)
 * that simulates PostgreSQL RLS: no live database is required.
 *
 * Expectations by kind:
 *   - control:   vulnerable shape the dynamic suite MUST report (failure =
 *                regression in the runner's detection logic)
 *   - precision: secure shape that must NOT produce findings (failure =
 *                false-positive regression)
 *   - evasion:   vulnerable shape that currently EVades detection; we assert
 *                the current behavior so a future fix is intentional. Root
 *                causes and fixes live in GAP-REPORT.md.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import type { CatalogSnapshot } from '@tenantshield/catalog';
import type { TenantShieldConfig } from '@tenantshield/config';
import {
  DatabaseSafetyError,
  FixtureSetupError,
  establishIdentity,
  runDynamicTests,
  validateFixtureSetupSql,
  type DynamicIdentity,
} from '@tenantshield/runner';
import { describe, expect, it } from 'vitest';
import { makeFakeDb, type FakeRow } from './harness/fake-db.js';

const FIXTURES = resolve(import.meta.dirname, 'cases');

interface Meta {
  family: string;
  kind: 'control' | 'evasion' | 'precision';
  description: string;
}

interface Fixture {
  check: 'dynamic-run' | 'establish-identity' | 'fixture-sql' | 'identity-ok';
  strategy?: string;
  testOperations?: string[];
  dualMember?: boolean;
  publicResource?: boolean;
  rows?: Record<string, Record<string, FakeRow>>;
  roleAttrs?: { isSuperuser?: boolean; canBypassRls?: boolean };
  sql?: string[];
  expect?: {
    ruleIds?: string[];
    skippedScenarios?: string[];
    skippedPlainCross?: boolean;
    hasErrorCase?: boolean;
    complete?: boolean;
    caseCount?: number;
  };
}

interface Case {
  name: string;
  meta: Meta;
  fixture: Fixture;
}

function loadCases(): Case[] {
  return readdirSync(FIXTURES)
    .filter((name) => readdirSync(resolve(FIXTURES, name)).includes('meta.json'))
    .map((name) => ({
      name,
      meta: JSON.parse(readFileSync(resolve(FIXTURES, name, 'meta.json'), 'utf8')) as Meta,
      fixture: JSON.parse(readFileSync(resolve(FIXTURES, name, 'fixture.json'), 'utf8')) as Fixture,
    }));
}

const OWNER_ID = '11111111-1111-1111-1111-111111111111';
const FOREIGN_ID = '22222222-2222-2222-2222-222222222222';
const DUAL_ID = '33333333-3333-3333-3333-333333333333';
const TABLE = 'public.projects';

function buildConfig(fixture: Fixture): TenantShieldConfig {
  const identities: Record<
    string,
    { role: 'authenticated'; userId: string; claims: Record<string, unknown> }
  > = {
    owner: { role: 'authenticated', userId: OWNER_ID, claims: { org_id: 'tenant-owner' } },
    foreign: { role: 'authenticated', userId: FOREIGN_ID, claims: { org_id: 'tenant-foreign' } },
  };
  if (fixture.dualMember)
    identities['dual'] = {
      role: 'authenticated',
      userId: DUAL_ID,
      claims: { org_id: 'tenant-owner' },
    };
  return {
    identities,
    resources: {
      projects: {
        schema: 'public',
        tenantColumn: 'org_id',
        primaryKey: ['id'],
        ownerIdentity: 'owner',
        foreignIdentity: 'foreign',
        ...(fixture.dualMember ? { dualMemberIdentity: 'dual' } : {}),
        testOperations: fixture.testOperations ?? ['select', 'insert', 'update', 'delete'],
        ...(fixture.publicResource ? { public: true } : {}),
      },
    },
  } as unknown as TenantShieldConfig;
}

function buildSnapshot(): CatalogSnapshot {
  return {
    version: 1,
    database: {
      name: 'test',
      serverVersion: '16.0',
      currentRole: 'postgres',
      isSuperuser: false,
      canBypassRls: false,
    },
    schemas: ['public'],
    tables: [
      {
        schema: 'public',
        name: 'projects',
        rlsEnabled: true,
        rlsForced: false,
        columns: [
          { name: 'id', dataType: 'uuid', ordinal: 1, isNullable: false },
          { name: 'org_id', dataType: 'text', ordinal: 2, isNullable: false },
          { name: 'name', dataType: 'text', ordinal: 3, isNullable: true },
        ],
        primaryKey: ['id'],
        foreignKeys: [],
        grants: [],
        policies: [],
      },
    ],
    views: [],
    functions: [],
  } as unknown as CatalogSnapshot;
}

function defaultRows(): Record<string, Record<string, FakeRow>> {
  return {
    [TABLE]: {
      owner: {
        id: 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa',
        org_id: 'tenant-owner',
        name: 'owner row',
      },
      foreign: {
        id: 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb',
        org_id: 'tenant-foreign',
        name: 'foreign row',
      },
    },
  };
}

async function runDynamic(fixture: Fixture) {
  const db = makeFakeDb({
    tenantColumn: 'org_id',
    primaryKey: ['id'],
    rows: fixture.rows ?? defaultRows(),
    strategy: fixture.strategy ?? 'scoped',
    foreignUserId: FOREIGN_ID,
    dualUserId: fixture.dualMember ? DUAL_ID : undefined,
  });
  return runDynamicTests(db, buildConfig(fixture), buildSnapshot());
}

const cases = loadCases();

describe('TS-DYN adversarial corpus', () => {
  it('discovers a full corpus (>=4 control, >=2 evasion, >=2 precision)', () => {
    const byKind = { control: 0, evasion: 0, precision: 0 };
    for (const c of cases) {
      expect(c.meta.family, `${c.name} family`).toBe('TS-DYN');
      byKind[c.meta.kind] += 1;
    }
    expect(byKind.control).toBeGreaterThanOrEqual(4);
    // Evasion floor tracks the remaining unfixed gaps (G3, G4 as of wave-2b);
    // fixed gaps are promoted to controls per the promote-on-fix contract.
    expect(byKind.evasion).toBeGreaterThanOrEqual(2);
    expect(byKind.precision).toBeGreaterThanOrEqual(2);
  });

  for (const c of cases) {
    if (c.meta.kind === 'control') {
      it(`control: ${c.name} — ${c.meta.description}`, async () => {
        // Failure here means the dynamic suite stopped catching a known-vulnerable
        // shape: treat as a runner regression, not a harness problem.
        if (c.fixture.check === 'dynamic-run') {
          const result = await runDynamic(c.fixture);
          const ruleIds = result.findings.map((f) => f.ruleId);
          expect(ruleIds.length, `expected findings on ${c.name}`).toBeGreaterThan(0);
          for (const ruleId of c.fixture.expect?.ruleIds ?? [])
            expect(ruleIds, `${c.name} missing ${ruleId}`).toContain(ruleId);
        } else if (c.fixture.check === 'establish-identity') {
          const db = makeFakeDb({
            tenantColumn: 'org_id',
            primaryKey: ['id'],
            rows: defaultRows(),
            strategy: 'scoped',
            ...(c.fixture.roleAttrs?.isSuperuser !== undefined
              ? { isSuperuser: c.fixture.roleAttrs.isSuperuser }
              : {}),
            ...(c.fixture.roleAttrs?.canBypassRls !== undefined
              ? { canBypassRls: c.fixture.roleAttrs.canBypassRls }
              : {}),
          });
          const identity: DynamicIdentity = {
            role: 'authenticated',
            userId: OWNER_ID,
            claims: { org_id: 'tenant-owner' },
          };
          await expect(establishIdentity(db, identity)).rejects.toBeInstanceOf(DatabaseSafetyError);
        } else {
          // fixture-sql
          for (const sql of c.fixture.sql ?? [])
            expect(() => validateFixtureSetupSql(sql), sql).toThrow(FixtureSetupError);
        }
      });
    }

    if (c.meta.kind === 'precision') {
      it(`precision: ${c.name} — ${c.meta.description}`, async () => {
        if (c.fixture.check === 'dynamic-run') {
          const result = await runDynamic(c.fixture);
          expect(result.findings, `expected no findings on ${c.name}`).toHaveLength(0);
          if (c.fixture.expect?.complete) expect(result.complete, c.name).toBe(true);
        } else if (c.fixture.check === 'identity-ok') {
          const db = makeFakeDb({
            tenantColumn: 'org_id',
            primaryKey: ['id'],
            rows: defaultRows(),
            strategy: 'scoped',
          });
          const identity: DynamicIdentity = {
            role: 'authenticated',
            userId: OWNER_ID,
            claims: { org_id: 'tenant-owner' },
          };
          await expect(establishIdentity(db, identity)).resolves.toBeUndefined();
        } else {
          for (const sql of c.fixture.sql ?? [])
            expect(() => validateFixtureSetupSql(sql), sql).not.toThrow();
        }
      });
    }

    if (c.meta.kind === 'evasion') {
      it(`evasion (current behavior): ${c.name} — ${c.meta.description}`, async () => {
        // CURRENT BEHAVIOR: the dynamic suite misses this vulnerable shape.
        // Root cause per case is documented in GAP-REPORT.md. If this assertion
        // starts failing, the runner was fixed — good news: promote the case to
        // "control" (add expect.ruleIds) and refresh GAP-REPORT.md.
        const result = await runDynamic(c.fixture);
        expect(result.findings, `${c.name} currently evades TS-DYN`).toHaveLength(0);
        for (const scenario of c.fixture.expect?.skippedScenarios ?? []) {
          const skipped = result.cases.filter(
            (entry) => entry.scenario === scenario && entry.status === 'skipped',
          );
          expect(skipped.length, `${c.name} expected skipped ${scenario}`).toBeGreaterThan(0);
        }
        if (c.fixture.expect?.skippedPlainCross) {
          // The plain cross probe is skipped without a scenario tag (index.ts:1432).
          const skipped = result.cases.filter(
            (entry) =>
              entry.status === 'skipped' &&
              entry.control === 'foreign' &&
              entry.scenario === undefined,
          );
          expect(skipped.length, `${c.name} expected a skipped cross probe`).toBeGreaterThan(0);
        }
        if (c.fixture.expect?.hasErrorCase) {
          expect(
            result.cases.some((entry) => entry.status === 'error'),
            `${c.name} expected an inconclusive error case`,
          ).toBe(true);
        }
        if (c.fixture.expect?.complete !== undefined)
          expect(result.complete, c.name).toBe(c.fixture.expect.complete);
        if (c.fixture.expect?.caseCount !== undefined)
          expect(result.cases).toHaveLength(c.fixture.expect.caseCount);
      });
    }
  }
});
