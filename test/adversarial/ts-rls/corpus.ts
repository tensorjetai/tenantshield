/**
 * Shared harness for the TS-RLS adversarial corpus.
 *
 * Each case directory holds three artefacts:
 *
 *   cases/NN-slug/fixture.sql   -- schema SQL, human readable, consumable by a real PostgreSQL/Supabase project
 *   cases/NN-slug/catalog.json  -- catalog snapshot fragment fed to `runStaticRules` (the only artefact the
 *                                  rules can read; it carries facts SQL text cannot, e.g. rlsForced/ownerRoles)
 *   cases/NN-slug/meta.json     -- { family, kind, description, rule, expected: { ruleIds, gap? } }
 *
 * The repository has no SQL -> catalog parser (`packages/catalog` captures from a live database), so
 * `parseFixtureSql` below is a deliberately small reader for the statement shapes used by the fixtures.
 * `corpus.test.ts` asserts parsed fixture facts equal the catalog.json facts (RLS on/off, grants,
 * policies), so a fixture edit that is not reflected in the catalog mirror fails the suite instead of
 * silently skewing the recall table.
 */

import { readFileSync } from 'node:fs';
import { readdir } from 'node:fs/promises';
import { join } from 'node:path';
import type { CatalogSnapshot, CatalogTable } from '@tenantshield/catalog';
import type { TenantShieldConfig } from '@tenantshield/config';

export const CASES_DIR = join(import.meta.dirname, 'cases');

export type FixturePolicy = {
  name: string;
  command: string;
  roles: string[];
  using: string | null;
  check: string | null;
};

export type FixtureGrant = { role: string; privileges: string[] };

export type FixtureTable = {
  schema: string;
  name: string;
  rlsEnabled: boolean;
  columns: string[];
  primaryKey: string[] | null;
  grants: FixtureGrant[];
  policies: FixturePolicy[];
};

export type FixtureFacts = { tables: FixtureTable[] };

export type CaseMeta = {
  family: 'ts-rls';
  kind: 'control' | 'evasion' | 'precision' | 'evasion-fixed';
  description: string;
  rule: string;
  expected: {
    /** Exact set of TS-RLS-* rule ids the rule pack must produce for this case. */
    ruleIds: string[];
    /** Present when the case documents a gap: why the vulnerable shape is not flagged today. */
    gap?: string;
  };
};

type CatalogFragment = { database?: Partial<CatalogSnapshot['database']>; tables: CatalogTable[] };

/* ------------------------------------------------------------------ tokenizer */

type Word = { keyword: string; start: number; end: number };

const KEYWORDS = ['using', 'with check', 'to', 'for', 'on', 'as'];

/** Finds top-level keyword occurrences (paren depth 0, outside string literals). */
function topLevelWords(source: string): Word[] {
  const words: Word[] = [];
  let depth = 0;
  let quote: string | null = null;
  for (let index = 0; index < source.length; index += 1) {
    const char = source[index]!;
    if (quote) {
      if (char === quote) {
        if (source[index + 1] === quote) index += 1;
        else quote = null;
      }
      continue;
    }
    if (char === "'" || char === '"') {
      quote = char;
      continue;
    }
    if (char === '(') {
      depth += 1;
      continue;
    }
    if (char === ')') {
      depth = Math.max(0, depth - 1);
      continue;
    }
    if (depth !== 0) continue;
    for (const keyword of KEYWORDS) {
      const at = index;
      const candidate = source.slice(at, at + keyword.length);
      if (candidate.toLowerCase() !== keyword) continue;
      const before = source[at - 1] ?? ' ';
      const after = source[at + keyword.length] ?? ' ';
      if (/[\w$]/.test(before) || /[\w$]/.test(after)) continue;
      words.push({ keyword, start: at, end: at + keyword.length });
      index += keyword.length - 1;
      break;
    }
  }
  return words;
}

function stripComments(sql: string): string {
  return sql
    .split('\n')
    .map((line) => line.replace(/--.*$/, ''))
    .join('\n');
}

function statements(sql: string): string[] {
  return stripComments(sql)
    .split(';')
    .map((statement) => statement.trim())
    .filter(Boolean);
}

function normalizeExpression(expression: string | null): string | null {
  if (expression === null) return null;
  return expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
}

function quotedIdentifier(value: string): string {
  return value.trim().replaceAll('"', '').toLowerCase();
}

function qualifiedName(value: string): { schema: string; name: string } {
  const parts = value.trim().split('.').map(quotedIdentifier);
  const name = parts[parts.length - 1]!;
  const schema = parts.length > 1 ? parts[parts.length - 2]! : 'public';
  return { schema, name };
}

function splitList(value: string): string[] {
  return value
    .split(',')
    .map((part) => quotedIdentifier(part.replace(/^table\s+/i, '').trim()))
    .filter(Boolean);
}

/* ----------------------------------------------------------------- statement readers */

export function parseFixtureSql(sql: string): FixtureFacts {
  const tables = new Map<string, FixtureTable>();
  const ensure = (qualified: string): FixtureTable => {
    const { schema, name } = qualifiedName(qualified);
    const key = `${schema}.${name}`;
    const existing = tables.get(key);
    if (existing) return existing;
    const created: FixtureTable = {
      schema,
      name,
      rlsEnabled: false,
      columns: [],
      primaryKey: null,
      grants: [],
      policies: [],
    };
    tables.set(key, created);
    return created;
  };

  for (const statement of statements(sql)) {
    const createTable =
      /^create\s+(?:unlogged\s+|temp\s+)?table\s+(?:if\s+not\s+exists\s+)?([\w".]+)\s*\(([\s\S]*)\)$/i.exec(
        statement,
      );
    if (createTable) {
      const table = ensure(createTable[1]!);
      let depth = 0;
      let quote: string | null = null;
      let current = '';
      const parts: string[] = [];
      for (const char of createTable[2]!) {
        if (quote) {
          current += char;
          if (char === quote) quote = null;
          continue;
        }
        if (char === "'" || char === '"') {
          quote = char;
          current += char;
          continue;
        }
        if (char === '(') depth += 1;
        if (char === ')') depth -= 1;
        if (char === ',' && depth === 0) {
          parts.push(current);
          current = '';
          continue;
        }
        current += char;
      }
      parts.push(current);
      for (const part of parts) {
        const trimmed = part.trim();
        if (!trimmed) continue;
        if (/^(?:constraint|primary\s+key|foreign\s+key|unique|check|exclude)\b/i.test(trimmed)) {
          const inlinePk = /^primary\s+key\s*\(([^)]*)\)/i.exec(trimmed);
          if (inlinePk) table.primaryKey = splitList(inlinePk[1]!);
          continue;
        }
        const column = /^([\w"]+)\s+([\s\S]+)$/.exec(trimmed);
        if (!column) continue;
        table.columns.push(quotedIdentifier(column[1]!));
        if (/\bprimary\s+key\b/i.test(column[2]!))
          table.primaryKey = [quotedIdentifier(column[1]!)];
      }
      continue;
    }

    const enableRls =
      /^alter\s+table\s+(?:if\s+exists\s+)?([\w".]+)\s+enable\s+row\s+level\s+security$/i.exec(
        statement,
      );
    if (enableRls) {
      ensure(enableRls[1]!).rlsEnabled = true;
      continue;
    }

    const forceRls =
      /^alter\s+table\s+(?:if\s+exists\s+)?([\w".]+)\s+force\s+row\s+level\s+security$/i.exec(
        statement,
      );
    if (forceRls) continue;

    const grant = /^grant\s+([\s\S]+?)\s+on\s+(?:table\s+)?([\w".]+)\s+to\s+([\s\S]+)$/i.exec(
      statement,
    );
    if (grant) {
      const table = ensure(grant[2]!);
      const privileges =
        grant[1]!.trim().toLowerCase() === 'all'
          ? ['select', 'insert', 'update', 'delete', 'truncate']
          : splitList(grant[1]!);
      for (const role of splitList(grant[3]!)) {
        const existing = table.grants.find((entry) => entry.role === role);
        if (existing)
          existing.privileges.push(...privileges.filter((p) => !existing.privileges.includes(p)));
        else table.grants.push({ role, privileges: [...privileges] });
      }
      continue;
    }

    const policy = /^create\s+policy\s+"([^"]+)"\s+on\s+([\w".]+)\s+([\s\S]+)$/i.exec(statement);
    if (policy) {
      const table = ensure(policy[2]!);
      const body = policy[3]!;
      const words = topLevelWords(body);
      const find = (keyword: string) => words.find((word) => word.keyword === keyword);
      const commandWord = find('for');
      const command = commandWord
        ? body
            .slice(
              commandWord.end,
              words.find((word) => word.start > commandWord.end && word.keyword === 'to')?.start ??
                body.length,
            )
            .trim()
            .toLowerCase()
        : 'all';
      const roleWord = find('to');
      const usingWord = find('using');
      const checkWord = find('with check');
      const rolesEnd = usingWord ? usingWord.start : checkWord ? checkWord.start : body.length;
      const roles = roleWord
        ? splitList(
            body
              .slice(roleWord.end, rolesEnd)
              .replace(/\bwith\s+option\b/i, '')
              .trim(),
          )
        : [];
      table.policies.push({
        name: policy[1]!,
        command,
        roles,
        using: usingWord
          ? normalizeExpression(
              body.slice(usingWord.end, checkWord ? checkWord.start : body.length),
            )
          : null,
        check: checkWord ? normalizeExpression(body.slice(checkWord.end)) : null,
      });
      continue;
    }
  }

  return { tables: [...tables.values()] };
}

/* ----------------------------------------------------------------- case loading */

export async function loadCaseDirs(): Promise<string[]> {
  const entries = await readdir(CASES_DIR, { withFileTypes: true });
  return entries
    .filter((entry) => entry.isDirectory() && !entry.name.startsWith('.'))
    .map((entry) => entry.name)
    .sort();
}

export function loadCase(slug: string): { meta: CaseMeta; sql: string; catalog: CatalogFragment } {
  const dir = join(CASES_DIR, slug);
  const meta = JSON.parse(readFileSync(join(dir, 'meta.json'), 'utf8')) as CaseMeta;
  const sql = readFileSync(join(dir, 'fixture.sql'), 'utf8');
  const catalog = JSON.parse(readFileSync(join(dir, 'catalog.json'), 'utf8')) as CatalogFragment;
  return { meta, sql, catalog };
}

export function buildSnapshot(catalog: CatalogFragment): CatalogSnapshot {
  return {
    version: 1,
    database: {
      name: 'postgres',
      serverVersion: '16.4',
      currentRole: 'postgres',
      isSuperuser: false,
      canBypassRls: false,
      ...catalog.database,
    },
    schemas: ['public'],
    tables: catalog.tables,
    views: [],
    functions: [],
  };
}

/* ----------------------------------------------------------------- shared config */

export const OWNER_USER = '11111111-1111-1111-1111-111111111111';
export const FOREIGN_USER = '22222222-2222-2222-2222-222222222222';

export const baseConfig: TenantShieldConfig = {
  version: 1,
  database: { connectionEnv: 'TENANTSHIELD_DATABASE_URL', allowedHosts: ['localhost'] },
  fixtures: { setupSql: 'tenantshield/fixtures.sql' },
  identities: {
    alice: { role: 'authenticated', userId: OWNER_USER, claims: {} },
    bob: { role: 'authenticated', userId: FOREIGN_USER, claims: {} },
  },
  resources: {
    invoices: {
      primaryKey: 'id',
      tenantColumn: 'org_id',
      ownerIdentity: 'alice',
      foreignIdentity: 'bob',
      testOperations: ['select', 'insert', 'update', 'delete'],
    },
  },
};

export function rlsFindings(ruleIds: readonly string[]): string[] {
  return [...ruleIds].filter((ruleId) => ruleId.startsWith('TS-RLS-')).sort();
}

/** Normalises an expression for fixture/catalog drift comparison (case, whitespace, outer parens). */
export function normalizeForDrift(expression: string | null): string | null {
  if (expression === null) return null;
  let current = expression.trim().toLowerCase().replaceAll(/\s+/g, ' ');
  while (current.startsWith('(') && current.endsWith(')')) {
    let depth = 0;
    let balanced = true;
    for (let index = 0; index < current.length; index += 1) {
      const char = current[index]!;
      if (char === "'") {
        index = current.indexOf("'", index + 1);
        if (index === -1) break;
        continue;
      }
      if (char === '(') depth += 1;
      if (char === ')') {
        depth -= 1;
        if (depth === 0 && index < current.length - 1) {
          balanced = false;
          break;
        }
      }
    }
    if (!balanced) break;
    current = current.slice(1, -1).trim();
  }
  return current;
}
