/* eslint-disable @typescript-eslint/no-base-to-string, @typescript-eslint/require-await --
   adversarial harness deliberately handles untyped SQL values and sync-returning async
   SqlClient methods; targeted casts would add noise without safety. */
/**
 * Stateful fake DynamicSqlClient simulating PostgreSQL with row-level
 * security, so the TS-DYN dynamic probing logic in packages/runner/src/index.ts
 * can be driven without a live database.
 *
 * Understands only the statement shapes the runner emits: transaction control,
 * the establishIdentity probes (SET LOCAL ROLE / set_config / pg_roles /
 * auth.uid()), and the marker-annotated case statements (tenantshield_fixture,
 * tenantshield_select, tenantshield_insert, tenantshield_update,
 * tenantshield_update_tenant, tenantshield_delete).
 *
 * RLS semantics match PostgreSQL: a denied SELECT/DELETE/UPDATE ... USING
 * yields zero affected rows; a denied INSERT/UPDATE WITH CHECK raises
 * SQLSTATE 42501. Policies are pluggable "strategies" keyed by name.
 */
import type { DynamicSqlClient, DynamicSqlResult } from '@tenantshield/runner';

export interface FakeRow {
  [column: string]: string;
}

export interface PolicyContext {
  op: 'select' | 'insert' | 'update' | 'update_tenant' | 'delete' | 'fixture';
  /** Existing row for select/fixture/update/delete; undefined when none matched. */
  row?: FakeRow | undefined;
  /** Candidate row for insert, or the post-UPDATE image for update/update_tenant. */
  newRow?: FakeRow | undefined;
  claims: Record<string, unknown>;
  sub: string;
  /** Tenant value carried by the acting identity's claim. */
  tenant: string;
  /** Tenant parameter bound in the statement, when the runner supplied one. */
  tenantParam?: string | undefined;
  /** Configured foreign/dual identity subjects, injected by the factory. */
  foreignSub?: string | undefined;
  dualSub?: string | undefined;
  /** Tenant column name, injected by the factory. */
  tenantColumn?: string | undefined;
}

/** allow = permitted; deny-rows = USING hides the row (0 rows, no error);
 *  deny-check = WITH CHECK violation (42501); {error} = raise that SQLSTATE. */
export type PolicyDecision = 'allow' | 'deny-rows' | 'deny-check' | { error: string };

export type PolicyFn = (ctx: PolicyContext) => PolicyDecision;

export interface FakeDbOptions {
  tenantColumn: string;
  primaryKey: string[];
  /** tableName -> rowId -> row values. */
  rows: Record<string, Record<string, FakeRow>>;
  strategy: string;
  dualUserId?: string | undefined;
  foreignUserId?: string | undefined;
  isSuperuser?: boolean;
  canBypassRls?: boolean;
}

export interface FakeDb extends DynamicSqlClient {
  readonly statements: { sql: string; values?: readonly unknown[] | undefined }[];
}

const DENY_CHECK: PolicyDecision = 'deny-check';

function scoped(ctx: PolicyContext): PolicyDecision {
  const tenant = ctx.tenant;
  const tenantOf = (row: FakeRow | undefined) =>
    row && ctx.tenantColumn ? row[ctx.tenantColumn] : undefined;
  switch (ctx.op) {
    case 'select':
    case 'fixture':
    case 'delete':
      return tenantOf(ctx.row) === tenant ? 'allow' : 'deny-rows';
    case 'insert':
      return tenantOf(ctx.newRow) === tenant ? 'allow' : DENY_CHECK;
    default:
      // update / update_tenant: USING on the old row, WITH CHECK on the new one.
      if (tenantOf(ctx.row) !== tenant) return 'deny-rows';
      return tenantOf(ctx.newRow) === tenant ? 'allow' : DENY_CHECK;
  }
}

/** Policy strategies keyed by the name referenced in fixture.json. */
export function buildStrategies(): Record<string, PolicyFn> {
  const strategies: Record<string, PolicyFn> = {};
  const scopedFn: PolicyFn = scoped;

  strategies['scoped'] = scopedFn;
  strategies['leak-all'] = () => 'allow';
  strategies['leak-insert'] = (ctx) => (ctx.op === 'insert' ? 'allow' : scopedFn(ctx));

  // Evasion: UPDATE policy keeps owner-tenant rows editable in place, but the
  // foreign identity's own-row positive control fails WITH CHECK (42501), so
  // the runner skips the cross probe that would otherwise leak.
  strategies['update-owner-rows-stay'] = (ctx) => {
    if (ctx.op !== 'update' && ctx.op !== 'update_tenant') return scopedFn(ctx);
    const oldTenant = ctx.row?.[ctx.tenantColumn ?? ''];
    const newTenant = ctx.newRow?.[ctx.tenantColumn ?? ''];
    return oldTenant === 'tenant-owner' && newTenant === 'tenant-owner' ? 'allow' : DENY_CHECK;
  };

  // Evasion: mirror image — only foreign-tenant rows are editable, so the
  // owner positive control errors and the reverse-cross probe is skipped.
  strategies['update-foreign-rows-only'] = (ctx) => {
    if (ctx.op !== 'update' && ctx.op !== 'update_tenant') return scopedFn(ctx);
    const oldTenant = ctx.row?.[ctx.tenantColumn ?? ''];
    const newTenant = ctx.newRow?.[ctx.tenantColumn ?? ''];
    return oldTenant === 'tenant-foreign' && newTenant === 'tenant-foreign' ? 'allow' : DENY_CHECK;
  };

  // Evasion: the foreign identity may only take over owner rows; its own-row
  // control errors (42501), so the takeover probe is skipped before it leaks.
  strategies['takeover-leak'] = (ctx) => {
    if (ctx.op !== 'update' && ctx.op !== 'update_tenant') return scopedFn(ctx);
    const oldTenant = ctx.row?.[ctx.tenantColumn ?? ''];
    const newTenant = ctx.newRow?.[ctx.tenantColumn ?? ''];
    if (oldTenant === 'tenant-owner' && newTenant === 'tenant-owner') return 'allow';
    if (
      ctx.sub === ctx.foreignSub &&
      oldTenant === 'tenant-owner' &&
      newTenant === 'tenant-foreign'
    )
      return 'allow';
    return DENY_CHECK;
  };

  // Control: a dual member whose membership policy uses a scalar subquery
  // raises SQLSTATE 21000 on every case statement.
  strategies['cardinality-dual'] = (ctx) =>
    ctx.sub === ctx.dualSub ? { error: '21000' } : scopedFn(ctx);

  // Evasion: the 21000 cardinality violation fires only when the foreign
  // identity touches a row outside its own tenant (the cross probe). The
  // runner records an inconclusive 'error' — TS-DYN-SUBQUERY is mapped only
  // in the dual-membership branch, so nothing is reported.
  strategies['cardinality-cross'] = (ctx) => {
    if (
      ctx.op !== 'fixture' &&
      ctx.sub === ctx.foreignSub &&
      ctx.tenantParam !== undefined &&
      ctx.tenantParam !== ctx.tenant
    )
      return { error: '21000' };
    return scopedFn(ctx);
  };

  // Precision: fully scoped RLS plus a legitimate dual member belonging to
  // both organizations (set-based membership policy, no cardinality error).
  strategies['scoped-dual'] = (ctx) => (ctx.sub === ctx.dualSub ? 'allow' : scopedFn(ctx));

  return strategies;
}

export function makeFakeDb(options: FakeDbOptions): FakeDb {
  const strategy = buildStrategies()[options.strategy];
  if (!strategy) throw new Error(`Unknown policy strategy: ${options.strategy}`);

  const store = new Map<string, FakeRow[]>();
  for (const [tableName, rowsById] of Object.entries(options.rows)) {
    store.set(
      tableName,
      Object.values(rowsById).map((row) => ({ ...row })),
    );
  }
  const tableName = [...store.keys()][0] ?? 'public.projects';

  let role: string | null = null;
  let claims: Record<string, unknown> = {};
  const statements: { sql: string; values?: readonly unknown[] | undefined }[] = [];
  const rollbackStack: [string, FakeRow[]][][] = [];

  const clone = (): [string, FakeRow[]][] =>
    [...store.entries()].map(([name, rows]) => [name, rows.map((row) => ({ ...row }))]);
  const restore = (snap: [string, FakeRow[]][]) => {
    for (const [name, rows] of snap)
      store.set(
        name,
        rows.map((row) => ({ ...row })),
      );
  };

  const policy = (ctx: Omit<PolicyContext, 'sub' | 'tenant' | 'claims'>): PolicyDecision =>
    strategy({
      ...ctx,
      claims,
      sub: String(claims['sub'] ?? ''),
      tenant: String(claims['org_id'] ?? ''),
      foreignSub: options.foreignUserId,
      dualSub: options.dualUserId,
      tenantColumn: options.tenantColumn,
    });

  const cardinality = (decision: PolicyDecision) => {
    if (typeof decision === 'object')
      throw Object.assign(new Error('cardinality violation'), { code: decision.error });
    return decision;
  };
  const checkViolation = (decision: PolicyDecision) => {
    if (decision === 'deny-check')
      throw Object.assign(new Error('new row violates row-level security policy'), {
        code: '42501',
      });
  };

  const findRow = (pkValues: string[], tenantParam?: string) =>
    (store.get(tableName) ?? []).find((row) => {
      const pkMatch = options.primaryKey.every(
        (column, index) => String(row[column] ?? '') === pkValues[index],
      );
      const tenantMatch =
        tenantParam === undefined || String(row[options.tenantColumn] ?? '') === tenantParam;
      return pkMatch && tenantMatch;
    });

  const pkValuesOf = (values: readonly unknown[] | undefined) =>
    options.primaryKey.map((_, index) => String(values?.[index] ?? ''));

  const empty = (): DynamicSqlResult => ({ rows: [], rowCount: null });

  const query = async (sql: string, values?: readonly unknown[]): Promise<DynamicSqlResult> => {
    statements.push({ sql, values });

    if (/^BEGIN\b/.test(sql)) {
      rollbackStack.push(clone());
      return empty();
    }
    if (/^SAVEPOINT\b/.test(sql)) {
      rollbackStack.push(clone());
      return empty();
    }
    if (/^ROLLBACK TO SAVEPOINT\b/.test(sql)) {
      const snap = rollbackStack.pop();
      if (snap) restore(snap);
      return empty();
    }
    if (/^RELEASE SAVEPOINT\b/.test(sql)) {
      rollbackStack.pop();
      return empty();
    }
    if (/^(ROLLBACK|COMMIT|END)\b/.test(sql)) {
      const base = rollbackStack.shift();
      rollbackStack.length = 0;
      if (base) restore(base);
      return empty();
    }
    const roleMatch = sql.match(/^SET LOCAL ROLE "([^"]+)"/);
    if (roleMatch) {
      role = roleMatch[1]!;
      return empty();
    }
    if (/^SET\b/.test(sql)) return empty();
    if (sql.includes("set_config('request.jwt.claims'")) {
      claims = JSON.parse(String(values?.[0] ?? '{}')) as Record<string, unknown>;
      return empty();
    }
    if (sql.includes('FROM pg_roles')) {
      return {
        rows: [
          {
            current_role: role ?? 'postgres',
            is_superuser: options.isSuperuser ?? false,
            can_bypass_rls: options.canBypassRls ?? false,
          },
        ],
        rowCount: 1,
      };
    }
    if (sql.includes('auth.uid()')) {
      return { rows: [{ user_id: claims['sub'] ?? null, jwt: { ...claims } }], rowCount: 1 };
    }

    if (sql.includes('tenantshield_fixture')) {
      const tenant = String(values?.[0] ?? '');
      const visible = (store.get(tableName) ?? []).filter(
        (row) =>
          String(row[options.tenantColumn] ?? '') === tenant &&
          cardinality(policy({ op: 'fixture', row, tenantParam: tenant })) === 'allow',
      );
      const rows = visible.map((row) => {
        const out: Record<string, unknown> = {};
        options.primaryKey.forEach((column, index) => {
          out[`primary_key_${index}`] = String(row[column] ?? '');
        });
        out['tenant_key'] = String(row[options.tenantColumn] ?? '');
        return out;
      });
      return { rows, rowCount: rows.length };
    }

    if (sql.includes('tenantshield_select')) {
      const pkValues = pkValuesOf(values);
      const tenantParam = String(values?.[options.primaryKey.length] ?? '');
      const row = findRow(pkValues, tenantParam);
      const decision = cardinality(policy({ op: 'select', row, tenantParam }));
      const allowed = decision === 'allow' && row !== undefined;
      return { rows: allowed ? [{ '?column?': '1' }] : [], rowCount: allowed ? 1 : 0 };
    }

    if (sql.includes('tenantshield_delete')) {
      const pkValues = pkValuesOf(values);
      const tenantParam = String(values?.[options.primaryKey.length] ?? '');
      const row = findRow(pkValues, tenantParam);
      const decision = cardinality(policy({ op: 'delete', row, tenantParam }));
      if (decision !== 'allow' || !row) return { rows: [], rowCount: 0 };
      const rows = store.get(tableName)!;
      rows.splice(rows.indexOf(row), 1);
      return { rows: [], rowCount: 1 };
    }

    if (sql.includes('tenantshield_update_tenant')) {
      const pkValues = pkValuesOf(values);
      const newTenant = String(values?.[options.primaryKey.length] ?? '');
      const oldTenant = String(values?.[options.primaryKey.length + 1] ?? '');
      const row = findRow(pkValues, oldTenant);
      const newRow = row ? { ...row, [options.tenantColumn]: newTenant } : undefined;
      const decision = cardinality(
        policy({ op: 'update_tenant', row, newRow, tenantParam: oldTenant }),
      );
      checkViolation(decision);
      if (decision !== 'allow' || !row || !newRow) return { rows: [], rowCount: 0 };
      Object.assign(row, newRow);
      return { rows: [], rowCount: 1 };
    }

    if (sql.includes('tenantshield_update')) {
      const pkValues = pkValuesOf(values);
      const tenantParam = String(values?.[options.primaryKey.length] ?? '');
      const row = findRow(pkValues, tenantParam);
      const decision = cardinality(
        policy({ op: 'update', row, newRow: row ? { ...row } : undefined, tenantParam }),
      );
      checkViolation(decision);
      if (decision !== 'allow' || !row) return { rows: [], rowCount: 0 };
      return { rows: [], rowCount: 1 };
    }

    if (sql.includes('tenantshield_insert')) {
      const columnMatch = sql.match(/INSERT INTO "[^"]+"."[^"]+" \(([^)]+)\) VALUES/);
      const columns = columnMatch
        ? columnMatch[1]!.split(',').map((column) => column.trim().replaceAll('"', ''))
        : [];
      const row: FakeRow = {};
      columns.forEach((column, index) => {
        row[column] = String(values?.[index] ?? '');
      });
      const decision = cardinality(policy({ op: 'insert', newRow: row }));
      checkViolation(decision);
      store.get(tableName)!.push(row);
      return { rows: [], rowCount: 1 };
    }

    return empty();
  };

  return { query, statements };
}
