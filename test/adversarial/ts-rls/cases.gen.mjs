// One-shot generator for the TS-RLS adversarial case directories (kept for provenance).
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const ROOT = new URL('.', import.meta.url).pathname;
const CASES = join(ROOT, 'cases');

const COLS = [
  { name: 'id', dataType: 'uuid', ordinal: 1, isNullable: false },
  { name: 'org_id', dataType: 'uuid', ordinal: 2, isNullable: false },
  { name: 'project_id', dataType: 'uuid', ordinal: 3, isNullable: true },
  { name: 'created_by', dataType: 'uuid', ordinal: 4, isNullable: true },
  { name: 'description', dataType: 'text', ordinal: 5, isNullable: false },
];
const TABLE_SQL =
  'create table public.invoices (\n  id uuid primary key,\n  org_id uuid not null,\n  project_id uuid,\n  created_by uuid,\n  description text not null\n);';
const JWT = "(auth.jwt() ->> 'org_id')::uuid";
const TENANT_EQ = `org_id = ${JWT}`;

const table = (o) => ({
  schema: 'public',
  name: 'invoices',
  rlsEnabled: true,
  rlsForced: false,
  columns: COLS,
  primaryKey: ['id'],
  foreignKeys: [],
  grants: [],
  policies: [],
  indexes: [{ name: 'invoices_org_id_idx', columns: ['org_id'] }],
  ...o,
});
const grant = (role, privileges) => ({ role, privileges });
const pol = (name, command, roles, using, check) => ({
  name,
  command,
  permissive: true,
  roles,
  usingExpression: using ?? null,
  checkExpression: check ?? null,
});

const cases = [
  {
    slug: '01-control-rls-disabled',
    kind: 'control',
    rule: 'TS-RLS-001',
    description: 'Table exposed to authenticated with RLS disabled entirely.',
    expected: ['TS-RLS-001'],
    catalog: {
      tables: [table({ rlsEnabled: false, grants: [grant('authenticated', ['select'])] })],
    },
    sql: [TABLE_SQL, 'grant select on table public.invoices to authenticated;'].join('\n'),
  },
  {
    slug: '02-control-missing-policy',
    kind: 'control',
    rule: 'TS-RLS-002',
    description: 'RLS enabled but no policy covers the granted SELECT and INSERT operations.',
    expected: ['TS-RLS-002'],
    catalog: {
      tables: [table({ grants: [grant('authenticated', ['select', 'insert'])] })],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select, insert on table public.invoices to authenticated;',
    ].join('\n'),
  },
  {
    slug: '03-control-unconditional-true',
    kind: 'control',
    rule: 'TS-RLS-003',
    description: 'Permissive SELECT policy with USING (true).',
    expected: ['TS-RLS-003'],
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select'])],
          policies: [pol('select_all', 'select', ['authenticated'], 'true', null)],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to authenticated;',
      'create policy "select_all" on public.invoices for select to authenticated using (true);',
    ].join('\n'),
  },
  {
    slug: '04-control-write-no-boundary',
    kind: 'control',
    rule: 'TS-RLS-005',
    description:
      'INSERT policy without USING or WITH CHECK: WITH CHECK defaults to true (003 + 005).',
    expected: ['TS-RLS-003', 'TS-RLS-005'],
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['insert'])],
          policies: [pol('insert_all', 'insert', ['authenticated'], null, null)],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant insert on table public.invoices to authenticated;',
      'create policy "insert_all" on public.invoices for insert to authenticated;',
    ].join('\n'),
  },
  {
    slug: '05-control-truncate-grant',
    kind: 'control',
    rule: 'TS-RLS-010',
    description: 'Fully policy-guarded table, but authenticated also holds TRUNCATE.',
    expected: ['TS-RLS-010'],
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select', 'insert', 'update', 'delete', 'truncate'])],
          policies: [
            pol('tenant_select', 'select', ['authenticated'], TENANT_EQ, null),
            pol('tenant_insert', 'insert', ['authenticated'], null, TENANT_EQ),
            pol('tenant_update', 'update', ['authenticated'], TENANT_EQ, TENANT_EQ),
            pol('tenant_delete', 'delete', ['authenticated'], TENANT_EQ, null),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select, insert, update, delete, truncate on table public.invoices to authenticated;',
      `create policy "tenant_select" on public.invoices for select to authenticated using (${TENANT_EQ});`,
      `create policy "tenant_insert" on public.invoices for insert to authenticated with check (${TENANT_EQ});`,
      `create policy "tenant_update" on public.invoices for update to authenticated using (${TENANT_EQ}) with check (${TENANT_EQ});`,
      `create policy "tenant_delete" on public.invoices for delete to authenticated using (${TENANT_EQ});`,
    ].join('\n'),
  },
  {
    slug: '06-evasion-guc-tenancy',
    kind: 'evasion',
    rule: 'TS-RLS-003',
    description:
      'Tenant scoping sourced from an application GUC (app.current_org_id) instead of request identity; a stale or user-settable GUC leaks cross-tenant rows.',
    expected: [],
    gap: "REQUEST_IDENTITY_PATTERN (packages/rules/src/index.ts:43-44) only matches auth.uid()/auth.jwt()/current_setting('request.jwt.*'); no rule checks that a predicate binds the tenant column to request identity, so a syntactically conditional but externally sourced predicate is silent.",
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select'])],
          policies: [
            pol(
              'guc_select',
              'select',
              ['authenticated'],
              "org_id = current_setting('app.current_org_id')::uuid",
              null,
            ),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to authenticated;',
      'create policy "guc_select" on public.invoices for select to authenticated using (org_id = current_setting(\'app.current_org_id\')::uuid);',
    ].join('\n'),
  },
  {
    slug: '07-evasion-wrong-tenant-column',
    kind: 'evasion',
    rule: 'TS-RLS-003',
    description:
      'Policy scopes project_id by the caller user id while the configured tenant column is org_id: not org-scoped at all.',
    expected: [],
    gap: 'No rule verifies that a policy predicate references the configured tenantColumn. tenantColumn is only consumed by the restrictive-guard downgrade path (packages/rules/src/index.ts:593-612 fullyGuardedByRestrictivePolicies, wired at 1219-1223), never to validate permissive predicates.',
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select'])],
          policies: [
            pol('creator_select', 'select', ['authenticated'], 'project_id = auth.uid()', null),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to authenticated;',
      'create policy "creator_select" on public.invoices for select to authenticated using (project_id = auth.uid());',
    ].join('\n'),
  },
  {
    slug: '08-evasion-null-check-using',
    kind: 'evasion',
    rule: 'TS-RLS-003',
    description:
      'USING (org_id is not null): every tenant\u2019s rows are visible to every caller.',
    expected: [],
    gap: 'isUnconditionalConjunction (packages/rules/src/index.ts:219-247) only recognises true, auth-presence, x = x and numeric equality as unconditional; IS NOT NULL is treated as a tenant boundary, so TS-RLS-003 stays silent on a null-check-only policy.',
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select', 'update'])],
          policies: [pol('not_null_all', 'all', ['authenticated'], 'org_id is not null', null)],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select, update on table public.invoices to authenticated;',
      'create policy "not_null_all" on public.invoices for all to authenticated using (org_id is not null);',
    ].join('\n'),
  },
  {
    slug: '09-evasion-or-null-branch',
    kind: 'evasion',
    rule: 'TS-RLS-003',
    description:
      'Tenant predicate OR org_id IS NULL: any row with a null tenant is world-readable.',
    expected: [],
    gap: 'isExplicitlyUnconditional (packages/rules/src/index.ts:249-256) delegates OR branches to isUnconditionalConjunction, which does not classify "org_id is null" as unconditional (packages/rules/src/index.ts:219-247), so the leaky branch is invisible.',
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select'])],
          policies: [
            pol(
              'tenant_or_null',
              'select',
              ['authenticated'],
              `org_id = ${JWT} or org_id is null`,
              null,
            ),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to authenticated;',
      `create policy "tenant_or_null" on public.invoices for select to authenticated using (${TENANT_EQ} or org_id is null);`,
    ].join('\n'),
  },
  {
    slug: '10-evasion-truncate-member-role',
    kind: 'evasion',
    rule: 'TS-RLS-010',
    description:
      'TRUNCATE granted to api_worker, a role authenticated inherits; TRUNCATE itself bypasses RLS.',
    expected: [],
    gap: 'truncatePrivilegeRule (packages/rules/src/index.ts:804-812) only inspects grants whose role is literally public/anon/authenticated; role-membership expansion (authenticated INHERITS api_worker) is never resolved, so inherited TRUNCATE is silent.',
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['select']), grant('api_worker', ['select', 'truncate'])],
          policies: [pol('tenant_select', 'select', ['authenticated'], TENANT_EQ, null)],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to authenticated;',
      'grant select, truncate on table public.invoices to api_worker;',
      `create policy "tenant_select" on public.invoices for select to authenticated using (${TENANT_EQ});`,
    ].join('\n'),
  },
  {
    slug: '11-evasion-insert-null-check',
    kind: 'evasion',
    rule: 'TS-RLS-005',
    description: 'INSERT WITH CHECK (org_id is not null): rows can be written into any tenant.',
    expected: [],
    gap: 'lacksEffectiveWriteCheck (packages/rules/src/index.ts:449-454) only tests nullness, and isExplicitlyUnconditional (249-256) via isUnconditionalConjunction (219-247) never classifies "org_id is not null" as unconditional; a null-check WITH CHECK therefore satisfies both TS-RLS-003 and TS-RLS-005.',
    catalog: {
      tables: [
        table({
          grants: [grant('authenticated', ['insert'])],
          policies: [
            pol('insert_null_ok', 'insert', ['authenticated'], null, 'org_id is not null'),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant insert on table public.invoices to authenticated;',
      'create policy "insert_null_ok" on public.invoices for insert to authenticated with check (org_id is not null);',
    ].join('\n'),
  },
  {
    slug: '12-precision-hardened',
    kind: 'precision',
    rule: 'TS-RLS-003',
    description:
      'Hardened table: forced RLS, non-API owner, tenant-scoped USING + WITH CHECK for all four operations. Nothing may fire.',
    expected: [],
    catalog: {
      tables: [
        table({
          rlsForced: true,
          ownerRoles: ['postgres'],
          grants: [grant('authenticated', ['select', 'insert', 'update', 'delete'])],
          policies: [
            pol('tenant_select', 'select', ['authenticated'], TENANT_EQ, null),
            pol('tenant_insert', 'insert', ['authenticated'], null, TENANT_EQ),
            pol('tenant_update', 'update', ['authenticated'], TENANT_EQ, TENANT_EQ),
            pol('tenant_delete', 'delete', ['authenticated'], TENANT_EQ, null),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'alter table public.invoices force row level security;',
      'grant select, insert, update, delete on table public.invoices to authenticated;',
      `create policy "tenant_select" on public.invoices for select to authenticated using (${TENANT_EQ});`,
      `create policy "tenant_insert" on public.invoices for insert to authenticated with check (${TENANT_EQ});`,
      `create policy "tenant_update" on public.invoices for update to authenticated using (${TENANT_EQ}) with check (${TENANT_EQ});`,
      `create policy "tenant_delete" on public.invoices for delete to authenticated using (${TENANT_EQ});`,
    ].join('\n'),
  },
  {
    slug: '13-precision-internal-only',
    kind: 'precision',
    rule: 'TS-RLS-008',
    description:
      'Table exposed only to service_role with a raw_user_meta_data + auth.role() policy: the exposure gate must suppress TS-RLS-008/009 false positives.',
    expected: [],
    catalog: {
      tables: [
        table({
          grants: [grant('service_role', ['select'])],
          policies: [
            pol(
              'legacy_select',
              'select',
              ['authenticated'],
              "org_id = (select u.raw_user_meta_data ->> 'org_id' from auth.users u where u.id = auth.uid())::uuid and auth.role() = 'authenticated'",
              null,
            ),
          ],
        }),
      ],
    },
    sql: [
      TABLE_SQL,
      'alter table public.invoices enable row level security;',
      'grant select on table public.invoices to service_role;',
      "create policy \"legacy_select\" on public.invoices for select to authenticated using (org_id = (select u.raw_user_meta_data ->> 'org_id' from auth.users u where u.id = auth.uid())::uuid and auth.role() = 'authenticated');",
    ].join('\n'),
  },
];

for (const c of cases) {
  const dir = join(CASES, c.slug);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, 'fixture.sql'), `${c.sql}\n`);
  writeFileSync(join(dir, 'catalog.json'), `${JSON.stringify(c.catalog, null, 2)}\n`);
  writeFileSync(
    join(dir, 'meta.json'),
    `${JSON.stringify(
      {
        family: 'ts-rls',
        kind: c.kind,
        rule: c.rule,
        description: c.description,
        expected: { ruleIds: c.expected, ...(c.gap ? { gap: c.gap } : {}) },
      },
      null,
      2,
    )}\n`,
  );
}
console.log(`wrote ${cases.length} cases`);
