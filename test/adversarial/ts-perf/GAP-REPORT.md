# TS-PERF Adversarial Corpus — Gap Report

Family: **TS-PERF-001** (unwrapped `auth.uid()`/`auth.jwt()` in RLS policies),
**TS-PERF-002** (tenant policy column without leading index).
Rule source: `packages/rules/src/index.ts` — `performanceRules` at lines 1041–1120.

Corpus: 16 cases (`cases/<id>/{fixture.json,meta.json}`), harness `corpus.test.ts`
(run: `npx vitest run --config test/adversarial/ts-perf/vitest.config.ts`).

## Rule inventory (mechanics)

| Rule        | Trigger                                                                                      | Key code                                                                                                                                    |
| ----------- | -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| TS-PERF-001 | Policy `using`/`check` contains `auth.uid(`/`auth.jwt(` **not** inside a `(select …)` scalar | regex `index.ts:1060`; wrapper check `isWrappedInScalarSelect` `index.ts:1003`                                                              |
| TS-PERF-002 | Inferred tenant column has no index with it as `columns[0]`                                  | tenant inference `index.ts:1084–1095` (config `resources[].tenantColumn` or policy regex `index.ts:1092`); index check `index.ts:1097–1099` |

Table gate for both: schema ∈ `snapshot.schemas`, `rlsEnabled`, `!isForeign` (`index.ts:1043–1046`);
policy must have effective roles and an active anon/authenticated grant pair (`index.ts:1051–1056`).

## Recall table

| Case | Kind      | Vulnerable shape                                     | Expected (current) | Result           |
| ---- | --------- | ---------------------------------------------------- | ------------------ | ---------------- |
| 01   | control   | `auth.uid() = tenant_id` (unwrapped, USING)          | TS-PERF-001        | ✅ fires         |
| 02   | control   | `auth.jwt() ->> 'sub' = user_id` (unwrapped, CHECK)  | TS-PERF-001        | ✅ fires         |
| 03   | control   | configured `tenantColumn`, no leading index          | TS-PERF-002        | ✅ fires         |
| 04   | control   | configured `org_id`, indexed second in composite     | TS-PERF-002        | ✅ fires         |
| 05   | precision | `(select auth.uid()) = tenant_id` + leading index    | —                  | ✅ silent        |
| 06   | precision | `is_deleted = false` policy                          | —                  | ✅ silent        |
| 07   | evasion   | `"auth"."uid"()` quoted identifiers                  | miss               | ✅ miss asserted |
| 08   | evasion   | `(select auth.uid()) = app_org_id` (auth on left)    | miss 002           | ✅ miss asserted |
| 09   | evasion   | `account_id = (select auth.uid())`                   | miss 002           | ✅ miss asserted |
| 10   | evasion   | `app_org_id::text = (select auth.uid()::text)`       | miss 002           | ✅ miss asserted |
| 11   | evasion   | `app_org_id = ((select auth.uid()))`                 | miss 002           | ✅ miss asserted |
| 12   | evasion   | `app_org_id = current_setting('app.current_tenant')` | miss 002           | ✅ miss asserted |
| 13   | evasion   | policy on table in unscanned schema                  | miss both          | ✅ miss asserted |
| 14   | evasion   | unwrapped `auth.uid()` on foreign (FDW) table        | miss both          | ✅ miss asserted |
| 15   | evasion   | bare `tenant_id = (select auth.uid())`, no config    | miss 002           | ✅ miss asserted |
| 16   | evasion   | bare `org_id = (select auth.jwt() …)`, no config     | miss 002           | ✅ miss asserted |

**Recall: 4/4 controls fire, 2/2 precision silent, 10/10 evasions reproduce current misses.**

## Root-caused gaps + suggested fixes

### G1 (HIGH) — TS-PERF-002 inference regex cannot match bare `tenant_id` / `org_id` / `organization_id`

`index.ts:1092`: `/\b([a-z_][\w$]*(?:tenant|org(?:anization)?_id))\s*=\s*(?:\(\s*select\s+)?auth\s*\./i`
`[a-z_]` consumes the first character, then the suffix alternation must match the remainder —
so `tenant_id` (`t` + `enant_id`) and `org_id` never match. Only prefixed forms (`app_org_id`) or
names ending in bare `tenant` (no `_id`) match. Verified in node: `"tenant_id = auth.uid()" → false`,
`"app_org_id = auth.uid()" → true`. The existing unit test (`packages/rules/src/static/static-rules.test.ts:134`)
only exercises 002 via config `tenantColumn`, so this path is untested.
**Fix:** `(?:tenant|org(?:anization)?)(?:_id)?` as the suffix group, e.g.
`/\b([a-z_][\w$]*(?:tenant|org(?:anization)?)(?:_id)?)\s*=\s*(?:\(\s*)*select\s+auth\s*\./i`.
Cases: 15, 16.

### G2 (MEDIUM) — TS-PERF-002 only recognizes `column = auth.*` order

`index.ts:1092` anchors the tenant column to the left of `=`. `(select auth.uid()) = tenant_id`
is equally common in the wild and is never inferred (case 08).
**Fix:** also attempt the reversed pattern, or extract identifiers from both sides of the equality.

### G3 (MEDIUM) — TS-PERF-002 name heuristic rejects non-conventional tenant columns

`index.ts:1092` suffix list is only `tenant|org_id|organization_id`; `account_id`, `workspace_id`,
`client_id` are invisible without a config resource (case 09).
**Fix:** make the suffix list configurable; document that `resources[].tenantColumn` is the reliable path.

### G4 (LOW) — TS-PERF-002 brittle syntax tolerance

No cast allowed between column and `=` (case 10, `index.ts:1092`); only one `(select` group allowed
(case 11, same line).
**Fix:** allow `(::[\w" ]+)?` after the column and `(?:\(\s*)*` before `select`.

### G5 (LOW) — TS-PERF-002 ignores non-auth tenant binding

Policies binding the tenant via `current_setting('app.…')` (a standard Supabase pattern) are never
inferred (case 12, `index.ts:1084–1095`).
**Fix:** infer from any equality between a tenant-ish column and a per-request expression, or require
config `tenantColumn` for all RLS tables.

### G6 (LOW) — TS-PERF-001 misses quoted identifiers

`index.ts:1060` regex matches only unquoted `auth.uid(`/`auth.jwt(`; `"auth"."uid"()` evades (case 07).
**Fix:** strip/normalize double-quoted identifier segments before matching, or extend the regex.

### G7 (BY DESIGN?) — schema/foreign-table filters drop coverage silently

Tables outside `snapshot.schemas` (case 13) and foreign tables (case 14) are skipped entirely
(`index.ts:1043–1046`). FDW tables with RLS do evaluate policies per row, so 001 arguably should run there.
**Fix:** warn on out-of-scope schemas; consider running perf checks on foreign tables.

## Precision results

Both precision cases (05, 06) produce zero TS-PERF findings — no false positives on the
initPlan-wrapped + indexed secure shape or on non-tenant policies.

## Harness notes

- `vitest.config.ts` is standalone (does not merge the root `include`, unlike the ts-rls scaffold,
  which causes the whole suite to run under that config).
- Evasion cases assert **current** behavior; when a gap is fixed, flip `expected.ruleIds` in the
  case's `meta.json` and delete `expected.gap`.
- Fixtures are minimal `CatalogSnapshot`s (the repo has no SQL→catalog parser); config configs cast
  to `TenantShieldConfig` — rules read only `config.resources` / `config.identities`.
