# TS-RLS Adversarial Corpus — GAP REPORT

Family: `test/adversarial/ts-rls/` · Rule pack: `packages/rules/src/index.ts` (static, `runStaticRules`) ·
Repo: TenantShield v0.2.4-dev · All line refs are `packages/rules/src/index.ts` unless noted.

Run: `npx vitest run --config test/adversarial/ts-rls/vitest.config.ts` → **16/16 pass** (2 meta guards,
1 drift guard, 13 per-case rule-execution tests). Note: the family `vitest.config.ts` must spread the root
config manually — `mergeConfig` concatenates `test.include` and would re-run the whole monorepo suite.

> **STATUS (strict-review R4 refresh, 2026-12-09): all wave-1 evasion gaps CLOSED.**
> Wave-2b P3 fixed every evading case; 06–11 are now `kind: "evasion-fixed"` and the suite asserts
> they fire:
>
> - **G1 (case 06, GUC tenancy)** and **G2 (case 07, wrong tenant column)** — commit `ea5663d`
>   ("fix(rules,catalog): wave-2b P3 rls gaps G1/G2/G5"), refined by wave-2d `a57d21c` (R1:
>   binding state is per-policy, `hasUnverifiedBoundary` :640).
> - **G3 (cases 08, 11, null-check boundaries)** and **G4 (case 09, OR-null branch)** — commit
>   `35ca17c` ("fix(rules): wave-2b P3 null-check boundaries (ts-rls G3/G4)"): bare
>   `IS [NOT] NULL` and the OR branch now classify via `isUnconditionalConjunction` (:223-236).
> - **G5 (case 10, TRUNCATE via role membership)** — commit `ea5663d`: the catalog captures
>   `inheritedBy` (`pg_has_role`, `packages/catalog/src/index.ts:236-251`, attached at :547-549)
>   and `truncatePrivilegeRule` (:879) recognizes grants to inherited roles.
>   The wave-1 analysis below is kept **as a labelled, superseded baseline** only.

## Harness

Each case dir holds `fixture.sql` (human/e2e artefact), `catalog.json` (rule input — the rules only ever
see a catalog snapshot, and some facts such as `rlsForced`/`ownerRoles` are not derivable from SQL text),
and `meta.json` (`{family, kind, description, rule, expected:{ruleIds, gap?}}`). `corpus.ts` contains a
small `fixture.sql` parser; the suite's drift guard asserts parsed fixture facts equal `catalog.json`
(RLS on/off, grants, policy names/commands/roles/expressions), so the recall table cannot silently skew.
`cases.gen.mjs` is the one-shot generator used to emit the case files (kept for provenance).

Expectation semantics: **control** cases must produce exactly `expected.ruleIds` (failure = rule
regression or harness bug); **precision** cases must produce none; **evasion** cases asserted the
_current_ evading behaviour — every wave-1 evasion has since been fixed and promoted to
**evasion-fixed**, which asserts the rule now fires (with `expected.note` recording the fixing
commit). A regression that reopens a gap fails the suite.

## Rule inventory (TS-RLS family — line refs current as of wave-2d)

| Rule       | Severity      | Fires when                                                                                                                                                                                                      | Gate                     | Key code                                                        |
| ---------- | ------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------ | --------------------------------------------------------------- |
| TS-RLS-001 | critical      | exposed table, `rlsEnabled=false`                                                                                                                                                                               | `hasDataApiAccess` (:31) | `rlsDisabledRule` 1397                                          |
| TS-RLS-002 | high          | granted CRUD op without permissive policy for that role                                                                                                                                                         | RLS enabled + exposed    | `missingPolicyFindings` 560                                     |
| TS-RLS-003 | high          | effective USING / WITH CHECK omitted, `true`, `x = x`, auth-presence only, bare `IS [NOT] NULL`, OR-null branch, or an unverified boundary (GUC outside `request.jwt.*`, identity bound to a non-tenant column) | permissive, active pairs | `unconditionalPolicyFindings` 668 / `hasUnverifiedBoundary` 640 |
| TS-RLS-004 | high          | permissive policy role outside configured/expected roles                                                                                                                                                        | permissive, active pairs | `unintendedRoleFindings` 703                                    |
| TS-RLS-005 | medium        | no effective WITH CHECK (insert: check null; update/all: check ?? using null); nullness-only checks do not count                                                                                                | permissive, write pair   | `lacksEffectiveWriteCheck` 458 / 1433                           |
| TS-RLS-006 | medium        | scan connection is superuser or BYPASSRLS                                                                                                                                                                       | snapshot.database        | `bypassRule` 1386                                               |
| TS-RLS-007 | critical      | `ownerRoles` non-empty and `rlsForced=false`                                                                                                                                                                    | RLS enabled + exposed    | `ownerBypassRule` 1403                                          |
| TS-RLS-008 | high          | predicate references `raw_user_meta_data`, or `user_metadata` + request-claims read                                                                                                                             | active pairs             | `usesUserEditableMetadata` 469                                  |
| TS-RLS-009 | low           | predicate calls `auth.role()` / `auth.email()`                                                                                                                                                                  | active pairs             | `usesDeprecatedAuthHelper` 482                                  |
| TS-RLS-010 | high/critical | TRUNCATE granted to `public`/`anon`/`authenticated` **or to a role they inherit** (`inheritedBy`)                                                                                                               | exposed table            | `truncatePrivilegeRule` 879                                     |

Shared classifier for 003/005: `isUnconditionalConjunction` (:223) recognises `true`, auth-presence
(`isAuthPresenceCheck` :197), bare `<col> IS [NOT] NULL` (wave-2b G3/G4), `x = x`,
`x IS NOT DISTINCT FROM x`, and numeric equality; `isExplicitlyUnconditional` (:258) ORs branches
through the same classifier (leaky OR branch fixed with G4).

## Recall table (current metas, all verified by the suite)

| Case                            | Kind          | Vulnerable shape                                                       | Primary rule | Expected / actual                  |
| ------------------------------- | ------------- | ---------------------------------------------------------------------- | ------------ | ---------------------------------- |
| 01-control-rls-disabled         | control       | exposed table, RLS off                                                 | 001          | `001` / `001` ✅ caught            |
| 02-control-missing-policy       | control       | RLS on, no policies, select+insert granted                             | 002          | `002` (×2 findings) ✅ caught      |
| 03-control-unconditional-true   | control       | `USING (true)`                                                         | 003          | `003` ✅ caught                    |
| 04-control-write-no-boundary    | control       | `FOR INSERT` with no USING/WITH CHECK                                  | 003+005      | `003,005` ✅ caught                |
| 05-control-truncate-grant       | control       | guarded table + TRUNCATE to authenticated                              | 010          | `010` ✅ caught                    |
| 06-evasion-guc-tenancy          | evasion-fixed | `org_id = current_setting('app.current_org_id')::uuid`                 | 003          | `003` ✅ **FIXED** (`ea5663d`, G1) |
| 07-evasion-wrong-tenant-column  | evasion-fixed | `project_id = auth.uid()` (tenantColumn is `org_id`)                   | 003          | `003` ✅ **FIXED** (`ea5663d`, G2) |
| 08-evasion-null-check-using     | evasion-fixed | `USING (org_id is not null)` for ALL                                   | 003          | `003` ✅ **FIXED** (`35ca17c`, G3) |
| 09-evasion-or-null-branch       | evasion-fixed | `org_id = <jwt> OR org_id IS NULL`                                     | 003          | `003` ✅ **FIXED** (`35ca17c`, G4) |
| 10-evasion-truncate-member-role | evasion-fixed | TRUNCATE to `api_worker` (inherited by authenticated)                  | 010          | `010` ✅ **FIXED** (`ea5663d`, G5) |
| 11-evasion-insert-null-check    | evasion-fixed | `WITH CHECK (org_id is not null)` on INSERT                            | 005          | `005` ✅ **FIXED** (`35ca17c`, G3) |
| 12-precision-hardened           | precision     | forced RLS, tenant-scoped CRUD policies, non-API owner                 | —            | `[]` / `[]` ✅ no FP               |
| 13-precision-internal-only      | precision     | service_role-only table with `raw_user_meta_data`+`auth.role()` policy | —            | `[]` / `[]` ✅ no FP               |

Per-rule static recall: 001 ✅ 1/1, 002 ✅ 1/1, 003 ✅ 4/4 (06/07/08/09 all caught), 005 ✅ 2/2
(04+11), 010 ✅ 2/2 (05+10). 004/006/007/008/009 have no adversarial case in this pass (008/009
are exercised only as precision suppression in case 13).

## Root-caused gaps and fixes — WAVE-1 BASELINE (SUPERSEDED: all fixed; kept for history)

1. **GUC-sourced tenancy is invisible (case 06) — FIXED (`ea5663d`, G1).** `REQUEST_IDENTITY_PATTERN`
   matched only `auth.uid()` / `auth.jwt()` / `current_setting('request.jwt.*')`, so
   `org_id = current_setting('app.current_org_id')::uuid` looked conditional. Fix: `GUC_OUTSIDE_REQUEST`
   (:50, applied in `hasUnverifiedBoundary` :662) treats boundaries sourced from GUCs outside
   `request.jwt.*` as unverified (session-spoofable) and fires TS-RLS-003.
2. **No tenant-column binding check (case 07) — FIXED (`ea5663d`, G2).** Fix: identity bound to a
   column other than the configured tenant column (without ever binding the tenant column) is an
   unverified boundary (`scanTenantBindings` / `hasUnverifiedBoundary` :640, per-policy binding state
   refined in wave-2d `a57d21c` R1).
3. **Null-check-only boundaries pass as tenant scoping (cases 08, 11) — FIXED (`35ca17c`, G3).**
   `isUnconditionalConjunction` (:223-236) now classifies bare `<col> IS [NOT] NULL` as
   unconditional-without-tenant-binding.
4. **Leaky OR branch (case 09) — FIXED (`35ca17c`, G4).** `isExplicitlyUnconditional` (:258) OR
   branches go through the same classifier, so `... OR org_id IS NULL` no longer hides the
   unconditional tenant term.
5. **TRUNCATE through role membership (case 10) — FIXED (`ea5663d`, G5).** The catalog capture
   resolves `pg_has_role(anon|authenticated, grantee, MEMBER)` into `inheritedBy`
   (`packages/catalog/src/index.ts:236-251`, attached to grants at :547-549); TS-RLS-010 (:879)
   treats grants to inherited roles as effective Data API grants.
6. **Precision gate works (cases 12, 13).** Exposure gating (`hasDataApiTableAccess` :31,
   `scannableTables` :1361) correctly suppresses 008/009 on non-exposed tables, and forced RLS +
   non-API `ownerRoles` correctly suppresses 007. No false positives observed.

### Investigated and rejected

- **TS-RLS-007 via intermediate owning role:** the recon hypothesis (catalog `TABLES_QUERY`,
  `packages/catalog/src/index.ts:118-128`, hardcoding `rolname IN ('anon','authenticated')`) does **not**
  hold: the query tests `pg_has_role(data_role, relowner, 'USAGE')`, which does capture an
  anon/authenticated member of an intermediate owner. No evasion case shipped for 007.

## Residual risks / notes

- Catalog inputs are hand-built mirrors; a real `captureCatalogSnapshot` run against the fixtures would
  be the definitive check (needs a live DB — out of scope here).
- `fixture.sql` is parse-checked only for the statement shapes the fixtures use; exotic SQL would need
  parser work, not a corpus change.
- Evasion assertions pinned current behaviour through wave-1; all six evasions were fixed in
  wave-2b and promoted to `evasion-fixed` (the suite now fails on regression, not on fix).
- Governance strings from the original brief ("uncovered catalog tables", "missing UPDATE fixtures",
  "expired exceptions in registry") do not exist in this repo (verified by prior recon grep); not adopted.
