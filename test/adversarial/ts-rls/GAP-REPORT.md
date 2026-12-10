# TS-RLS Adversarial Corpus — GAP REPORT

Family: `test/adversarial/ts-rls/` · Rule pack: `packages/rules/src/index.ts` (static, `runStaticRules`) ·
Repo: TenantShield v0.2.4-dev · All line refs are `packages/rules/src/index.ts` unless noted.

Run: `npx vitest run --config test/adversarial/ts-rls/vitest.config.ts` → **16/16 pass** (2 meta guards,
1 drift guard, 13 per-case rule-execution tests). Note: the family `vitest.config.ts` must spread the root
config manually — `mergeConfig` concatenates `test.include` and would re-run the whole monorepo suite.

## Harness

Each case dir holds `fixture.sql` (human/e2e artefact), `catalog.json` (rule input — the rules only ever
see a catalog snapshot, and some facts such as `rlsForced`/`ownerRoles` are not derivable from SQL text),
and `meta.json` (`{family, kind, description, rule, expected:{ruleIds, gap?}}`). `corpus.ts` contains a
small `fixture.sql` parser; the suite's drift guard asserts parsed fixture facts equal `catalog.json`
(RLS on/off, grants, policy names/commands/roles/expressions), so the recall table cannot silently skew.
`cases.gen.mjs` is the one-shot generator used to emit the case files (kept for provenance).

Expectation semantics: **control** cases must produce exactly `expected.ruleIds` (failure = rule
regression or harness bug); **precision** cases must produce none; **evasion** cases assert the _current_
evading behaviour (`[]`) with the root cause in `meta.expected.gap` — if a rule is fixed, the evasion
test fails on purpose and the case should be promoted to `kind: "control"`.

## Rule inventory (TS-RLS family)

| Rule       | Severity      | Fires when                                                                          | Gate                     | Key code                             |
| ---------- | ------------- | ----------------------------------------------------------------------------------- | ------------------------ | ------------------------------------ |
| TS-RLS-001 | critical      | exposed table, `rlsEnabled=false`                                                   | `hasDataApiAccess` (31)  | `rlsDisabledRule` 1203               |
| TS-RLS-002 | high          | granted CRUD op without permissive policy for that role                             | RLS enabled + exposed    | `missingPolicyFindings` 547          |
| TS-RLS-003 | high          | effective USING / WITH CHECK omitted, `true`, `x = x`, or auth-presence only        | permissive, active pairs | `unconditionalPolicyFindings` 593    |
| TS-RLS-004 | high          | permissive policy role outside configured/expected roles                            | permissive, active pairs | `unintendedRoleFindings` 629         |
| TS-RLS-005 | medium        | no effective WITH CHECK (insert: check null; update/all: check ?? using null)       | permissive, write pair   | `lacksEffectiveWriteCheck` 449 / 724 |
| TS-RLS-006 | medium        | scan connection is superuser or BYPASSRLS                                           | snapshot.database        | `bypassFinding` 758                  |
| TS-RLS-007 | critical      | `ownerRoles` non-empty and `rlsForced=false`                                        | RLS enabled + exposed    | `ownerBypassRule` 1209               |
| TS-RLS-008 | high          | predicate references `raw_user_meta_data`, or `user_metadata` + request-claims read | active pairs             | `usesUserEditableMetadata` 456 / 660 |
| TS-RLS-009 | low           | predicate calls `auth.role()` / `auth.email()`                                      | active pairs             | `usesDeprecatedAuthHelper` 469 / 692 |
| TS-RLS-010 | high/critical | TRUNCATE granted to `public`/`anon`/`authenticated`                                 | exposed table            | `truncatePrivilegeRule` 804          |

Shared blind spot for 003/005: `isUnconditionalConjunction` (219) recognises only `true`, auth-presence
(`isAuthPresenceCheck` 190), `x = x`, `x IS NOT DISTINCT FROM x`, and numeric equality;
`isExplicitlyUnconditional` (249) ORs branches through the same classifier.

## Recall table (all 13 cases, verified by the suite)

| Case                            | Kind      | Vulnerable shape                                                       | Primary rule | Expected / actual             |
| ------------------------------- | --------- | ---------------------------------------------------------------------- | ------------ | ----------------------------- |
| 01-control-rls-disabled         | control   | exposed table, RLS off                                                 | 001          | `001` / `001` ✅ caught       |
| 02-control-missing-policy       | control   | RLS on, no policies, select+insert granted                             | 002          | `002` (×2 findings) ✅ caught |
| 03-control-unconditional-true   | control   | `USING (true)`                                                         | 003          | `003` ✅ caught               |
| 04-control-write-no-boundary    | control   | `FOR INSERT` with no USING/WITH CHECK                                  | 003+005      | `003,005` ✅ caught           |
| 05-control-truncate-grant       | control   | guarded table + TRUNCATE to authenticated                              | 010          | `010` ✅ caught               |
| 06-evasion-guc-tenancy          | evasion   | `org_id = current_setting('app.current_org_id')::uuid`                 | 003          | `[]` / `[]` ⚠️ evades         |
| 07-evasion-wrong-tenant-column  | evasion   | `project_id = auth.uid()` (tenantColumn is `org_id`)                   | 003          | `[]` / `[]` ⚠️ evades         |
| 08-evasion-null-check-using     | evasion   | `USING (org_id is not null)` for ALL                                   | 003          | `[]` / `[]` ⚠️ evades         |
| 09-evasion-or-null-branch       | evasion   | `org_id = <jwt> OR org_id IS NULL`                                     | 003          | `[]` / `[]` ⚠️ evades         |
| 10-evasion-truncate-member-role | evasion   | TRUNCATE to `api_worker` (inherited by authenticated)                  | 010          | `[]` / `[]` ⚠️ evades         |
| 11-evasion-insert-null-check    | evasion   | `WITH CHECK (org_id is not null)` on INSERT                            | 005          | `[]` / `[]` ⚠️ evades         |
| 12-precision-hardened           | precision | forced RLS, tenant-scoped CRUD policies, non-API owner                 | —            | `[]` / `[]` ✅ no FP          |
| 13-precision-internal-only      | precision | service_role-only table with `raw_user_meta_data`+`auth.role()` policy | —            | `[]` / `[]` ✅ no FP          |

Per-rule static recall: 001 ✅ 1/1, 002 ✅ 1/1, 003 ❌ 1/4 (08/09 evasive; 06/07 not tenant-checked),
005 ❌ 1/2 (11 evasive), 010 ❌ 1/2 (10 evasive). 004/006/007/008/009 have no adversarial case in this
pass (008/009 are exercised only as precision suppression in case 13).

## Root-caused gaps and suggested fixes

1. **GUC-sourced tenancy is invisible (case 06).** `REQUEST_IDENTITY_PATTERN` (43-44) matches only
   `auth.uid()` / `auth.jwt()` / `current_setting('request.jwt.*')`. A predicate like
   `org_id = current_setting('app.current_org_id')::uuid` is syntactically conditional and semantically
   unverified. _Fix:_ extend identity recognition to configured app GUCs and add a rule (or extend 003)
   flagging tenant comparisons whose right operand is neither request identity nor a trusted subquery.
2. **No tenant-column binding check (case 07).** `tenantColumn` from config is consumed only by the
   restrictive-guard downgrade (`fullyGuardedByRestrictivePolicies` 600-612, wired at 1219-1223); no rule
   verifies a permissive predicate mentions it. _Fix:_ new check "policy predicate does not reference the
   configured tenant column" reusing `isTenantOperand` (160) + `termBindsTenantToRequest` (318).
3. **Null-check-only boundaries pass as tenant scoping (cases 08, 11).** `isUnconditionalConjunction`
   (219-247) does not classify `col IS [NOT] NULL` as unconditional, so 003 (and, on the write side via
   `lacksEffectiveWriteCheck` 449-454 nullness-only logic + 249) stays silent. _Fix:_ treat
   `<tenant col> IS [NOT] NULL` as unconditional-without-tenant-binding (it never binds a row to a
   caller), or add tenant-binding validation per fix 2 which subsumes it.
4. **Leaky OR branch (case 09).** `isExplicitlyUnconditional` (249-256) delegates OR branches to the same
   classifier, so `... OR org_id IS NULL` is "conditional". Same fix as 3.
5. **TRUNCATE through role membership (case 10).** `truncatePrivilegeRule` (804-812) only inspects grants
   whose role is literally `public`/`anon`/`authenticated`; `authenticated INHERITS api_worker` never
   resolves. _Fix:_ expand role membership in the catalog capture (pg_has_role / pg_auth_members) or
   flag TRUNCATE granted to any role with a path to an API role.
6. **Precision gate works (cases 12, 13).** Exposure gating (`hasDataApiAccess` 31, `scannableTables` 1167) correctly suppresses 008/009 on non-exposed tables, and forced RLS + non-API `ownerRoles`
   correctly suppresses 007. No false positives observed.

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
- Evasion assertions pin current behaviour: after any rule fix, re-run the suite, promote fixed evasions
  to controls, and update this recall table.
- Governance strings from the original brief ("uncovered catalog tables", "missing UPDATE fixtures",
  "expired exceptions in registry") do not exist in this repo (verified by prior recon grep); not adopted.
