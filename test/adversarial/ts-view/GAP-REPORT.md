# TS-VIEW Adversarial Corpus — Gap Report

Corpus: `test/adversarial/ts-view/` (17 cases: 6 control, 6 evasion-fixed, 5 precision).
Run: `pnpm vitest run --config test/adversarial/ts-view/vitest.config.ts` — 18/18 green as of this report.
Each case ships `schema.sql` (what a tenant ran) + `snapshot.json` (the CatalogSnapshot the catalog
would derive from it, validated against `catalogSnapshotSchema`) + `meta.json` (kind, assert, want, gap).
No database is required: the scanner is driven via the unit entry point `runStaticRules(snapshot, config)`.

> **STATUS (strict-review R4 refresh, 2026-12-09): all wave-1 evasion gaps CLOSED.**
> Wave-2b P3 (commit `9c7ad00`, "fix(rules,catalog): wave-2b P3 view gaps G1-G4") plus wave-2d
> (`a57d21c`, R2 per-view `inheritedBy` effective grants; R2-C GRANTS_QUERY schema-set extension)
> fixed every evasion. Cases 07/08/09/11/12/17 are `kind: "evasion-fixed"` and now assert that
> TS-VIEW-001 fires. Case 10's suspected false positive is also fixed: catalog `VIEWS_QUERY` now
> matches reloptions with a case-insensitive token regex (`security_invoker = true|on|t|1|yes`),
> so `SET (security_invoker = on)` is captured as invoker and the case is precision-clean.
> **Current rule shape (differs from the wave-1 description below):** the rule emits **one finding
> per (view, exposed role)** (not one merged finding), honours the catalog's new
> `unscannedViewSchemas` list (views in anon/authenticated-usable unexposed schemas are captured
> and scanned), and a `public: true` resource suppression now leaves an **info-level**
> suppressed-finding trail instead of vanishing silently.
> The wave-1 analysis below is kept **as a labelled, superseded baseline** only.

## Rule inventory (current)

The TS-VIEW family contains exactly one rule:

| Rule          | Check                                                                                             | Location                                                                                                                            |
| ------------- | ------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `TS-VIEW-001` | `definerViewRule` — flags non-security-invoker views (plain or materialized) with Data API grants | `packages/rules/src/index.ts:1437` (rule), `:1280` (`definerViewFinding`), `:1327` (`suppressedViewFinding`), registered at `:1506` |

Logic (current): skip the view if (a) `view.securityInvoker`, or (b) its schema is in neither
`snapshot.schemas` nor `snapshot.unscannedViewSchemas` (the catalog flags unexposed schemas where
Data API roles hold USAGE — wave-2b view G2). The `public: true` resource no longer silences the
view silently: it emits an info-level `suppressedViewFinding` (wave-2b view G3). The grant filter
accepts **any Data API privilege** (`select/insert/update/delete`, wave-2b view G1) and resolves
grants to roles the Data API roles **inherit** via `inheritedBy` (wave-2d R2). Findings are emitted
**per exposed role** with privilege-aware wording (wave-2b view G4 + G1).

Catalog side: `VIEWS_QUERY` (`packages/catalog/src/index.ts:137-143`) captures views in exposed
schemas **plus** anon/authenticated-usable unexposed schemas (wave-2d R2-C extends the GRANTS_QUERY
schema set at `:448-454` so their grants attach), records `unscannedViewSchemas` (`:604`), and
detects invoker views via the reloption regex
`security_invoker\s*=\s*(true|on|t|1|yes)` (case-insensitive, token-bounded, `:141`) — no longer
the literal `'security_invoker=true'` string test.

## Recall table (current metas, verified by the suite)

| #   | Case                                                             | Kind          | Result                                                                                                       |
| --- | ---------------------------------------------------------------- | ------------- | ------------------------------------------------------------------------------------------------------------ |
| 01  | V-C1 definer view exposed to anon+authenticated                  | control       | ✅ flagged                                                                                                   |
| 02  | V-C2 exposed materialized view                                   | control       | ✅ flagged                                                                                                   |
| 03  | V-C3 granted to `public` only                                    | control       | ✅ flagged                                                                                                   |
| 04  | V-C4 column-level `SELECT` grant                                 | control       | ✅ flagged (grants query collapses to role-level)                                                            |
| 05  | V-C5 definer view over fully RLS-secured table                   | control       | ✅ flagged (RLS on base table does not protect definer views)                                                |
| 06  | V-C6 definer view in configured exposed schema (own config.yaml) | control       | ✅ flagged                                                                                                   |
| 07  | V-E1 write-only view grants                                      | evasion-fixed | ✅ **FIXED** (`9c7ad00`, G1 — write grants flagged)                                                          |
| 08  | V-E2 view in unscanned schema (snapshot models captured view)    | evasion-fixed | ✅ **FIXED** (`9c7ad00`, G2 — `unscannedViewSchemas` scanned)                                                |
| 09  | V-E3 `public: true` resource silences view                       | evasion-fixed | ✅ **FIXED** (`9c7ad00`, G3 — info-level suppression trail)                                                  |
| 10  | V-E4 reloption spelling `security_invoker = on`                  | precision     | ✅ **FIXED** (`9c7ad00`) — reloption regex captures invoker; not flagged (regex awaits live-PG confirmation) |
| 11  | V-E5 materialized view write-only grants                         | evasion-fixed | ✅ **FIXED** (`9c7ad00`, G1)                                                                                 |
| 12  | V-E6 multi-role exposure                                         | evasion-fixed | ✅ **FIXED** (`9c7ad00`, G4) — one finding per role (public, anon, authenticated)                            |
| 13  | V-P1 security_invoker view                                       | precision     | ✅ not flagged                                                                                               |
| 14  | V-P2 granted only to non-Data-API roles                          | precision     | ✅ not flagged                                                                                               |
| 15  | V-P3 view without Data API grants                                | precision     | ✅ not flagged                                                                                               |
| 16  | V-P4 materialized view without Data API grants                   | precision     | ✅ not flagged                                                                                               |
| 17  | V-E2b catalog-faithful companion of 08                           | evasion-fixed | ✅ **FIXED** (same G2 fix; exercises the `unscannedViewSchemas` branch)                                      |

## Evasion gaps — WAVE-1 BASELINE (SUPERSEDED: all fixed; kept for history)

### G1. Write-only grants are invisible (cases 07, 11) — FIXED (`9c7ad00`)

- **Was:** the grant filter required `grant.privileges.includes('select')`; auto-updatable definer
  views granted only INSERT/UPDATE (and MV maintenance grants) executed writes with view-owner
  privileges, unflagged.
- **Fix:** the filter accepts any Data API privilege, and `definerViewFinding` phrases
  operation/expected/observed/remediation per privilege set instead of hardcoding `'select'`.

### G2. Views outside `database.exposedSchemas` are never scanned (cases 08, 17) — FIXED (`9c7ad00`, `a57d21c` R2-C)

- **Was:** `VIEWS_QUERY` filtered to exposed schemas and the rule re-checked `snapshot.schemas`, so
  a definer view in a `reporting` schema was invisible with no report of the blind spot.
- **Fix:** the catalog captures views in every schema where anon/authenticated hold USAGE, records
  `unscannedViewSchemas` (`packages/catalog/src/index.ts:604`), the rule scans those schemas
  (`packages/rules/src/index.ts:1443-1448`), and wave-2d R2-C extends the GRANTS_QUERY schema set
  so the captured views' grants actually attach.
- **Residual (strict-review R4):** the pre-fix "catalog never captures the view at all" scenario
  has no static test — case 17's snapshot now models the POST-fix capture (view entry +
  `unscannedViewSchemas:["reporting"]`), making it a companion of 08 on the same branch. A future
  live-DB golden test would cover the capture-side blind spot directly.

### G3. `public: true` resource silently silences the finding (case 09) — FIXED (`9c7ad00`)

- **Was:** a same-named `public: true` config resource suppressed the finding with zero trace.
- **Fix:** `suppressedViewFinding` (`packages/rules/src/index.ts:1327`) emits an info-level
  "suppressed by public resource" finding so every suppression is visible in review output.

### G4. One merged finding, no per-role verification (case 12) — FIXED (`9c7ad00`)

- **Was:** roles collapsed via `roles.join(', ')` into one finding; remediation was not
  actionable per role.
- **Fix:** one finding per (view, exposed role) — case 12 now asserts three TS-VIEW-001 findings
  (public, anon, authenticated), each with role-specific remediation. (The dynamic TS-DYN side
  still does not probe views; per-role static findings cover verification today.)

## Precision results

Cases 13–16 (all ✅): security-invoker views, non-Data-API grantees, ungranted views, and ungranted
materialized views are all correctly **not** flagged. No false positives among secure shapes.

**Case 10 (V-E4) — resolved (was: suspected false positive).** `ALTER VIEW ... SET
(security_invoker = on)` is now captured as invoker: `VIEWS_QUERY`
(`packages/catalog/src/index.ts:141`) matches reloptions case-insensitively with token boundaries
for `true|on|t|1|yes`, so the snapshot encodes `securityInvoker: true` and the rule stays silent.
⚠️ The regex still awaits live-PG normalization confirmation (`select reloptions from pg_class
where relname = 'v_org_invoices_si';` on PG 16) — but both plausible normalisations
(`security_invoker=on` / `security_invoker=true`) now match.

## Residual risks

- Case 10's reloption regex is not confirmed against a live PostgreSQL 15+/16 (both plausible
  normalisations match the regex, so the risk is low).
- The corpus pins catalog snapshots by hand; it cannot catch drift between `VIEWS_QUERY`/`GRANTS_QUERY` SQL
  and `catalogSnapshotSchema`. A future live-DB golden test would close that — and would also be the
  place to cover the pre-G2 "view never captured" blind spot (see G2 residual above).
- Meta descriptions on flipped cases 07/12/17 still carry present-tense pre-fix wording
  ("stays silent", "no per-role finding") flagged by strict-review R4; the `assert` blocks and
  `expected` notes carry the current truth. Refreshing the prose is a docs follow-up.
