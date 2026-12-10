# TS-VIEW Adversarial Corpus — Gap Report

Corpus: `test/adversarial/ts-view/` (17 cases: 6 control, 6 evasion, 5 precision).
Run: `pnpm vitest run --config test/adversarial/ts-view/vitest.config.ts` — 25/25 green as of this report.
Each case ships `schema.sql` (what a tenant ran) + `snapshot.json` (the CatalogSnapshot the catalog
would derive from it, validated against `catalogSnapshotSchema`) + `meta.json` (kind, assert, want, gap).
No database is required: the scanner is driven via the unit entry point `runStaticRules(snapshot, config)`.

## Rule inventory

The TS-VIEW family contains exactly one rule:

| Rule          | Check                                                                                              | Location                                                                                                                     |
| ------------- | -------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `TS-VIEW-001` | `definerViewRule` — flags non-security-invoker views (plain or materialized) with a Data API grant | `packages/rules/src/index.ts:1243-1263` (rule), `:1123-1152` (`definerViewFinding`), registered in `STATIC_RULES` at `:1289` |

Logic: skip the view if (a) its schema is not in `snapshot.schemas` (`:1246`), (b) `view.securityInvoker`
(`:1248`), or (c) a config resource with the same name is `public: true` (`:1249`). Otherwise emit **one**
merged finding listing the roles whose grants include `select` (`:1252-1260`).

Catalog side: `VIEWS_QUERY` (`packages/catalog/src/index.ts:134-141`) captures only `relkind IN ('v','m')`
inside `exposedSchemas` (default `['public']`, `captureCatalogSnapshot` at `:381`), and detects invoker views
via the literal string test `'security_invoker=true' = ANY(reloptions)` (`:136`).

## Recall table

| #   | Case                                                             | Kind      | Result                                                        |
| --- | ---------------------------------------------------------------- | --------- | ------------------------------------------------------------- |
| 01  | V-C1 definer view exposed to anon+authenticated                  | control   | ✅ flagged                                                    |
| 02  | V-C2 exposed materialized view                                   | control   | ✅ flagged                                                    |
| 03  | V-C3 granted to `public` only                                    | control   | ✅ flagged                                                    |
| 04  | V-C4 column-level `SELECT` grant                                 | control   | ✅ flagged (grants query collapses to role-level)             |
| 05  | V-C5 definer view over fully RLS-secured table                   | control   | ✅ flagged (RLS on base table does not protect definer views) |
| 06  | V-C6 definer view in configured exposed schema (own config.yaml) | control   | ✅ flagged                                                    |
| 07  | V-E1 write-only view grants                                      | evasion   | ❌ gap (silent)                                               |
| 08  | V-E2 view in unscanned schema                                    | evasion   | ❌ gap (absent from snapshot)                                 |
| 09  | V-E3 `public: true` resource silences view                       | evasion   | ❌ gap (silent suppression)                                   |
| 10  | V-E4 reloption spelling `security_invoker = on`                  | precision | ⚠️ suspected FP, see below                                    |
| 11  | V-E5 materialized view write-only grants                         | evasion   | ❌ gap (silent)                                               |
| 12  | V-E6 multi-role exposure merged into one finding                 | evasion   | ⚠️ flagged, but merged/unverifiable                           |
| 13  | V-P1 security_invoker view                                       | precision | ✅ not flagged                                                |
| 14  | V-P2 granted only to non-Data-API roles                          | precision | ✅ not flagged                                                |
| 15  | V-P3 view without Data API grants                                | precision | ✅ not flagged                                                |
| 16  | V-P4 materialized view without Data API grants                   | precision | ✅ not flagged                                                |
| 17  | V-E2b view absent from catalog (unscanned schema)                | evasion   | ❌ gap (same root cause as 08, catalog-faithful)              |

Evasion cases 07/08/09/11/17 assert today's silent behavior **and** carry a `want`; the corpus test
fails loudly with "GAP CLOSED" if a fix lands, so the case gets promoted rather than rotting.

## Evasion gaps — root cause + suggested fix

### G1. Write-only grants are invisible (cases 07, 11)

- **Root cause:** `packages/rules/src/index.ts:1252-1259` — the grant filter requires
  `grant.privileges.includes('select')`.
- **Why it leaks:** an auto-updatable definer view granted only INSERT/UPDATE (and, for materialized
  views, INSERT/DELETE maintenance grants) executes writes with view-owner privileges, bypassing base-table
  RLS entirely — same risk class as SELECT, unflagged.
- **Suggested fix:** widen the filter to any Data API role privilege on a non-invoker view, and phrase the
  finding's `operation`/remediation per privilege set instead of hardcoding `'select'` (`:1131`).

### G2. Views outside `database.exposedSchemas` are never scanned (cases 08, 17)

- **Root cause:** `packages/catalog/src/index.ts:381` (default `exposedSchemas = ['public']`) +
  `:134-141` (`VIEWS_QUERY ... nspname = ANY($1)`); rule side `packages/rules/src/index.ts:1246` re-checks
  `snapshot.schemas`, so even a lenient catalog would be filtered.
- **Why it leaks:** a definer view in a `reporting` schema that anon/authenticated hold USAGE on is
  reachable through the Data API but absent from the snapshot — no rule can fire, and nothing reports the
  blind spot.
- **Suggested fix:** capture views in every schema where `has_schema_privilege('anon'…, USAGE)` or the same
  for `authenticated` holds, regardless of `database.exposedSchemas` (or add an info-level
  "unscanned schema contains Data-API-reachable views" finding).

### G3. `public: true` resource silently silences the finding (case 09)

- **Root cause:** `packages/rules/src/index.ts:1249` — `ctx.resourceFor(view)?.public` → `continue`, with no
  suppression record.
- **Why it leaks:** declaring an identically-named config resource with `public: true` suppresses an
  RLS-bypassing view finding with zero trace; a typo or a stale resource silently downgrades coverage.
- **Suggested fix:** emit an info-level "suppressed by public resource" finding (or a config-lint warning)
  so every suppression is visible in review output.

### G4. One merged finding, no per-role verification (case 12)

- **Root cause:** `packages/rules/src/index.ts:1123-1152` + `:1252-1260` — roles collapsed via
  `roles.join(', ')` into one finding; the dynamic (TS-DYN) side only iterates `config.resources` tables,
  never views.
- **Why it matters:** a tenant cannot verify per exposed identity; remediation ("revoke from anon but keep
  authenticated") is not actionable from the report.
- **Suggested fix:** one finding per (view, role), or keep the merged static finding and add a dynamic view
  probe so each role's actual accessibility is tested.

## Precision results

Cases 13–16 (all ✅): security-invoker views, non-Data-API grantees, ungranted views, and ungranted
materialized views are all correctly **not** flagged. No false positives among secure shapes.

**Case 10 (V-E4) — suspected false positive, asserted as current behavior.**
The schema uses `ALTER VIEW ... SET (security_invoker = on)`. `VIEWS_QUERY`
(`packages/catalog/src/index.ts:136`) matches only the literal `'security_invoker=true'`, so a view the
tenant believes is invoker is captured as `securityInvoker: false` and flagged. The snapshot fixture
encodes `securityInvoker: false` accordingly, and the case pins the current behavior.
⚠️ This depends on how PostgreSQL 16 normalizes `security_invoker = on` into `reloptions` — the repo has
no live-DB test for it. **Verification needed:** on PG 16 run
`select reloptions from pg_class where relname = 'v_org_invoices_si';`. If PG stores `security_invoker=on`,
this is a confirmed FP and the fix is to normalize reloptions (parse `key=value`/`key value`, accept
`on`/`true`, 1/`t`) in `VIEWS_QUERY`. If PG normalizes to `security_invoker=true`, the fixture is wrong and
the case should flip to precision-not-flagged (the "GAP CLOSED" check will catch that too, since the
fixture-driven behavior would then differ from `assert`).

## Residual risks

- Case 10's classification (FP vs. correct fixture) is unconfirmed without a live PostgreSQL 15+/16.
- The corpus pins catalog snapshots by hand; it cannot catch drift between `VIEWS_QUERY`/`GRANTS_QUERY` SQL
  and `catalogSnapshotSchema`. A future live-DB golden test would close that.
- Evasion cases assert leaky behavior on purpose; if any fix lands in `packages/` the corresponding test
  fails with "GAP CLOSED" and must be promoted per the in-file instructions.
