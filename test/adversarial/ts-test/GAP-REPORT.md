# TS-TEST adversarial corpus — harness guardrails (packages/runner safety functions)

**TS-TEST is not a detection family.** `TS-TEST-<sev>` is a synthetic rule id used only in
`packages/reporters/src/reporters.test.ts` to unit-test severity mapping. This corpus audits
TenantShield's OWN safety guards — the functions that are supposed to stop the tool from
touching production or mutating a user's database during "fixture setup".

Run: `npx vitest run --config test/adversarial/ts-test/vitest.config.ts`

## Guard inventory (packages/runner/src/index.ts)

| Guard                                                 | Line       | Protects against                                              |
| ----------------------------------------------------- | ---------- | ------------------------------------------------------------- |
| `assertNotProductionTarget`                           | :32        | dynamic tests against production-marked targets               |
| `inspectDatabaseTarget`                               | :56        | remote hosts, query-param host/port overrides, malformed URLs |
| `assertDynamicRoleSafe`                               | :118       | superuser / BYPASSRLS connections for dynamic tests           |
| `validateFixtureSetupSql` (+`fixtureStatementTokens`) | :391, :330 | transaction-control + side-effecting fixture SQL              |

## Recall table (17 cases: 7 control, 7 evasion, 3 precision)

| Case    | Kind      | Guard                        | Result                                                                                                 |
| ------- | --------- | ---------------------------- | ------------------------------------------------------------------------------------------------------ |
| c01–c07 | control   | all four                     | ✅ refused (marker token, superuser, BYPASSRLS, BEGIN, COPY PROGRAM, remote host, query-host override) |
| e01     | evasion   | notProduction                | ❌ GAP inert-by-default: `markers: []` never refuses, even `/production`                               |
| e02     | evasion   | notProduction                | ❌ GAP token-exact: `production_east` vs marker `prod` slips                                           |
| e03     | evasion   | notProduction                | ❌ GAP substring: `myprod` vs marker `prod` slips                                                      |
| e04     | evasion   | fixtureSql                   | ❌ GAP session side effect: `set_config('session_replication_role','replica')` not forbidden           |
| e05     | evasion   | fixtureSql                   | ❌ GAP file write: `COPY ... TO '/tmp/x.csv'` (only PROGRAM forbidden)                                 |
| e06     | evasion   | fixtureSql                   | ❌ GAP role mutation: `ALTER ROLE app_user NOLOGIN` during setup                                       |
| e07     | evasion   | fixtureSql                   | ❌ GAP destructive DML: `DELETE FROM tenants` during setup                                             |
| p01–p03 | precision | mixed/roleSafe/notProduction | ✅ clean inputs pass (localhost, safe role, staging_east vs marker prod)                               |

## Root-caused gaps + suggested fixes

1. **G-PROD-1 — marker matching is whole-token/exact only** (`:41-50`: lowercased field split on
   `[^a-z0-9]+`, compared with `===` or token inclusion). `production_east` and `myprod` slip a
   `prod` marker. Fix: match marker as prefix of any split token, or accept regex markers; keep
   precision cases p01/p03 silent (they must not over-match: `staging_east` must pass).
2. **G-PROD-2 — guard inert by default** (`markers = []` default at `:34`). Known install-audit
   CRITICAL (2026-12-09): docs now state the opt-in truth; shipping built-in default markers
   (prod, live, primary, production) merged with config is a product decision — corpus pins
   current behavior with e01.
3. **G-FX-1 — `FORBIDDEN_FIXTURE_FUNCTIONS` set incomplete** (`:368-383`): misses
   `set_config` (session-level replication-role / search_path swaps), `pg_terminate_backend`,
   `pg_cancel_backend`, `pg_reload_conf`, `pg_stat_file`, and statement-level side effects
   (`ALTER SYSTEM`, `ALTER ROLE`, `CREATE SUBSCRIPTION`). Fix: extend the set + add a
   statement-head denylist for ALTER SYSTEM/ROLE/USER, GRANT on system catalogs.
4. **G-FX-2 — no destructive-DML class**: `DELETE`/`TRUNCATE`/`DROP`/`ALTER` against existing
   tables pass `validateFixtureSetupSql` (e06/e07). Fixture setup should be additive-only;
   fix: deny destructive statement heads unless wrapped in an allowlisted setup marker.
5. **G-TARGET-1 — string-based host guard** cannot see DNS aliases or resolved IPs that point at
   production (inherent to hostname matching). Document as limitation, not fixable in-pure-function.

## Precision results

3/3 secure shapes stay silent (p01 clean local run, p02 safe role, p03 staging_east vs marker
prod). Any future marker-matching fix MUST keep these silent — they are the over-match tripwire.

## Notes

- Evasion tests pin CURRENT behavior; when a gap is fixed, flip `expect` in `cases.json` and
  delete the GAP comment (same promote-on-fix contract as the other families).
- Harness: `cases.json` (17 entries) + `guardrails.test.ts`; config spreads root manually
  (mergeConfig include-concatenation leak fixed 2026-12-09).
