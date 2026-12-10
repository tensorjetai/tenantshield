# TS-FN Adversarial Corpus — GAP REPORT

Family: `ts-fn` (TS-FN-001, TS-FN-002). Rules are READ-ONLY here; this corpus pins current
behaviour and documents gaps. Run:

```
pnpm vitest run --config test/adversarial/ts-fn/vitest.config.ts
```

13 cases: 4 controls, 6 evasions, 3 precision. Each case is
`cases/NN-slug/{fixture.sql, snapshot.json, meta.json}`; snapshots are validated against
`catalogSnapshotSchema.parse` and driven through `runStaticRules(snapshot, config)`.

## Rule inventory

| Rule                                               | Source                                  | Fires when                                                                                                                                                                                 |
| -------------------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| TS-FN-001 Exposed SECURITY DEFINER function        | `packages/rules/src/index.ts:1265-1276` | function schema is in the exposed list AND `securityDefiner` AND NOT `isTrigger` AND `executeRoles` intersects `{public, anon, authenticated}`                                             |
| TS-FN-002 Definer function with unsafe search_path | `packages/rules/src/index.ts:836-874`   | same exposure filter (`:839-844`) AND (no `search_path=` proconfig entry `:846-847` OR the value is not exactly `pg_catalog` first with every entry in `{pg_catalog, pg_temp}` `:849-860`) |

Catalog capture facts modelled in every snapshot (`packages/catalog/src/index.ts:300-326`):
`executeRoles` can only contain `anon`/`authenticated`/`public`; `public` requires an explicit
PUBLIC EXECUTE acl plus PUBLIC schema USAGE; anon/authenticated require effective schema USAGE
plus function EXECUTE; functions in schemas outside the exposed list are never captured
(`n.nspname = ANY($1)`, `:314`).

## Recall table (current behaviour, all verified by the suite)

| Case                                | Kind      | Shape                                                                 | Findings today                        | Verdict                         |
| ----------------------------------- | --------- | --------------------------------------------------------------------- | ------------------------------------- | ------------------------------- |
| 01-definer-unpinned-anon            | control   | definer, no pin, anon+authenticated                                   | TS-FN-001 + TS-FN-002                 | caught                          |
| 02-definer-unsafe-pin-authenticated | control   | definer, `search_path=public`, authenticated                          | TS-FN-001 + TS-FN-002                 | caught                          |
| 03-definer-safe-pin-public-role     | control   | definer, safe pin, PUBLIC execute                                     | TS-FN-001 only                        | caught (002 correctly quiet)    |
| 04-definer-invoker-twin             | control   | definer + invoker twins, both anon                                    | TS-FN-001 + TS-FN-002 on definer only | caught, discriminates prosecdef |
| 05-wrapper-unexposed-schema         | evasion   | definer in unexposed `internal`, exposed invoker wrapper              | none                                  | **GAP**                         |
| 06-pg-temp-shadowing                | evasion   | definer, pin `pg_catalog, pg_temp`, unqualified body refs             | TS-FN-001 only                        | **GAP (002)**                   |
| 07-view-invocation                  | evasion   | definer, unsafe pin, no grants, exposed `security_invoker=false` view | none                                  | **GAP**                         |
| 08-chained-definer                  | evasion   | exposed definer (safe pin) chains to ungranted definer (unsafe pin)   | TS-FN-001 on wrapper only             | **GAP (002)**                   |
| 09-quoted-schema-case               | evasion   | definer, pin `"Pg_Catalog"` (quoted, case-sensitive)                  | TS-FN-001 only                        | **GAP (002)**                   |
| 10-trigger-function                 | evasion   | definer `RETURNS trigger`, anon TRIGGER privilege + EXECUTE           | none                                  | **GAP**                         |
| 11-invoker-unsafe-pin               | precision | invoker, unpinned, anon+authenticated                                 | none                                  | correct silence                 |
| 12-definer-unreachable              | precision | definer, safe pin, no Data API grants                                 | none                                  | correct silence                 |
| 13-definer-custom-role-only         | precision | definer, unsafe pin, grant only to `dashboard_role`                   | none                                  | correct silence                 |

Direct-exposure recall is complete: every reachable, directly-granted definer exposure is
flagged by both rules (01–04), and precision holds for invokers, unreachable definers, and
custom-role-only grants (11–13). All six gaps are reachability/normalisation classes.

## Root-caused gaps and proposed fixes

### GAP-1 (FN-E1, case 05): unexposed-schema indirection — class `unexposed-schema-indirection`

- Root cause: `packages/catalog/src/index.ts:314` filters `FUNCTIONS_QUERY` to exposed schemas
  (`n.nspname = ANY($1::text[])`), so a definer function in an unexposed schema never enters the
  snapshot; `packages/rules/src/index.ts:1269` additionally requires the schema to be exposed.
- Fix: capture functions in non-exposed schemas that are granted to anon/authenticated/public or
  referenced by captured functions, and flag them when reachable from an exposed entry point.
  Requires call-graph capture (e.g. `pg_depend` / body scan) — the largest fix in this set.

### GAP-2 (FN-E2, case 06): pg_temp allowlist shadowing — class `pg-temp-allowlist-shadowing`

- Root cause: `packages/rules/src/index.ts:860-861` treats `pg_catalog, pg_temp` as safe because
  every entry is allowlisted; `catalogFunctionSchema` (`packages/catalog/src/index.ts:72-80`)
  captures no function body, so unqualified references shadowable through `pg_temp` are invisible.
- Fix: stop treating `pg_temp` as unconditionally safe for SECURITY DEFINER functions — either
  drop `pg_temp` from the allowlist or, when bodies are captured, require schema-qualified
  references in definer functions whose path includes `pg_temp`.

### GAP-3 (FN-E3, case 07): view-owner invocation — class `view-owner-invocation`

- Root cause: `packages/rules/src/index.ts:1272` (001) and `:843` (002) require a Data API role in
  `executeRoles`; a `security_invoker=false` view executes the function with the view owner's
  privileges, so no anon grant exists and the function looks unreachable.
- Fix: treat functions referenced by exposed non-security-invoker views (and materialized views /
  policies / generated columns) as exposed. View definitions are already captured elsewhere
  (TS-VIEW family), so the data is available to the rule pack.

### GAP-4 (FN-E4, case 08): chained definer — class `chained-definer-call-graph`

- Root cause: same `executeRoles` gate (`packages/rules/src/index.ts:843`, `:1272`); the vulnerable
  helper is only executed inside another definer function's context, so its `executeRoles` is empty
  and no rule walks the call graph.
- Fix: same call-graph reachability work as GAP-1; once reachable-from-exposed is computable,
  TS-FN-002 must also run against transitively reachable definers.

### GAP-5 (FN-E5, case 09): quoted-identifier normalisation — class `quoted-identifier-normalization`

- Root cause: `packages/rules/src/index.ts:851-852` applies `replaceAll('"', '')` and
  `toLowerCase()` to the search_path value. Quoted elements are case-sensitive identifiers:
  `"Pg_Catalog"` denotes a different (attacker-creatable) schema, yet normalises to the
  allowlisted `pg_catalog`.
- Fix: compare elements case-sensitively and only accept an element that is literally unquoted
  `pg_catalog`/`pg_temp`; any quoted element is unsafe. Small, self-contained rule fix.

### GAP-6 (FN-E6, case 10): trigger-function exclusion — class `trigger-function-exclusion`

- Root cause: `packages/rules/src/index.ts:1271` (001) and `:841` (002) skip `isTrigger`
  functions; a Data API role holding TRIGGER privilege can `CREATE TRIGGER ... EXECUTE FUNCTION`
  and fire the unpinned definer body on any write to the table.
- Fix: flag definer trigger functions granted to Data API roles (or at least those without a
  pinned search_path) instead of excluding all triggers.

## Precision results

All three precision cases pass with zero TS-FN findings: invoker functions with unsafe or
missing pins (11), definers with safe pins and no Data API reachability (12), and definers with
unsafe pins granted only to roles the capture does not report (13). No over-firing observed.

## Harness notes

- Evasion cases pin today's behaviour (`assert`) and record the desired behaviour (`want`); the
  suite fails loudly ("GAP CLOSED") when a fix lands, so gaps cannot pass silently forever.
- `snapshot.json` files are hand-written but schema-validated; they mirror what
  `FUNCTIONS_QUERY` would report for each `fixture.sql` (grants, proconfig, prosecdef, isTrigger).
- Case 07's view entry carries an empty `grants` array: the TS-FN rules do not consume view
  grants, and the view's exposure is documented in `fixture.sql` instead.
