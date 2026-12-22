# TS-FN Adversarial Corpus — GAP REPORT

Family: `ts-fn` (TS-FN-001, TS-FN-002). Rules are READ-ONLY here; this corpus pins current
behaviour and documents gaps. Run:

```
pnpm vitest run --config test/adversarial/ts-fn/vitest.config.ts
```

> **STATUS (strict-review R4 refresh, 2026-12-09).** Wave-2b P3 (commit `aeea864`, "fix(rules):
> wave-2b P3 fn gaps G2/G5/G6") closed GAP-2 (pg_temp allowlist), GAP-5 (quoted-identifier
> normalisation) and GAP-6 (trigger exclusion; refined by wave-2d `a57d21c` R1-M3 — TS-FN-001
> keeps excluding triggers because the write-path risk is search_path, not execute exposure).
> Cases 06/09/10 are `kind: "evasion-fixed"` and now assert the rules fire. GAP-1/3/4 (call-graph
> and view-owner reachability) remain OPEN (cases 05, 07, and the helper half of 08).
> **Strict-review R4-C fix (this wave):** case 03's `fixture.sql` had drifted from its re-pinned
> `snapshot.json` (`pg_catalog, pg_temp` vs `pg_catalog`); the fixture now pins unquoted
> `pg_catalog` only, the meta description is corrected, and the harness gained a
> **fixture↔snapshot drift guard** (SET search_path elements vs snapshot proconfig, ts-rls
> precedent) so this class of unfaithful-snapshot drift fails loudly.

13 cases: 4 controls, 3 evasions (open), 3 evasion-fixed, 3 precision. Each case is
`cases/NN-slug/{fixture.sql, snapshot.json, meta.json}`; snapshots are validated against
`catalogSnapshotSchema.parse` and driven through `runStaticRules(snapshot, config)`.

## Rule inventory (current)

| Rule                                               | Source                                                  | Fires when                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| -------------------------------------------------- | ------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TS-FN-001 Exposed SECURITY DEFINER function        | `packages/rules/src/index.ts:1479` (registered `:1507`) | function schema is in the exposed list AND `securityDefiner` AND NOT `isTrigger` AND `executeRoles` intersects `{public, anon, authenticated}`                                                                                                                                                                                                                                                                                                                                                                                         |
| TS-FN-002 Definer function with unsafe search_path | `packages/rules/src/index.ts:916` (registered `:1493`)  | same exposure filter (plus the definer-trigger branch from wave-2d R1-M3) AND (no `search_path=` proconfig entry OR the pin is not safe). **Safe = `pg_catalog` first and every element exactly `pg_catalog` after literal normalisation** (unquoted elements lowercase-fold, quoted elements keep their case verbatim): `pg_temp` left the allowlist (wave-2b GAP-2), and quoted or differently-cased elements are distinct identifiers and unsafe (wave-2b GAP-5) — `"Pg_Catalog"` is an attacker-creatable schema, not `pg_catalog` |

Catalog capture facts modelled in every snapshot (`packages/catalog/src/index.ts:322` FUNCTIONS_QUERY):
`executeRoles` can only contain `anon`/`authenticated`/`public`; `public` requires an explicit
PUBLIC EXECUTE acl plus PUBLIC schema USAGE; anon/authenticated require effective schema USAGE
plus function EXECUTE; functions in schemas outside the exposed list are never captured
(`n.nspname = ANY($1)`).

## Recall table (current metas, verified by the suite — 18/18 pass incl. drift guard)

| Case                                | Kind          | Shape                                                                                                                            | Findings                                                                                      | Verdict                                              |
| ----------------------------------- | ------------- | -------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------- | ---------------------------------------------------- |
| 01-definer-unpinned-anon            | control       | definer, no pin, anon+authenticated                                                                                              | TS-FN-001 + TS-FN-002                                                                         | caught                                               |
| 02-definer-unsafe-pin-authenticated | control       | definer, `search_path=public`, authenticated                                                                                     | TS-FN-001 + TS-FN-002                                                                         | caught                                               |
| 03-definer-safe-pin-public-role     | control       | definer, safe pin (unquoted `pg_catalog` only — fixture re-synced to snapshot, R4-C), PUBLIC execute                             | TS-FN-001 only                                                                                | caught (002 correctly quiet)                         |
| 04-definer-invoker-twin             | control       | definer + invoker twins, both anon                                                                                               | TS-FN-001 + TS-FN-002 on definer only                                                         | caught, discriminates prosecdef                      |
| 05-wrapper-unexposed-schema         | evasion       | definer in unexposed `internal`, exposed invoker wrapper                                                                         | none                                                                                          | **GAP (open)**                                       |
| 06-pg-temp-shadowing                | evasion-fixed | definer, pin `pg_catalog, pg_temp`, unqualified body refs                                                                        | TS-FN-001 + TS-FN-002                                                                         | **FIXED** (`aeea864`, GAP-2)                         |
| 07-view-invocation                  | evasion       | definer, unsafe pin, no grants, exposed `security_invoker=false` view                                                            | none                                                                                          | **GAP (open)**                                       |
| 08-chained-definer                  | evasion       | exposed definer (pg_temp pin) chains to ungranted definer (unsafe pin)                                                           | TS-FN-001 + TS-FN-002 on the wrapper (outer pin now unsafe via GAP-2); helper still invisible | **GAP (open**, helper half)                          |
| 09-quoted-schema-case               | evasion-fixed | definer, pin `"Pg_Catalog"` (quoted, case-sensitive)                                                                             | TS-FN-001 + TS-FN-002                                                                         | **FIXED** (`aeea864`, GAP-5)                         |
| 10-trigger-function                 | evasion-fixed | definer `RETURNS trigger`, anon TRIGGER privilege + EXECUTE                                                                      | TS-FN-002 only                                                                                | **FIXED** (`aeea864` GAP-6, refined `a57d21c` R1-M3) |
| 11-invoker-unsafe-pin               | precision     | invoker, unpinned, anon+authenticated                                                                                            | none                                                                                          | correct silence                                      |
| 12-definer-unreachable              | precision     | definer, `pg_catalog, pg_temp` pin, no Data API grants (executeRoles gate keeps 002 quiet even though the pin is no longer safe) | none                                                                                          | correct silence                                      |
| 13-definer-custom-role-only         | precision     | definer, unsafe pin, grant only to `dashboard_role`                                                                              | none                                                                                          | correct silence                                      |

Direct-exposure recall is complete: every reachable, directly-granted definer exposure is
flagged (01–04), pg_temp/quoted/trigger pins are all caught (06/09/10), and precision holds for
invokers, unreachable definers, and custom-role-only grants (11–13). The three remaining gaps
are all reachability classes (unexposed schema, view-owner invocation, chained definer).

## Root-caused gaps — current status

### GAP-1 (FN-E1, case 05): unexposed-schema indirection — OPEN

- Root cause: `packages/catalog/src/index.ts` FUNCTIONS_QUERY filters to exposed schemas
  (`n.nspname = ANY($1::text[])`), so a definer function in an unexposed schema never enters the
  snapshot; the rule additionally requires the schema to be exposed.
- Fix: capture functions in non-exposed schemas that are granted to anon/authenticated/public or
  referenced by captured functions, and flag them when reachable from an exposed entry point.
  Requires call-graph capture (e.g. `pg_depend` / body scan) — the largest fix in this set.

### GAP-2 (FN-E2, case 06): pg_temp allowlist shadowing — FIXED (`aeea864`)

- Was: `pg_catalog, pg_temp` counted as safe; caller-created temp objects could shadow unqualified
  references inside the definer body.
- Fix: `pg_temp` left the allowlist entirely — a SECURITY DEFINER search_path containing `pg_temp`
  now fires TS-FN-002 (`securityDefinerSearchPathRule`, `packages/rules/src/index.ts:916`).

### GAP-3 (FN-E3, case 07): view-owner invocation — OPEN

- Root cause: both rules require a Data API role in `executeRoles`; a `security_invoker=false`
  view executes the function with the view owner's privileges, so no anon grant exists.
- Fix: treat functions referenced by exposed non-security-invoker views (and materialized views /
  policies / generated columns) as exposed.

### GAP-4 (FN-E4, case 08): chained definer — OPEN (helper half)

- Root cause: same `executeRoles` gate; the vulnerable helper is only executed inside another
  definer function's context.
- Note: since GAP-2 landed, the outer wrapper `api.read()` (pg_temp pin) is itself flagged, but
  the chained helper with `search_path=public` and empty executeRoles is still invisible.
- Fix: same call-graph reachability work as GAP-1.

### GAP-5 (FN-E5, case 09): quoted-identifier normalisation — FIXED (`aeea864`)

- Was: the pin value was unquoted and lowercased, collapsing `"Pg_Catalog"` to `pg_catalog`.
- Fix: elements are compared literally — quoted elements keep their case verbatim, unquoted
  elements fold to lowercase; only unquoted `pg_catalog` (and nothing else) is safe.

### GAP-6 (FN-E6, case 10): trigger-function exclusion — FIXED (`aeea864`, refined `a57d21c` R1-M3)

- Was: both rules skipped `isTrigger` functions entirely.
- Fix: a definer trigger function exposed to a Data API role with an unsafe (here: unpinned)
  search_path fires TS-FN-002. TS-FN-001 keeps excluding triggers: the write-path risk is
  search_path, not execute exposure.

## Precision results

All three precision cases pass with zero TS-FN findings: invoker functions with unsafe or
missing pins (11), definers with no Data API reachability (12 — the executeRoles gate, not the
pin, is what keeps this quiet), and definers with unsafe pins granted only to roles the capture
does not report (13). No over-firing observed.

## Harness notes

- Evasion cases pin today's behaviour (`assert`) and record the desired behaviour (`want`); the
  suite fails loudly ("GAP CLOSED") when a fix lands, so gaps cannot pass silently forever.
- `evasion-fixed` cases (06/09/10) assert the FIXED behaviour with an `expected.note` citing the
  fixing commit; a regression fails the suite.
- `snapshot.json` files are hand-written but schema-validated; they mirror what
  `FUNCTIONS_QUERY` would report for each `fixture.sql` (grants, proconfig, prosecdef, isTrigger).
- **Drift guard (added wave-2d R4):** every fixture `SET search_path = ...` is compared against
  the snapshot's `proconfig` for captured functions (ts-rls drift-guard precedent), after case 03
  shipped an unfaithful snapshot that hid a rule-behaviour change behind a green control.
- Case 07's view entry carries an empty `grants` array: the TS-FN rules do not consume view
  grants, and the view's exposure is documented in `fixture.sql` instead.
