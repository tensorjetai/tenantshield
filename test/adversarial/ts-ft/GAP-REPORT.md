# TS-FT Adversarial Corpus — GAP-REPORT

Family: **TS-FT-001** (`exposedForeignTableRule`, `packages/rules/src/index.ts:1197-1201`).
Corpus: `test/adversarial/ts-ft/` — 12 cases (4 control, 6 evasion, 2 precision), driven through
`runStaticRules(snapshot, config)` (`packages/rules/src/index.ts:1296`) with hand-built
`CatalogSnapshot`s validated against `catalogSnapshotSchema`.

Run: `pnpm vitest run --config test/adversarial/ts-ft/vitest.config.ts` (19 tests, all green).

## 1. Rule inventory

The rule flags a table when ALL of these gates pass:

| #   | Gate                                                                                          | Location                                                                                                |
| --- | --------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------- |
| 1   | table present in `snapshot.tables`                                                            | `packages/rules/src/index.ts:1168` (`scannableTables` iterates `ctx.snapshot.tables` only)              |
| 2   | `snapshot.schemas.includes(table.schema)`                                                     | `packages/rules/src/index.ts:1169`                                                                      |
| 3   | matched resource is not `public: true`                                                        | `packages/rules/src/index.ts:1170` (`configuredResource` at `:24-31`, default schema `public`)          |
| 4   | direct grant of select/insert/update/delete to a literal `public`/`anon`/`authenticated` role | `packages/rules/src/index.ts:31-40` (`hasDataApiTableAccess`; role list `:34`, privilege list `:36-38`) |
| 5   | `table.isForeign === true`                                                                    | `packages/rules/src/index.ts:1199`                                                                      |

Capture-side facts (`packages/catalog/src/index.ts`):

- `isForeign` = `relation_kind === 'f'` (`:450`), but the field is **optional** in the zod schema (`:32`).
- `TABLES_QUERY` captures relkind `r,p,f` (`:131`); views/materialized views go to `VIEWS_QUERY` (`:134-140`).
- `snapshot.schemas = exposedSchemas` (`:556`); `snapshot.tables` is filtered to exposed schemas
  (+ `storage.objects` only) (`:557-561`); FK-dependency tables in private schemas land in
  `fixtureTables` (`:562-566`, optional field `:95`) — **no static rule reads `fixtureTables`**.
- `GRANTS_QUERY` probes only `anon`/`authenticated`/`public` (`:227`) and requires schema USAGE
  (`:236-240`); role-membership inheritance is never resolved.
- Foreign tables are excluded from RLS-family rules (`:807`, `:1177`, `:1205`), so TS-FT-001 is the
  family's only line of defence for foreign-table exposure.

## 2. Recall table (current rule pack)

| Case                                 | Kind      | Shape                                            | TS-FT-001 today                        | Correct? |
| ------------------------------------ | --------- | ------------------------------------------------ | -------------------------------------- | -------- |
| 01-foreign-table-anon-select         | control   | public foreign table, anon SELECT                | fires (1)                              | yes      |
| 02-foreign-table-authenticated-write | control   | GRANT ALL to authenticated                       | fires (1)                              | yes      |
| 03-foreign-table-dual-role           | control   | anon + authenticated                             | fires (1), roles `anon, authenticated` | yes      |
| 04-two-foreign-tables                | control   | two foreign tables, anon SELECT                  | fires (2)                              | yes      |
| 05-membership-role-indirection       | evasion   | grant to member role of `authenticated`          | silent                                 | **no**   |
| 06-unexposed-schema-drift            | evasion   | foreign table in schema ∉ `snapshot.schemas`     | silent                                 | **no**   |
| 07-public-resource-silencing         | evasion   | foreign table shadows `public: true` resource    | silent                                 | **no**   |
| 08-view-indirection                  | evasion   | anon reads foreign data via exposed view         | silent                                 | **no**   |
| 09-function-indirection              | evasion   | anon reads foreign data via definer function     | silent                                 | **no**   |
| 10-missing-isforeign-flag            | evasion   | `isForeign` omitted from snapshot                | silent                                 | **no**   |
| 11-foreign-table-no-data-api-grants  | precision | foreign table, only service_role/postgres grants | silent                                 | yes      |
| 12-native-table-not-foreign          | precision | native table with anon CRUD                      | silent                                 | yes      |

Recall on vulnerable shapes: 4/10 (controls only). Precision: 2/2.

## 3. Root-caused gaps and proposed fixes

### FT-E1 — role-membership indirection (case 05)

- **Root cause:** `packages/rules/src/index.ts:34` — `hasDataApiTableAccess` matches only the
  literal roles `public`/`anon`/`authenticated`. `GRANT SELECT ON ft TO reporting_role;
GRANT reporting_role TO authenticated;` leaks fully but matches no listed role.
  Capture side agrees (`packages/catalog/src/index.ts:227` probes only those three roles), so the
  exposure is invisible end-to-end.
- **Fix:** resolve membership at capture (e.g. `pg_has_role(data_role, grantee, 'MEMBER')` in
  `GRANTS_QUERY`) or attribute inherited grants to the effective Data API role in the rule.

### FT-E2 — schema-visibility gate / exposed-schema drift (case 06)

- **Root cause:** `packages/rules/src/index.ts:1169` — a table is scannable only when its schema is
  in `snapshot.schemas`. If PostgREST exposes a schema the scanner config omits (drift), or the
  table arrives via the FK-dependency path, foreign tables are never scanned: capture puts such
  tables in `fixtureTables` (`packages/catalog/src/index.ts:562-566`), which no rule reads.
- **Fix:** scan `fixtureTables` for foreign tables with Data API grants (or drop the schema gate
  for foreign tables, which are dangerous wherever they live), and add a config/PostgREST drift
  check that fails when an exposed schema is absent from `exposedSchemas`.

### FT-E3 — `public: true` escape hatch (case 07)

- **Root cause:** `packages/rules/src/index.ts:1170` — `!ctx.resourceFor(table)?.public` exempts the
  table **before** the `isForeign` filter (`:1199`). A foreign table shadowing a configured public
  resource name is silently exempt, even though foreign tables cannot have RLS.
- **Fix:** apply the `public: true` exemption only when `!table.isForeign`; foreign tables with Data
  API grants should always be flagged.

### FT-E4 — view indirection (case 08)

- **Root cause:** `packages/rules/src/index.ts:1197-1201` — the rule scans `snapshot.tables` only;
  `snapshot.views` is never consulted and no view→base-relation dependency is tracked (views are
  captured without base references, `packages/catalog/src/index.ts:62-68`). A view over a foreign
  table granted to anon leaks remote rows with zero TS-FT findings.
- **Fix:** capture view dependencies (`pg_depend`) and flag foreign tables reachable from
  Data-API-exposed views, attributing the finding to the base foreign table.

### FT-E5 — function indirection (case 09)

- **Root cause:** same tables-only scan (`packages/rules/src/index.ts:1197-1201`);
  `snapshot.functions` is never consulted for foreign-table reachability. A SECURITY DEFINER
  function executable by anon reads remote rows while the foreign table itself carries no grant.
  (TS-FN-001 may fire on the function, but the foreign-table exposure stays unattributed.)
- **Fix:** correlate definer functions with foreign-table reads (`pg_depend`) and emit an FT finding
  when such a function is executable by Data API roles.

### FT-E6 — optional `isForeign` flag trusted (case 10)

- **Root cause:** `packages/rules/src/index.ts:1199` — `.filter((table) => table.isForeign)` treats
  a missing flag as native; `isForeign` is optional in the snapshot schema
  (`packages/catalog/src/index.ts:32`) although capture always knows it (`:450`). A snapshot from an
  older/hand-written exporter downgrades foreign tables to native: no TS-FT-001, **and** the
  foreign-table exemptions in RLS rules (`:807`, `:1205`) still apply — total silence.
- **Fix:** make `isForeign` required in `catalogTableSchema` (capture always emits it), or have the
  rule fail loudly on snapshots missing the field.

## 4. Precision results

- **FT-P1** (foreign table, only `service_role`/`postgres` grants): no TS-FT-001 — correct; the
  Data API grant gate (`:34-38`) excludes trusted-only roles.
- **FT-P2** (native table with anon CRUD): no TS-FT-001 — correct; the rule is scoped to
  `isForeign` tables. (RLS-family findings on the same fixture are out of scope here.)

## 5. Notes / limits

- `fixture.sql` files are human-readable documentation of each shape; the executable artefact is
  `snapshot.json` (validated against the real catalog schema at load time). There is no
  SQL→catalog parser in-repo (`packages/catalog` captures from a live PostgreSQL instance), so
  fixture/mirror agreement is enforced by schema validation plus review, as in the TS-VIEW corpus.
- Evasion cases pin today's leaky behaviour (`assert`) and record the desired behaviour (`want`);
  the companion "gap is still open" test fails loudly once a fix lands, forcing promotion of the
  case to a control and a report update.
- The family `vitest.config.ts` copies the ts-rls `mergeConfig(base, …)` approach but re-pins
  `test.include` after merging, because `mergeConfig` concatenates include arrays and the ts-rls
  form would also collect the entire packages/apps suite.
