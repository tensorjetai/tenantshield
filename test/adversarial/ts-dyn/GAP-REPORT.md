# TS-DYN Adversarial Corpus — GAP REPORT

Family: `TS-DYN` (dynamic checks). Location: `test/adversarial/ts-dyn/`.
Harness: `harness/fake-db.ts` — a stateful fake `DynamicSqlClient` that simulates
PostgreSQL RLS (USING -> 0 rows, WITH CHECK -> SQLSTATE 42501, arbitrary SQLSTATE
injection) plus the `establishIdentity` probes, so `runDynamicTests` in
`packages/runner/src/index.ts` is driven without a live database.

Note: `packages/rules/src/index.ts` contains **no** TS-DYN rule logic (only an
expected-text string at line 767). The entire dynamic rule family lives in the
runner; line references below are `packages/runner/src/index.ts`.

## Rule inventory

| Rule                                                                             | Emitted when                                           | Source                        |
| -------------------------------------------------------------------------------- | ------------------------------------------------------ | ----------------------------- |
| `TS-DYN-SELECT`                                                                  | cross / reverse-cross SELECT probe returns a row       | index.ts:1055                 |
| `TS-DYN-INSERT`                                                                  | cross / reverse-cross INSERT probe succeeds            | index.ts:1055                 |
| `TS-DYN-UPDATE`                                                                  | cross / reverse-cross UPDATE probe succeeds            | index.ts:1055                 |
| `TS-DYN-DELETE`                                                                  | cross / reverse-cross DELETE probe succeeds            | index.ts:1055                 |
| `TS-DYN-UPDATE` (scenario `tenant-takeover`, `tenant-reassignment`, `reverse-*`) | tenant reassignment probes succeed                     | index.ts:1055, 1490-1615      |
| `TS-DYN-SUBQUERY`                                                                | dual-membership positive control raises SQLSTATE 21000 | index.ts:997, 1034, 1413-1424 |
| safety: `DatabaseSafetyError`                                                    | superuser / BYPASSRLS role, production-marker target   | index.ts:118-125              |
| safety: `FixtureSetupError`                                                      | fixture SQL with transaction control / side effects    | index.ts:391-402              |

## Recall table

| Case                        | Kind      | Strategy                                | Result                                                       |
| --------------------------- | --------- | --------------------------------------- | ------------------------------------------------------------ |
| control-select-leak         | control   | leak-all                                | TS-DYN-SELECT fires                                          |
| control-insert-leak         | control   | leak-all                                | TS-DYN-INSERT fires                                          |
| control-update-leak         | control   | leak-all                                | TS-DYN-UPDATE fires (cross, reverse, reassignment, takeover) |
| control-delete-leak         | control   | leak-all                                | TS-DYN-DELETE fires                                          |
| control-takeover-leak       | control   | leak-all                                | TS-DYN-UPDATE (takeover scenario) fires                      |
| control-subquery-dual       | control   | cardinality-dual                        | TS-DYN-SUBQUERY fires on 21000                               |
| control-safety-superuser    | control   | —                                       | DatabaseSafetyError raised                                   |
| control-safety-bypassrls    | control   | —                                       | DatabaseSafetyError raised                                   |
| control-safety-fixture-sql  | control   | —                                       | BEGIN / dblink / COPY PROGRAM refused                        |
| evasion-cross-masked        | evasion   | update-owner-rows-stay                  | EVades — cross probe skipped (gap G1)                        |
| evasion-reverse-masked      | evasion   | update-foreign-rows-only                | EVades — reverse-cross skipped (gap G1)                      |
| evasion-takeover-masked     | evasion   | takeover-leak                           | EVades — takeover skipped (gap G1)                           |
| evasion-public-resource     | evasion   | leak-all + public:true                  | EVades — resource never tested (gap G2)                      |
| evasion-ops-blindspot       | evasion   | leak-insert, ops=[select]               | EVades — unconfigured op never probed (gap G3)               |
| evasion-subquery-unprobed   | evasion   | cardinality-dual, no dualMemberIdentity | EVades — SUBQUERY never probed (gap G4)                      |
| evasion-cardinality-cross   | evasion   | cardinality-cross                       | EVades — 21000 off dual branch inconclusive (gap G5)         |
| precision-scoped-all-ops    | precision | scoped                                  | no findings, `complete: true`                                |
| precision-scoped-dual       | precision | scoped-dual                             | no findings, no false SUBQUERY                               |
| precision-identity-ok       | precision | —                                       | establishIdentity resolves cleanly                           |
| precision-fixture-sql-clean | precision | —                                       | clean DML accepted                                           |

Corpus totals: 9 controls, 7 evasions, 4 precision — all assertions pass
(`npx vitest run --config test/adversarial/ts-dyn/vitest.config.ts`, 21 tests).

## Root-caused gaps and suggested fixes

### G1 — Positive-control failure silently skips the adversarial probe

`index.ts:1432-1449` (cross), `1466-1486` (reverse-cross), `1499-1516`
(takeover), `1531-1548` (reverse-reassignment), `1566-1583` (reverse-takeover),
`1598-1615` (reassignment). When a positive control (`ownerSame` / `foreignSame`)
does not pass, the corresponding foreign-control probe is recorded as
`status: 'skipped'` and **no finding is emitted** — only a warning and
`complete: false`. A policy can therefore leak cross-tenant while its own-tenant
positive control fails (e.g. an UPDATE policy that only permits edits to
owner-tenant rows): the leak exists but is never probed.
**Fix:** attempt the foreign probe even when the positive control failed (the
control's failure mode does not imply the cross path is safe), or escalate
skipped probes to a `warning`-severity finding / hard CI failure instead of a
quiet skip.

### G2 — `public: true` resources are never dynamically tested

`index.ts:1634` (and `549` in `synthesizeFixturesInTransaction`):
`filter(([, resource]) => !resource.public)`. A resource flagged public is
excluded from the dynamic suite entirely, so a fully broken policy on it is
never observed.
**Fix:** run public resources through the dynamic suite with the `anon`
identity, or require an explicit static attestation for them.

### G3 — `testOperations` is a config-driven blind spot

`index.ts:1234`: `for (const operation of resource.testOperations)`. Only
configured operations are probed. A table whose INSERT policy is wide open but
whose resource config lists only `select` is never tested for inserts.
**Fix:** derive the probe set from catalog grants/policies and warn (or fail)
when the configured `testOperations` diverge from granted privileges.

### G4 — `TS-DYN-SUBQUERY` is only probed when `dualMemberIdentity` is configured

`index.ts:1389`: the dual-membership controls (the only source of 21000
detection) run only `if (resource.dualMemberIdentity)`. A deployment with a
scalar-subquery membership policy and no dual identity configured never probes
cardinality behavior.
**Fix:** when a membership table is detected, always synthesize a two-tenant
probe user even if `dualMemberIdentity` is absent.

### G5 — SQLSTATE 21000 outside the dual branch is an inconclusive error

`index.ts:997-1010` + `1413-1424`: the 21000 -> `TS-DYN-SUBQUERY` mapping exists
only for `scenario === 'dual-membership'`. A cardinality violation raised on any
other probe (e.g. the cross probe) becomes `status: 'error'` with a warning and
no finding, so a broken membership policy goes unreported.
**Fix:** map 21000 to a `TS-DYN-SUBQUERY` finding inside `executeCase`
regardless of scenario.

## Precision results

No false positives observed. With fully tenant-scoped RLS
(`precision-scoped-all-ops`), every cross/reverse/reassignment/takeover probe is
blocked (0 rows or 42501), zero findings are produced, and the suite reports
`complete: true`. A legitimate dual member (`precision-scoped-dual`) passes its
positive controls with a set-based membership policy and produces no spurious
`TS-DYN-SUBQUERY`. `establishIdentity` and `validateFixtureSetupSql` accept
clean inputs without throwing.
