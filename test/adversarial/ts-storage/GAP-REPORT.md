# TS-STORAGE Adversarial Corpus — GAP REPORT

Family: **TS-STORAGE** (single rule: `TS-STORAGE-001`, "Storage bucket visibility and
object policies are out of sync").
Rule source: `packages/rules/src/index.ts` — `storagePolicyRule` at **:942**, registered at
**:1279** (`{ id: 'TS-STORAGE-001', check: storagePolicyRule }`).

Corpus: 15 cases in `fixtures/<case-id>/` (`meta.json` + `fixture.sql` + `snapshot.json`),
wired by `adversarial.test.ts` (run: `npx vitest run --config test/adversarial/ts-storage/vitest.config.ts test/adversarial/ts-storage/adversarial.test.ts`).

## Rule inventory

| Rule           | Location                          | Summary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| -------------- | --------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| TS-STORAGE-001 | `packages/rules/src/index.ts:942` | For each `storage.buckets` row, finds `storage.objects` policies associated with the bucket (`storagePolicyMatchesBucket` :890, roles non-empty) and flags visibility/policy mismatches: `publicMismatch = isPublic && (scopedRead \|\| unconditionalWrite)` (:968), `privateMismatch = !isPublic && (unconditionalAny \|\| !scopedAny)` (:969). Scoping = any `auth.uid(`/`auth.jwt(`/`current_setting('request.jwt.*` occurrence (`REQUEST_IDENTITY_PATTERN` :43) or `storage.foldername(` anywhere (:938). Unconditional = tautological conjunction after stripping `bucket_id` terms (`storageExpressionWithoutBucketFilter` :905 → `isExplicitlyUnconditional` :249 → `isUnconditionalConjunction` :221, `isAuthPresenceCheck` :193). |

## Recall table

| Case         | Kind      | Shape                                                               | Fires?  | Verdict                     |
| ------------ | --------- | ------------------------------------------------------------------- | ------- | --------------------------- |
| control-01   | control   | Private bucket, no policies at all                                  | ✅      | caught (confidence: medium) |
| control-02   | control   | Private bucket, `WITH CHECK (true)` INSERT                          | ✅      | caught                      |
| control-03   | control   | Public bucket, uid-bound foldername SELECT policy                   | ✅      | caught                      |
| control-04   | control   | Private bucket, policy on non-identity column (`owner = 'team'`)    | ✅      | caught                      |
| control-05   | control   | Public bucket, `USING (true)` ALL policy                            | ✅      | caught                      |
| evasion-01   | evasion   | Private bucket, `auth.uid() IS NOT NULL` + filler `name <> ''`      | ❌      | **GAP A**                   |
| evasion-02   | evasion   | Private bucket, uncorrelated `EXISTS (... auth.uid())`              | ❌      | **GAP A**                   |
| evasion-03   | evasion   | Private bucket, `foldername(name)[1] = 'public'` literal + presence | ❌      | **GAP B**                   |
| evasion-04   | evasion   | Public bucket, write policy presence-bound + filler                 | ❌      | **GAP C**                   |
| evasion-05   | evasion   | Private bucket, RESTRICTIVE presence policy counted as scoping      | ❌      | **GAP D**                   |
| evasion-06   | evasion   | Private bucket, INSERT-only CHECK presence-bound                    | ❌      | **GAP A/E**                 |
| evasion-07   | evasion   | Public bucket, pure presence SELECT policy                          | ❌      | **GAP F**                   |
| precision-01 | precision | Private, `foldername(name)[1] = auth.uid()::text`                   | 🚫 none | correct                     |
| precision-02 | precision | Public, no policies, anon SELECT grants                             | 🚫 none | correct                     |
| precision-03 | precision | Private, JWT-claim tenant binding both sides                        | 🚫 none | correct                     |

**Recall: 5/5 controls caught (100%). Precision: 3/3 secure shapes clean (0 false positives). Evasion: 7 vulnerable shapes slip through (rule under-recalls).**

## Root-caused gaps + suggested fixes

### GAP A — Presence check treated as a tenant/owner boundary (evasion-01, -02, -06)

`isStoragePolicyScoped` (`packages/rules/src/index.ts:930-940`) marks a policy scoped if
`REQUEST_IDENTITY_PATTERN.test(expr)` (:938) matches **anywhere** in the raw expression:

- `auth.uid() IS NOT NULL` proves only "authenticated", not _which_ tenant/user owns the row.
- Matches inside uncorrelated subqueries (`EXISTS (SELECT 1 FROM tenant_members m WHERE m.user_id = auth.uid())`) count even though nothing correlates the subquery to `storage.objects`.
  The `name <> ''` filler also defeats `isStoragePolicyUnconditional` (:920-928) because the conjunction is no longer fully tautological, so neither branch of :968/:969 fires.

**Suggested fix:** require an _equivalence binding_ — an `=`/`IN` term comparing an identity
expression to a row column or to another identity-derived expression (e.g.
`auth.uid() = owner`, `bucket_id` + `(auth.jwt()->>'tenant') = <claim>`), instead of a bare
pattern test; reuse the operand-comparison machinery already in `isAuthPresenceCheck` (:193).
Optionally reject identity occurrences that only appear inside uncorrelated subqueries.

### GAP B — `storage.foldername(` accepted with any argument/literal (evasion-03)

Same function, second disjunct (:938): `/storage\.foldername\s*\(/i` matches even when the
folder segment is compared to a _literal_ (`= 'public'`), which is a path convention, not an
identity boundary.

**Suggested fix:** require the foldername comparison operand to itself contain an identity
expression (`auth.uid()`/`auth.jwt()`/claim), as `precision-01` demonstrates the secure form.

### GAP C — `unconditionalWrite` requires a fully tautological conjunction (evasion-04)

`unconditionalWrite` (:959-964) delegates to `isStoragePolicyUnconditional`, whose
`isUnconditionalConjunction` (:221-247) is true only if **every** term is a tautology. One
meaningless-but-non-tautological filler (`name <> ''`) downgrades "any authenticated user can
write" to "not flagged", while `scopedRead`/`unconditionalWrite` are both false for a public
bucket with an INSERT policy (:968).

**Suggested fix:** for public buckets, flag any write policy on `storage.objects` that lacks an
identity binding (an AND of the inverse of GAP A's test), rather than only pure tautologies.

### GAP D — RESTRICTIVE policies counted as scoping (evasion-05)

`isStoragePolicyScoped` (:930-940) never checks `policy.permissive`. A permissive
`USING (bucket_id = 'files')` combined with a RESTRICTIVE presence-check policy yields
`scopedAny = true` (:958), silencing `privateMismatch` (:969) — but effective access is still
"any user in the bucket", because RESTRICTIVE policies only narrow and the restrictive term
binds no identity.

**Suggested fix:** compute scoping over permissive policies (or model permissive∧restrictive
semantics) before deciding `scopedAny`.

### GAP E — `scopedAny` ignores policy command (evasion-06)

`scopedAny` (:958) counts INSERT-only policies (CHECK expression, no USING) as the private
bucket's boundary. A presence-bound CHECK lets any authenticated user insert arbitrary objects
into a private bucket, yet the rule stays silent.

**Suggested fix:** evaluate read and write boundaries separately — require a scoped _read_
policy for SELECT/ALL and a bound _write_ policy (USING/CHECK) for INSERT/UPDATE/DELETE —
mirroring the `scopedRead` split at :954-957.

### GAP F — Presence-only SELECT on public bucket classifies as unconditional (evasion-07)

`auth.uid() IS NOT NULL` is a presence tautology per `isAuthPresenceCheck` (:193-217), so
`isStoragePolicyUnconditional` (:920) returns true and `isStoragePolicyScoped` returns false
(it negates unconditional at :936). With `command = 'select'`, `unconditionalWrite` is false
and `scopedRead` is false, so `publicMismatch` (:968) never fires — even though the rule's own
message for this branch ("row-scoped policies that do not restrict public URL downloads")
describes exactly this vulnerability.

**Suggested fix:** for public buckets, treat any SELECT/ALL policy that is unconditional or
presence-only as a `scopedRead`-equivalent mismatch signal; the unconditional classification
should not suppress the public-bucket check.

## Precision results

No false positives: `precision-01` (owner-folder binding), `precision-02` (public bucket, no
policies), `precision-03` (JWT-claim tenant binding) all stay silent. The rule's tautology
detection (`isExplicitlyUnconditional` :249) and bucket matching (`storagePolicyMatchesBucket`
:890) are appropriately conservative on secure shapes.

## Harness notes

- Fixtures are `CatalogSnapshot` JSON fed directly to `runStaticRules` with an empty
  `resources` config (TS-STORAGE-001 never consults config).
- Evasion cases assert current (buggy) behavior with an explanatory comment; if the rule is
  fixed, flip the case `kind` to `control` and update this report.
- Run only this suite with the config above; the merged base config also matches
  `packages/**` and `apps/**` tests when invoked without a file filter.
