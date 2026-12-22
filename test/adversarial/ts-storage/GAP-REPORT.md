# TS-STORAGE Adversarial Corpus — GAP REPORT

Family: **TS-STORAGE** (single rule: `TS-STORAGE-001`, "Storage bucket visibility and
object policies are out of sync").
Rule source: `packages/rules/src/index.ts` — `storagePolicyRule` at **:1062**, registered at
**:1494** (`{ id: 'TS-STORAGE-001', check: storagePolicyRule }`).

Corpus: 16 cases in `fixtures/<case-id>/` (`meta.json` + `fixture.sql` + `snapshot.json`),
wired by `adversarial.test.ts` (run: `npx vitest run --config test/adversarial/ts-storage/vitest.config.ts test/adversarial/ts-storage/adversarial.test.ts`).

> **STATUS (strict-review R4 refresh, 2026-12-09): all wave-1 gaps CLOSED.**
> Wave-2b P3 (commit `ca3808d`, "fix(rules): wave-2b P3 storage scoping gaps A-F") fixed every
> evasion: scoping now requires a **binding** comparison (`isStorageIdentityBinding` :1023),
> public-bucket writes/reads have dedicated mismatch branches, and scoping is computed over
> **permissive** policies only. Cases evasion-01..07 were promoted to `kind: "evasion-fixed"`
> and now assert that TS-STORAGE-001 fires.
> **precision-03 was RECLASSIFIED** (2026-12-09): its "JWT-claim tenant binding" compares
> `auth.jwt()` with `current_setting('request.jwt.claims')` — both read the same request JWT,
> so the comparison is a **self-identity tautology** that binds no row (identity-vs-identity is
> explicitly excluded in `isStorageIdentityBinding`). It is now `kind: "evasion-fixed"` and
> TS-STORAGE-001 correctly fires on it.
> **precision-04 added** (strict-review R4 precision-coverage regression): the reclassification
> left no precision case asserting the canonical secure binding `<column> = (select auth.uid())`
> passes `isStorageIdentityBinding`; `precision-04-owner-eq-select-auth-uid` restores that guard.
> The wave-1 analysis below is kept **as a labelled, superseded baseline** only.

## Rule inventory (current)

| Rule           | Location                           | Summary                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------- | ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TS-STORAGE-001 | `packages/rules/src/index.ts:1062` | For each `storage.buckets` row, finds `storage.objects` policies associated with the bucket (`storagePolicyMatchesBucket` :976) and flags visibility/policy mismatches over **permissive** policies: `publicMismatch = isPublic && (unconditionalWrite \|\| unrestrictedPublicWrite \|\| publicRlsSelect)`; `privateMismatch = !isPublic && (unconditionalAny \|\| !scopedAny)`, with `scopedAny` also true when only RESTRICTIVE policies exist (deny-by-default, :1077-1078). **Scoping = `isStorageIdentityBinding` (:1023)**: an AND-term containing an identity (`REQUEST_IDENTITY_PATTERN` :43) or `storage.foldername(` that is NOT a bare presence check and pairs identity/foldername with a column reference (either order) — foldername-vs-literal, identity-vs-identity, and literal/bool/null operands bind nothing. Unconditional = tautological conjunction after stripping `bucket_id` terms (`storageExpressionWithoutBucketFilter` :991 → `isExplicitlyUnconditional` :258 → `isUnconditionalConjunction` :223). |

## Recall table (current metas, verified by the suite — 17/17 pass)

| Case         | Kind          | Shape                                                                           | Fires?  | Verdict                                                           |
| ------------ | ------------- | ------------------------------------------------------------------------------- | ------- | ----------------------------------------------------------------- |
| control-01   | control       | Private bucket, no policies at all                                              | ✅      | caught (confidence: medium)                                       |
| control-02   | control       | Private bucket, `WITH CHECK (true)` INSERT                                      | ✅      | caught                                                            |
| control-03   | control       | Public bucket, uid-bound foldername SELECT policy                               | ✅      | caught                                                            |
| control-04   | control       | Private bucket, policy on non-identity column (`owner = 'team'`)                | ✅      | caught                                                            |
| control-05   | control       | Public bucket, `USING (true)` ALL policy                                        | ✅      | caught                                                            |
| evasion-01   | evasion-fixed | Private bucket, `auth.uid() IS NOT NULL` + filler `name <> ''`                  | ✅      | **FIXED** (wave-2b `ca3808d`, GAP A)                              |
| evasion-02   | evasion-fixed | Private bucket, uncorrelated `EXISTS (... auth.uid())`                          | ✅      | **FIXED** (wave-2b `ca3808d`, GAP A)                              |
| evasion-03   | evasion-fixed | Private bucket, `foldername(name)[1] = 'public'` literal + presence             | ✅      | **FIXED** (wave-2b `ca3808d`, GAP B)                              |
| evasion-04   | evasion-fixed | Public bucket, write policy presence-bound + filler                             | ✅      | **FIXED** (wave-2b `ca3808d`, GAP C)                              |
| evasion-05   | evasion-fixed | Private bucket, RESTRICTIVE presence policy counted as scoping                  | ✅      | **FIXED** (wave-2b `ca3808d`, GAP D)                              |
| evasion-06   | evasion-fixed | Private bucket, INSERT-only CHECK presence-bound                                | ✅      | **FIXED** (wave-2b `ca3808d`, GAP E)                              |
| evasion-07   | evasion-fixed | Public bucket, pure presence SELECT policy                                      | ✅      | **FIXED** (wave-2b `ca3808d`, GAP F)                              |
| precision-01 | precision     | Private, `foldername(name)[1] = auth.uid()::text`                               | 🚫 none | correct                                                           |
| precision-02 | precision     | Public, no policies, anon SELECT grants                                         | 🚫 none | correct                                                           |
| precision-03 | evasion-fixed | Private, JWT-claim compared with `request.jwt.claims` (self-identity tautology) | ✅      | **RECLASSIFIED 2026-12-09** — binds no row; now correctly flagged |
| precision-04 | precision     | Private, `owner = (select auth.uid())` (canonical identity-vs-column binding)   | 🚫 none | correct (added wave-2d R4)                                        |

**Recall: 5/5 controls caught, 7/7 former evasions now caught (100% adversarial recall). Precision: 3/3 secure shapes clean, 0 false positives.**

## Root-caused gaps — WAVE-1 BASELINE (SUPERSEDED: all fixed in wave-2b `ca3808d`; kept for history)

### GAP A — Presence check treated as a tenant/owner boundary (evasion-01, -02, -06) — FIXED

`isStoragePolicyScoped` (`packages/rules/src/index.ts:930-940`) marks a policy scoped if
`REQUEST_IDENTITY_PATTERN.test(expr)` (:938) matches **anywhere** in the raw expression:

- `auth.uid() IS NOT NULL` proves only "authenticated", not _which_ tenant/user owns the row.
- Matches inside uncorrelated subqueries (`EXISTS (SELECT 1 FROM tenant_members m WHERE m.user_id = auth.uid())`) count even though nothing correlates the subquery to `storage.objects`.
  The `name <> ''` filler also defeats `isStoragePolicyUnconditional` (:920-928) because the conjunction is no longer fully tautological, so neither branch of :968/:969 fires.

**Fix landed (wave-2b `ca3808d`):** `isStorageIdentityBinding` (:1023) requires an equivalence
binding — identity/foldername paired with a column reference — instead of a bare pattern test,
and rejects bare presence checks (`isAuthPresenceCheck`).

### GAP B — `storage.foldername(` accepted with any argument/literal (evasion-03) — FIXED

Same function, second disjunct (:938): `/storage\.foldername\s*\(/i` matches even when the
folder segment is compared to a _literal_ (`= 'public'`), which is a path convention, not an
identity boundary.

**Fix landed (wave-2b `ca3808d`):** foldername only counts as scoping when compared to an
identity, as `precision-01` demonstrates the secure form.

### GAP C — `unconditionalWrite` requires a fully tautological conjunction (evasion-04) — FIXED

`unconditionalWrite` (:959-964) delegates to `isStoragePolicyUnconditional`, whose
`isUnconditionalConjunction` (:221-247) is true only if **every** term is a tautology. One
meaningless-but-non-tautological filler (`name <> ''`) downgrades "any authenticated user can
write" to "not flagged", while `scopedRead`/`unconditionalWrite` are both false for a public
bucket with an INSERT policy (:968).

**Fix landed (wave-2b `ca3808d`):** `unrestrictedPublicWrite` (:1088-1097) flags any permissive
write policy on a public bucket lacking an identity binding.

### GAP D — RESTRICTIVE policies counted as scoping (evasion-05) — FIXED

`isStoragePolicyScoped` (:930-940) never checks `policy.permissive`. A permissive
`USING (bucket_id = 'files')` combined with a RESTRICTIVE presence-check policy yields
`scopedAny = true` (:958), silencing `privateMismatch` (:969) — but effective access is still
"any user in the bucket", because RESTRICTIVE policies only narrow and the restrictive term
binds no identity.

**Fix landed (wave-2b `ca3808d`):** scoping is computed over permissive policies only, with a
deny-by-default branch (`scopedAny = ... || denyByDefault`, :1074-1076).

### GAP E — `scopedAny` ignores policy command (evasion-06) — FIXED

`scopedAny` (:958) counts INSERT-only policies (CHECK expression, no USING) as the private
bucket's boundary. A presence-bound CHECK lets any authenticated user insert arbitrary objects
into a private bucket, yet the rule stays silent.

**Fix landed (wave-2b `ca3808d`):** a presence-bound INSERT-only CHECK is not a binding, so
`scopedAny` stays false and `privateMismatch` fires.

### GAP F — Presence-only SELECT on public bucket classifies as unconditional (evasion-07) — FIXED

`auth.uid() IS NOT NULL` is a presence tautology per `isAuthPresenceCheck` (:193-217), so
`isStoragePolicyUnconditional` (:920) returns true and `isStoragePolicyScoped` returns false
(it negates unconditional at :936). With `command = 'select'`, `unconditionalWrite` is false
and `scopedRead` is false, so `publicMismatch` (:968) never fires — even though the rule's own
message for this branch ("row-scoped policies that do not restrict public URL downloads")
describes exactly this vulnerability.

**Fix landed (wave-2b `ca3808d`):** `publicRlsSelect` (:1099-1103) treats ANY permissive
SELECT/ALL policy on a public bucket as the mismatch — a public bucket must not rely on
storage.objects RLS for downloads at all.

## Precision results (current)

No false positives: `precision-01` (foldername-vs-identity owner binding), `precision-02`
(public bucket, no policies — intentional public downloads), and `precision-04` (canonical
`<column> = (select auth.uid())` owner binding) all stay silent. The binding classifier
(`isStorageIdentityBinding` :1023) and bucket matching (`storagePolicyMatchesBucket` :976) are
appropriately conservative on secure shapes.

`precision-03` is **not** a precision case any more: the JWT-claim comparison is a
self-identity tautology (both operands read the same request JWT; identity-vs-identity is
explicitly excluded at the binding check), so TS-STORAGE-001 firing on it is the correct
outcome and the case now asserts that.

## Harness notes

- Fixtures are `CatalogSnapshot` JSON fed directly to `runStaticRules` with an empty
  `resources` config (TS-STORAGE-001 never consults config).
- `evasion-fixed` cases assert that the rule now fires (deduped ruleId set); if a future change
  reopens a gap, the suite fails.
- Kind contract: >=4 controls, >=6 adversarial (evasion/evasion-fixed), >=2 precision — enforced
  by the suite's discovery test.
- Run only this suite with the config above; the merged base config also matches
  `packages/**` and `apps/**` tests when invoked without a file filter.
