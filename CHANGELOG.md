# Changelog

All notable changes to TenantShield are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-10

### Added

- Adversarial regression corpus: 147 targeted cases across 8 rule families (`test/adversarial/`)
  with per-rule recall and precision gates, a promote-on-fix contract, and fixture-to-snapshot
  drift guards.
- View capture covers anon/authenticated-reachable unexposed schemas (`unscannedViewSchemas`);
  view findings are per exposed role with privilege-aware wording; `public: true` suppressions
  leave an info-level trail instead of vanishing.
- TS-STORAGE-001 scoping requires a binding comparison (identity or foldername against a column
  reference), not mere identity presence; public-bucket rules distinguish permissive from
  restrictive policies.
- TS-RLS-003 flags unverified boundaries: app-GUC-sourced identity, and identity bound to a
  column other than the configured tenant column.
- TS-FN-001/002 cover definer trigger functions; TS-FN-002 compares search_path elements
  literally (quoted or case-changed elements are unsafe) and drops `pg_temp` from the
  SECURITY DEFINER allowlist.
- TS-PERF-002 tenant-column inference accepts bare tenant/org columns, reversed operand order,
  and quoted identifiers.
- Runner degrades per resource on fixture-setup failure; SQLSTATE-21000 findings name the
  failing probe scenario with scenario-appropriate confidence.

### Changed

- Fixture setup is additive-first: examples and `docs/fixtures.md` seed idempotently with
  `INSERT ... ON CONFLICT`.
- Catalog capture resolves grants to effective Data API role rows and excludes system schemas
  from reachable-schema capture.

### Breaking

- Fixture SQL with destructive heads (DELETE, TRUNCATE, DROP, ALTER) or system-level statements
  (ALTER SYSTEM/ROLE/USER, CREATE SUBSCRIPTION, COPY PROGRAM) is refused at scan time; migrate
  fixtures to additive-first seeding (see `docs/fixtures.md`).
- SECURITY DEFINER `search_path` containing `pg_temp` is now flagged (TS-FN-002); previously
  allowed.

### Fixed

- PostgreSQL catalog capture on databases without anon/authenticated roles (oid-based schema
  privilege checks); false positives over pg_catalog/information_schema views on stock
  PostgreSQL; TS-DYN-SUBQUERY findings describe the failing probe accurately.

## [0.2.4] - 2026-12-03

### Added

- `SECURITY.md`, `CHANGELOG.md`, and `CONTRIBUTING.md` launch documentation.

### Changed

- Updated runtime dependencies (`pg` 8.23.1, `yaml` 2.9.1) and GitHub Actions workflows.

## [0.2.3] - 2026-11-18

### Fixed

- Storage metadata isolation and scalar/public-grant RLS handling.

### Changed

- SARIF `documentationUrl` now points at the `tensorjetai/tenantshield` org path.
- Packed tarball paths prefixed with `./` for npm publish.

## [0.2.2] - 2026-11-16

### Added

- OIDC npm trusted-publishing workflow and `version:bump` helper.
- New rules: auth-only RLS boundaries, storage `IN`/`ANY`/public-write gaps, and materialized-view remediation.

## [0.2.1] - 2026-11-13

### Changed

- GitHub org moved to `tensorjetai`.

## [0.2.0] - 2026-11-13

### Added

- Initial public Apache-2.0 open-core release: read-only catalog checks (`TS-RLS-*`, `TS-FT-*`, `TS-FN-*`, `TS-VIEW-*`, `TS-STORAGE-*`, `TS-PERF-*`, `TS-DYN-*`), rollback-only authorization tests for `anon`/`authenticated`, SARIF/JSON/Markdown output with baseline diffing, `tenantshield init`, and the local stdio MCP server (`tenantshield-mcp`).

[0.2.4]: https://github.com/tensorjetai/tenantshield/releases/tag/v0.2.4
[0.2.3]: https://github.com/tensorjetai/tenantshield/releases/tag/v0.2.3
