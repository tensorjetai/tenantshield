# Changelog

All notable changes to TenantShield are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
