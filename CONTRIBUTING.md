# Contributing to TenantShield

TenantShield is a local-first TypeScript CLI that finds Supabase/PostgreSQL Row-Level Security tenant-isolation failures. The core property to protect: it produces evidence, not guesses — deterministic checks, rollback-only dynamic tests, and zero data leaving your machine.

## Before you start

- Requirements: Node.js 22+, pnpm 10+. Dynamic tests need Docker + Supabase CLI (or a plain PostgreSQL instance with a TenantShield config).
- Install: `pnpm install --frozen-lockfile`
- Read [`docs/rules.md`](docs/rules.md), [`docs/safety.md`](docs/safety.md), and [`docs/limitations.md`](docs/limitations.md).

## Local loop

```bash
pnpm build            # build all packages
pnpm test             # unit suite
pnpm test:integration # integration suite
pnpm lint             # eslint
pnpm format:check     # prettier
pnpm typecheck        # tsc --noEmit
```

The five-minute smoke test is the quickstart in [README.md](README.md) (`examples/secure` against a local Supabase stack).

## Adding or changing a rule

1. Rules live under `packages/rules`; findings shapes under `packages/findings`.
2. Every rule needs fixture coverage: a fixture that triggers it and one that must not. See [`docs/fixtures.md`](docs/fixtures.md).
3. Dynamic (`TS-DYN-*`) rules must remain rollback-only — no committed writes, ever.
4. Update `docs/rules.md` and the README rule table in the same PR.

False positives on real Supabase/PostgreSQL schemas are the most useful issues you can file. Include the table/RLS policy DDL (sanitized) and the expected outcome.

## Scope

This repository is the Apache-2.0 open-core CLI and MCP server. Migration-rehearsal pipelines, evidence bundles, portfolio dashboards, and licensing live in the commercial distribution and are out of scope here. Do not add features that require sending schema or data to any TensorJet service — local-first is the product.

## Pull requests

- One rule or one fix per PR.
- `pnpm lint`, `pnpm typecheck`, `pnpm test` must pass; include `pnpm pack:verify` output if you touched packaging.
- Never weaken the rollback-only guarantee or the "evidence, not audit" disclaimer language.

## Reporting security issues

See [SECURITY.md](SECURITY.md). Do not open a public issue for unpatched vulnerabilities.
