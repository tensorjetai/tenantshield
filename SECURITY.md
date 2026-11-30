# Security Policy

TenantShield is a local-first CLI. It reads your database catalog and runs authorization cases inside transactions that are rolled back. It does not send your schema, data, or credentials anywhere — all execution happens against a database URL you provide, from your machine.

## Reporting a Vulnerability

If you find a security vulnerability in TenantShield itself (the CLI, the MCP server, or this repository's tooling), report it privately:

- **Email:** support@tensorjetai.com — include "TenantShield security" in the subject.
- Or open a **private security advisory**: https://github.com/tensorjetai/tenantshield/security/advisories/new

Please do not open a public issue for unpatched vulnerabilities. We aim to acknowledge within 3 business days and ship a fix or guidance within 30 days for confirmed issues.

## What this tool does — and does not — guarantee

TenantShield produces **evidence, not a formal audit, security proof, compliance certification, or legal guarantee**:

- Static catalog checks (`TS-RLS-*`, `TS-FT-*`, `TS-DYN-*`, …) find likely Row-Level Security gaps; they do not prove the absence of them.
- Dynamic cases test the roles and operations you configure. An untested role, operation, or table is an untested path, not a safe one.
- **Run dynamic cases only against disposable local or staging databases.** Transaction rollback does not undo sequence advancement or trigger side effects. Never point `tenantshield test` at production.
- A clean run means "no configured case leaked", not "tenant isolation is correct".

See [`docs/limitations.md`](docs/limitations.md) and [`docs/safety.md`](docs/safety.md) for the full boundary.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 0.2.x   | ✅        |

Security fixes ship in the next release; older versions are not back-patched while the project is pre-1.0.
