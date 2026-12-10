# kordb

**Zero-Trust AI-Native Open-Source Multi-DB Workbench & MCP Engine**

<p>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/v/@ericseokgon/kordb?label=npm&color=3186ff" alt="npm"></a>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/dm/@ericseokgon/kordb?label=downloads&color=22c55e" alt="downloads"></a>
  <a href="https://github.com/EricSeokgon/kordb/releases"><img src="https://img.shields.io/github/v/release/EricSeokgon/kordb?label=release&color=0ea5e9" alt="release"></a>
  <a href="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml"><img src="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/EricSeokgon/kordb/stargazers"><img src="https://img.shields.io/github/stars/EricSeokgon/kordb?style=flat&color=3186ff" alt="stars"></a>
  <a href="https://github.com/EricSeokgon/kordb/blob/main/LICENSE"><img src="https://img.shields.io/github/license/EricSeokgon/kordb?label=license&color=4caf50" alt="license"></a>
</p>

[한국어](./README.md) · [Docker Cross-DB Example](./examples/federated-docker/README.md) · [Tauri Desktop App](./apps/desktop/README.md) · [Changelog](./CHANGELOG.md) · [Launch & MCP Registry Guide](./docs/LAUNCH_GUIDE.md) · [Security Policy](./SECURITY.md)

`kordb` lets AI agents (Claude Code, Cursor, Claude Desktop, and local Ollama) safely query heterogeneous enterprise databases and propose writes with **real-time human-in-the-loop approval**. It federates PostgreSQL, MySQL, SQLite, Oracle, MSSQL, Tibero, and local Parquet/CSV files into unified DuckDB virtual views while applying **local PII masking, deterministic HMAC pseudonymization, hardened SQL AST defense, and tamper-evident SHA-256 audit logging**.

<!-- VERSION_STATUS_START -->
> **Status:** v2.0.0 Release (MIT License · Zero-Dependency Core · 56 Automated Security & Integration Tests Passing)
<!-- VERSION_STATUS_END -->

## Key Capabilities

- **Zero-Trust Secret Vault & Runtime Config Loader**: Local `AES-256-GCM` credential vault (`vault://`) with automatic `kordb.catalog.yaml` / `kordb.policy.yaml` loading (`resolveRuntimeConfigs`) that blocks plaintext passwords and SSH keys at load time.
- **Hardened SQL AST Firewall & Cost Guard**: Blocks stacked queries, DDL/DML in read-only mode, DML hidden inside CTEs, `WHERE`-clause side-channel access to denied columns, `CROSS JOIN`s, excessive nesting, and heavy `EXPLAIN` scans.
- **Korean & Enterprise PII Protection (10 Types)**: Real-time masking for RRN, mobile numbers, cards, Korean business/corporate IDs, passports, driver's licenses, and bank accounts, plus session-consistent HMAC pseudonymization (`PERSON_<6hex>`) that preserves `JOIN`/`GROUP BY` utility without exposing raw values to external LLMs.
- **Multi-DB Virtualization & SSH Tunneling**: In-process DuckDB federation across PostgreSQL, MySQL, SQLite, Parquet/CSV, Oracle, MSSQL, and Tibero over loopback-only OpenSSH tunnels (`127.0.0.1`).
- **Real-Time MCP ↔ `kordb ui` Approval Bridge**: Write proposals from MCP (`kordb_propose_write`) stream live via SSE (`/api/events`) to `kordb ui` for human approval/rejection.
- **Interactive Shell, Diagnostics & Compliance**: Interactive zero-trust SQL REPL (`kordb shell`), role-scoped schema inspection (`kordb describe`), `kordb doctor` environment audit, `kordb policy-check` security regression suite, formula-injection-safe `kordb export`, ISMS-P `kordb compliance` Markdown reports, and engine-integrated offline-safe `SecurityAlerter` webhooks.
- **Air-Gapped Local AI & Tauri v2 Desktop**: Loopback-only Ollama NL2SQL (`kordb ask`) and a least-privilege Tauri v2 native desktop app (`apps/desktop`).

## Quick Start

```bash
npx -y @ericseokgon/kordb demo
npx -y @ericseokgon/kordb init
npx -y @ericseokgon/kordb describe sales.customer_orders_v
npx -y @ericseokgon/kordb shell
npx -y @ericseokgon/kordb setup
npx -y @ericseokgon/kordb ui
npx -y @ericseokgon/kordb doctor
npx -y @ericseokgon/kordb policy-check
npx -y @ericseokgon/kordb ask "Show recent customer order totals" --execute
```

## License

MIT License © EricSeokgon
