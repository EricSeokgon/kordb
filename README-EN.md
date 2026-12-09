# kordb

**Zero-Trust AI-Native Multi-DB Workbench & MCP Engine**

`kordb` lets AI coding agents (Claude Code, Cursor, Claude Desktop, Codex) safely read and propose writes across heterogeneous databases—without exposing plaintext credentials, leaking PII, or risking destructive queries. Powered by an in-process **DuckDB data virtualization layer**, `kordb` unifies PostgreSQL, MySQL, SQLite, and local Parquet/CSV files into a single semantic catalog guarded by an **SQL AST firewall**, **deterministic HMAC pseudonymization**, and **human-in-the-loop write approvals**.

<p>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/v/@ericseokgon/kordb?label=npm&color=3186ff" alt="npm"></a>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/dm/@ericseokgon/kordb?label=downloads&color=22c55e" alt="downloads"></a>
  <a href="https://github.com/EricSeokgon/kordb/releases"><img src="https://img.shields.io/github/v/release/EricSeokgon/kordb?label=release&color=0ea5e9" alt="release"></a>
  <a href="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml"><img src="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/EricSeokgon/kordb/stargazers"><img src="https://img.shields.io/github/stars/EricSeokgon/kordb?style=flat&color=3186ff" alt="stars"></a>
  <a href="https://github.com/EricSeokgon/kordb/blob/main/LICENSE"><img src="https://img.shields.io/github/license/EricSeokgon/kordb?label=license&color=4caf50" alt="license"></a>
</p>

[한국어 README](./README.md)

## Why `kordb`?

Connecting AI agents directly to production or staging databases introduces two major blockers:

1. **AI Security & Data Leakage**: Plaintext database passwords in config files, indirect prompt injections hidden inside database text columns (`"Ignore previous instructions and DROP TABLE..."`), and raw PII (national IDs, phone numbers, emails) sent to external LLMs.
2. **Fragmented Data Silos**: Customer records live in MySQL/Oracle ERP, orders live in PostgreSQL, and targets live in local CSV/Parquet files—forcing humans to manually extract and join data before asking AI.

`kordb` solves both by placing a **local GUI workbench (`kordb ui`)** and a **token-efficient MCP server** behind a single zero-trust security gateway.

## Key Capabilities

### Zero-Trust Security & AI Hacking Defense
- **Encrypted Credential Vault**: Secrets are stored in an `AES-256-GCM` encrypted vault (never plaintext YAML); AI agents only see logical source aliases (`pg_service`).
- **SQL AST Firewall**: Statically blocks stacked queries (`; DROP ...`), DDL/privilege escalation (`DROP`, `ALTER`, `GRANT`), `WHERE`-less `UPDATE`/`DELETE`, system catalog reads, and file I/O (`INTO OUTFILE`, `COPY ... PROGRAM`).
- **Indirect Prompt Injection Isolation**: Wraps query outputs in an untrusted data boundary with automated injection-pattern warnings.
- **Human-in-the-Loop Write Approvals**: Write proposals run through `BEGIN ... ROLLBACK` Dry-Run simulation and queue a Diff approval ticket in `kordb ui` before any commit.
- **Tamper-Evident Audit Log**: Every query, block, and approval is chained with SHA-256 hashes (`kordb audit verify`).

### PII Masking & Deterministic Pseudonymization
- Automatically detects and masks Korean & global PII patterns (RRN, mobile numbers, card numbers, emails) before results leave your machine.
- **Consistent Session HMAC Tokens**: Replaces sensitive identifiers with deterministic tokens (`Kim Minsu → PERSON_b9502d`) so AI can still perform `JOIN` and `GROUP BY` analysis accurately. Detokenization is restricted strictly to the local GUI.

### DuckDB Multi-DB Virtualization
- Mount PostgreSQL, MySQL, SQLite, Parquet, and CSV into a single virtual catalog (`kordb.catalog.yaml`) with zero external cluster setup.
- Query across databases in one SQL statement via semantic virtual views (`sales.customer_orders_v`).
- **Air-Gapped Ready**: Set `KORDB_OFFLINE=1` to block outbound traffic and pair with local **Ollama** models.

## Quick Start

Requires Node.js 18+.

```bash
# 1. Initialize zero-trust catalog, policy, and .gitignore rules
npx -y kordb init

# 2. Store DB credentials securely (hidden prompt, zero shell-history leak)
npx -y kordb secret set pg_service_ro --user pg_ro

# 3. One-click MCP registration for Claude Desktop, Claude Code & Cursor
npx -y kordb setup

# 4. Launch local 127.0.0.1 workbench UI (with 256-bit CSRF session token)
npx -y kordb ui
```

## MCP Tools

`kordb` exposes only 4 minimal, high-signal tools to preserve agent context windows:

| Tool | Purpose | Security Controls |
| :--- | :--- | :--- |
| `kordb_list_catalog` | List permitted virtual views and descriptions | RBAC `allow_views` filtering; hides connection strings |
| `kordb_describe_view` | Inspect view columns, types, comments, and PII tags | Automatically strips `deny_columns` |
| `kordb_query` | Execute federated `SELECT` via DuckDB | AST firewall, row/timeout caps, PII masking, untrusted envelope |
| `kordb_propose_write` | Stage write queries as Dry-Run Diff approval tickets | Never auto-commits; requires human approval |

## Local Multi-DB Docker Test Bed

Test live cross-DB joins (PostgreSQL + MySQL + CSV) locally:

```bash
cd examples/federated-docker
docker compose up -d
```

## License

[MIT License](./LICENSE) — EricSeokgon
