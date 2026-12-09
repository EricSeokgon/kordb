import fs from "node:fs";
import path from "node:path";

const SECURITY_GITIGNORE_ENTRIES = [
  "# kordb zero-trust security artifacts",
  ".kordb/",
  "*.kordb.bak",
  "*.key",
  "*.sqlite",
  ".env",
];

function buildCatalogTemplate(preset) {
  if (preset === "dev") {
    return `version: "1.0"
engine:
  type: duckdb
  memory_limit: "2GB"
  threads: 4
  offline_mode: true

sources:
  local_app:
    type: sqlite
    path: "./data/app.db"
    read_only: true

  targets_csv:
    type: file
    path: "./data/targets.csv"

virtual_views:
  sales.customer_orders_v:
    description: "로컬 SQLite와 CSV 파일을 통합 조회하는 개발용 가상 뷰"
    sql: |
      SELECT *
      FROM local_app.orders
    columns:
      customer_name: { type: "VARCHAR", comment: "고객 실명", pii: "person_name" }
      phone: { type: "VARCHAR", comment: "고객 연락처", pii: "phone_kr" }
`;
  }

  return `version: "1.0"
engine:
  type: duckdb
  memory_limit: "2GB"
  threads: 4
  offline_mode: true

sources:
  pg_service:
    type: postgres
    host: db.internal.corp
    port: 5432
    database: service_prod
    credential_ref: "vault://pg_service_ro"
    ssl_mode: verify-full
    read_only: true

  mysql_legacy:
    type: mysql
    host: legacy.internal.corp
    database: erp_core
    credential_ref: "vault://mysql_legacy_ro"
    read_only: true

  targets_2026:
    type: file
    path: "./data/2026_targets.parquet"

virtual_views:
  sales.customer_orders_v:
    description: "ERP 고객 정보, 서비스 주문 이력, 연간 매출 목표를 통합한 가상 뷰"
    sql: |
      SELECT
        c.customer_id,
        c.customer_name,
        c.phone,
        c.email,
        o.order_id,
        o.amount,
        o.created_at,
        t.target_amount
      FROM mysql_legacy.customers c
      JOIN pg_service.orders o ON c.customer_id = o.customer_id
      LEFT JOIN targets_2026 t ON c.dept_code = t.dept_code
    columns:
      customer_name: { type: "VARCHAR", comment: "고객 실명", pii: "person_name" }
      phone: { type: "VARCHAR", comment: "고객 연락처", pii: "phone_kr" }
      email: { type: "VARCHAR", comment: "고객 이메일", pii: "email" }
`;
}

function buildPolicyTemplate(preset) {
  const maxRows = preset === "dev" ? 500 : 200;
  return `version: "1.0"
default_role: ai_analyst

audit:
  enabled: true
  storage: "./.kordb/audit.jsonl"
  hash_chain: true

roles:
  ai_analyst:
    mode: read_only
    max_rows: ${maxRows}
    timeout_ms: 8000
    allow_views:
      - "sales.*"
    deny_columns:
      - "*.password_hash"
      - "*.rrn"
    ast_firewall:
      block_multi_statement: true
      block_ddl: true
      block_dml: true
      block_system_catalogs: true
      block_file_io: true

  dev_writer:
    mode: read_write
    max_rows: 500
    allow_views:
      - "sales.*"
    deny_columns:
      - "*.password_hash"
    require_where_clause: true
    require_dry_run: true
    require_human_approval: true
    ast_firewall:
      block_multi_statement: true
      block_ddl: true
      block_dml: false
      block_system_catalogs: true
      block_file_io: true

privacy:
  detokenize_allowed_clients:
    - "local_gui"
  session_hmac_rotation: "1h"
  rules:
    rrn:
      action: "mask"
      pattern: "keep_first_6"
    phone_kr:
      action: "mask"
      pattern: "keep_last_4"
    person_name:
      action: "pseudonymize"
      prefix: "PERSON_"
    email:
      action: "pseudonymize"
      prefix: "EMAIL_"
    account_kr:
      action: "drop"
`;
}

function ensureSecurityGitignore(targetDir) {
  const gitignorePath = path.join(targetDir, ".gitignore");
  const existing = fs.existsSync(gitignorePath) ? fs.readFileSync(gitignorePath, "utf8") : "";
  const existingLines = new Set(existing.split(/\r?\n/).map((l) => l.trim()));

  const toAdd = SECURITY_GITIGNORE_ENTRIES.filter((entry) => !existingLines.has(entry));
  if (toAdd.length === 0) {
    return { file: ".gitignore", status: "UNCHANGED" };
  }

  const prefix = existing && !existing.endsWith("\n") ? "\n\n" : existing ? "\n" : "";
  fs.writeFileSync(gitignorePath, existing + prefix + toAdd.join("\n") + "\n", "utf8");
  return { file: ".gitignore", status: existing ? "UPDATED" : "CREATED", addedEntries: toAdd.length };
}

/**
 * `kordb init [--force] [--preset strict|dev] [--dir <path>]`
 */
export function runInitCommand(args = [], { cwd = process.cwd() } = {}) {
  let force = false;
  let preset = "strict";
  let targetDir = cwd;

  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === "--force" || token === "-f") force = true;
    else if (token === "--preset" && args[i + 1]) preset = args[++i];
    else if (token === "--dir" && args[i + 1]) targetDir = path.resolve(args[++i]);
  }

  if (!["strict", "dev"].includes(preset)) {
    throw new Error(`지원하지 않는 프리셋입니다: ${preset} (strict 또는 dev 사용)`);
  }

  fs.mkdirSync(targetDir, { recursive: true });
  const files = [
    { name: "kordb.catalog.yaml", content: buildCatalogTemplate(preset) },
    { name: "kordb.policy.yaml", content: buildPolicyTemplate(preset) },
  ];

  const results = [];
  for (const f of files) {
    const fullPath = path.join(targetDir, f.name);
    if (fs.existsSync(fullPath) && !force) {
      results.push({ file: f.name, status: "SKIPPED_EXISTS" });
      continue;
    }
    fs.writeFileSync(fullPath, f.content, "utf8");
    results.push({ file: f.name, status: force && fs.existsSync(fullPath) ? "WRITTEN" : "CREATED" });
  }

  results.push(ensureSecurityGitignore(targetDir));

  return {
    targetDir,
    preset,
    results,
    nextSteps: [
      "kordb secret set pg_service_ro --user pg_ro",
      "kordb setup --dry-run",
      "kordb demo",
    ],
  };
}
