/**
 * 기본 내장 카탈로그 & 제로트러스트 정책 (v0.4.0)
 */
export const DEFAULT_CATALOG = {
  version: "1.0",
  engine: { type: "duckdb", memory_limit: "2GB", offline_mode: true },
  sources: {
    pg_service: { type: "postgres", host: "db.internal.corp", read_only: true },
    mysql_legacy: { type: "mysql", host: "legacy.internal.corp", read_only: true },
    targets_2026: { type: "file", path: "./data/2026_targets.parquet" },
  },
  virtual_views: {
    "sales.customer_orders_v": {
      description: "ERP 고객 정보, 서비스 주문 이력, 연간 매출 목표를 통합한 가상 뷰",
      columns: {
        customer_id: { type: "INTEGER", comment: "고객 고유 ID" },
        customer_name: { type: "VARCHAR", comment: "고객 실명", pii: "person_name" },
        phone: { type: "VARCHAR", comment: "고객 연락처", pii: "phone_kr" },
        email: { type: "VARCHAR", comment: "고객 이메일", pii: "email" },
        rrn: { type: "VARCHAR", comment: "주민등록번호", pii: "rrn" },
        order_id: { type: "VARCHAR", comment: "주문 번호" },
        amount: { type: "BIGINT", comment: "결제 금액(KRW)" },
        memo: { type: "VARCHAR", comment: "고객 요청 메모" },
        created_at: { type: "DATE", comment: "주문 일자" },
        target_amount: { type: "BIGINT", comment: "부서 연간 목표액(KRW)" },
      },
    },
  },
};

export const DEFAULT_POLICY = {
  version: "1.0",
  default_role: "ai_analyst",
  audit: { enabled: true, storage: "./.kordb/audit.jsonl", hash_chain: true },
  roles: {
    ai_analyst: {
      mode: "read_only",
      max_rows: 200,
      timeout_ms: 8000,
      allow_views: ["sales.*"],
      deny_columns: ["*.password_hash", "*.rrn"],
      ast_firewall: {
        block_multi_statement: true,
        block_ddl: true,
        block_dml: true,
        block_system_catalogs: true,
        block_file_io: true,
      },
      cost_guard: {
        block_on_exceed: true,
        block_cross_join: true,
        max_joins: 4,
        max_subquery_depth: 3,
        max_cost_score: 80,
        max_estimated_rows: 100000,
        max_explain_cost: 50000,
      },
    },
    dev_writer: {
      mode: "read_write",
      max_rows: 500,
      timeout_ms: 10000,
      allow_views: ["sales.*"],
      deny_columns: ["*.password_hash"],
      require_where_clause: true,
      require_dry_run: true,
      require_human_approval: true,
      ast_firewall: {
        block_multi_statement: true,
        block_ddl: true,
        block_dml: false,
        block_system_catalogs: true,
        block_file_io: true,
      },
      cost_guard: {
        block_on_exceed: true,
        block_cross_join: true,
        max_joins: 6,
        max_subquery_depth: 4,
        max_cost_score: 90,
        max_estimated_rows: 250000,
        max_explain_cost: 100000,
      },
    },
  },
  privacy: {
    detokenize_allowed_clients: ["local_gui"],
    rules: {
      rrn: { action: "mask", pattern: "keep_first_6" },
      phone_kr: { action: "mask", pattern: "keep_last_4" },
      person_name: { action: "pseudonymize", prefix: "PERSON_" },
      email: { action: "pseudonymize", prefix: "EMAIL_" },
      account_kr: { action: "drop" },
    },
  },
};
