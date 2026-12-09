import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  SecretVault,
  loadKorDbConfigs,
  validateCatalogSecurity,
} from "../packages/core/src/index.mjs";
import {
  DuckDbFederationAdapter,
  buildMountStatements,
} from "../packages/federation/src/index.mjs";

test("YAML 설정 로더: kordb.catalog.yaml & kordb.policy.yaml 실제 파일 파싱", async () => {
  const { catalog, policy } = await loadKorDbConfigs({
    catalogPath: path.resolve("kordb.catalog.yaml"),
    policyPath: path.resolve("kordb.policy.yaml"),
  });

  assert.equal(catalog.engine.type, "duckdb");
  assert.equal(catalog.sources.pg_service.type, "postgres");
  assert.equal(catalog.sources.pg_service.credential_ref, "vault://pg_service_ro");
  assert.equal(catalog.virtual_views["sales.customer_orders_v"].columns.phone.pii, "phone_kr");
  assert.match(catalog.virtual_views["sales.customer_orders_v"].sql, /JOIN pg_service\.orders/i);

  assert.equal(policy.default_role, "ai_analyst");
  assert.equal(policy.roles.ai_analyst.max_rows, 200);
  assert.equal(policy.roles.ai_analyst.deny_columns.includes("*.rrn"), true);
  assert.equal(policy.privacy.rules.person_name.action, "pseudonymize");
});

test("제로트러스트 카탈로그 검증: 평문 password 필드 원천 차단", () => {
  assert.throws(
    () =>
      validateCatalogSecurity({
        sources: {
          bad_pg: { type: "postgres", host: "localhost", password: "plaintext_password" },
        },
      }),
    /평문 자격증명/
  );
});

test("DuckDB 멀티 DB 마운트 SQL 생성: PostgreSQL · MySQL · SQLite · Parquet · CSV", () => {
  const pgStmts = buildMountStatements(
    "pg_service",
    { type: "postgres", host: "db.corp", port: 5432, database: "prod", ssl_mode: "verify-full", read_only: true },
    { user: "ro_user", password: "pw" }
  );
  assert.equal(pgStmts.some((s) => s.includes("TYPE POSTGRES, READ_ONLY") && s.includes("sslmode=verify-full")), true);

  const mysqlStmts = buildMountStatements(
    "mysql_legacy",
    { type: "mysql", host: "erp.corp", database: "erp_core", read_only: true },
    { user: "erp_ro", password: "pw" }
  );
  assert.equal(mysqlStmts.some((s) => s.includes("TYPE MYSQL, READ_ONLY")), true);

  const sqliteStmts = buildMountStatements("local_db", { type: "sqlite", path: "./app.db", read_only: true });
  assert.equal(sqliteStmts.some((s) => s.includes("TYPE SQLITE, READ_ONLY")), true);

  const pqStmts = buildMountStatements("targets_2026", { type: "file", path: "./data/targets.parquet" });
  assert.equal(pqStmts[0].includes("read_parquet("), true);

  const csvStmts = buildMountStatements("sales_csv", { type: "file", path: "./data/sales.csv" });
  assert.equal(csvStmts[0].includes("read_csv_auto("), true);
});

test("DuckDbFederationAdapter: SecretVault 연동 마운트 + 가상 뷰 등록 + 연합 쿼리 실행", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-duck-"));
  const vault = new SecretVault(path.join(tmpDir, "vault.json"), "test-master-key");
  vault.setSecret("pg_service_ro", JSON.stringify({ user: "pg_ro", password: "pg_secret_val" }));
  vault.setSecret("mysql_legacy_ro", JSON.stringify({ user: "my_ro", password: "my_secret_val" }));

  const { catalog } = await loadKorDbConfigs({
    catalogPath: path.resolve("kordb.catalog.yaml"),
    policyPath: path.resolve("kordb.policy.yaml"),
  });

  const executedSql = [];
  const mockConn = {
    async run(sql) {
      executedSql.push(sql);
    },
    async runAndReadAll(sql) {
      executedSql.push(sql);
      return {
        getRowObjectsJson() {
          return [{ order_id: "ORD-001", amount: 450000 }];
        },
      };
    },
  };

  const adapter = new DuckDbFederationAdapter({ catalog, vault, connection: mockConn });
  const rows = await adapter.query("SELECT order_id, amount FROM sales.customer_orders_v LIMIT 10;");

  assert.equal(rows.length, 1);
  assert.equal(rows[0].order_id, "ORD-001");
  assert.equal(executedSql.some((s) => s.includes("ATTACH") && s.includes("TYPE POSTGRES, READ_ONLY")), true);
  assert.equal(executedSql.some((s) => s.includes("ATTACH") && s.includes("TYPE MYSQL, READ_ONLY")), true);
  assert.equal(executedSql.some((s) => s.includes("CREATE SCHEMA IF NOT EXISTS sales;")), true);
  assert.equal(executedSql.some((s) => s.includes("CREATE OR REPLACE VIEW sales.customer_orders_v AS")), true);
});
