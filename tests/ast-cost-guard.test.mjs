import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import {
  analyzeAndValidateSql,
  assertRbacPermissions,
  evaluateQueryCost,
  evaluateExplainPlan,
  SecurityViolationError,
} from "../packages/security/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-ast-"));
}

test("SQL AST 방화벽 v0.4.0: CTE 내부 DML 우회·WHERE 금지 컬럼 사이드채널·UNION 미허용 테이블 차단", () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  // 1. CTE 내부 DELETE 우회 공격 차단
  assert.throws(
    () =>
      engine.query({
        sql: "WITH leaked AS (DELETE FROM sales.customer_orders_v WHERE order_id = 'ORD-001' RETURNING *) SELECT * FROM leaked",
        role: "ai_analyst",
      }),
    (err) => err instanceof SecurityViolationError && err.code === "DML_BLOCKED"
  );

  // 2. WHERE 절을 통한 금지 컬럼(rrn) 블라인드 추출(사이드채널) 차단
  assert.throws(
    () =>
      engine.query({
        sql: "SELECT customer_name FROM sales.customer_orders_v WHERE rrn LIKE '900101%'",
        role: "ai_analyst",
      }),
    (err) => err instanceof SecurityViolationError && err.code === "COLUMN_ACCESS_DENIED"
  );

  // 3. UNION을 통한 미허용 테이블(hr.salaries) 접근 차단
  assert.throws(
    () =>
      engine.query({
        sql: "SELECT customer_name FROM sales.customer_orders_v UNION SELECT emp_name FROM hr.salaries",
        role: "ai_analyst",
      }),
    (err) => err instanceof SecurityViolationError && err.code === "VIEW_ACCESS_DENIED"
  );

  // 4. 정상적인 로컬 CTE 쿼리는 허용되어야 함
  const ok = engine.query({
    sql: "WITH recent_orders AS (SELECT customer_name, amount FROM sales.customer_orders_v) SELECT customer_name, amount FROM recent_orders",
    role: "ai_analyst",
  });
  assert.equal(ok.row_count, 3);
  assert.equal(ok.cost_guard.risk_level, "LOW");
});

test("비용 가드레일: CROSS JOIN · 쉼표 카테시안 조인 · 과도한 서브쿼리 중첩 차단", () => {
  const rolePolicy = DEFAULT_POLICY.roles.ai_analyst;

  // 1. 명시적 CROSS JOIN 차단
  const crossAnalysis = analyzeAndValidateSql(
    "SELECT a.order_id FROM sales.customer_orders_v a CROSS JOIN sales.customer_orders_v b",
    rolePolicy
  );
  assertRbacPermissions(crossAnalysis, rolePolicy);
  assert.throws(
    () => evaluateQueryCost(crossAnalysis, rolePolicy.cost_guard),
    (err) => err instanceof SecurityViolationError && err.code === "QUERY_COST_EXCEEDED"
  );

  // 2. 쉼표 기반 암묵적 카테시안 조인(FROM a, b) 차단
  const commaAnalysis = analyzeAndValidateSql(
    "SELECT * FROM sales.customer_orders_v a, sales.customer_orders_v b",
    rolePolicy
  );
  assert.throws(
    () => evaluateQueryCost(commaAnalysis, rolePolicy.cost_guard),
    (err) => err instanceof SecurityViolationError && err.code === "QUERY_COST_EXCEEDED"
  );

  // 3. 서브쿼리 4단계 중첩 차단 (상한 3단계)
  const deepSql =
    "SELECT * FROM (SELECT * FROM (SELECT * FROM (SELECT * FROM (SELECT order_id FROM sales.customer_orders_v))))";
  const deepAnalysis = analyzeAndValidateSql(deepSql, rolePolicy);
  assert.throws(
    () => evaluateQueryCost(deepAnalysis, rolePolicy.cost_guard),
    (err) => err instanceof SecurityViolationError && err.code === "QUERY_COST_EXCEEDED"
  );
});

test("EXPLAIN 실행 계획 파서: PostgreSQL · DuckDB 대용량 스캔 차단 및 정상 계획 허용", () => {
  const pgHeavyPlan = `
    Seq Scan on orders  (cost=0.00..95420.50 rows=850000 width=64)
      Filter: (memo ~~ '%급송%'::text)
  `;
  assert.throws(
    () => evaluateExplainPlan(pgHeavyPlan, { max_estimated_rows: 100000, max_explain_cost: 50000 }),
    (err) => err instanceof SecurityViolationError && err.code === "QUERY_COST_EXCEEDED"
  );

  const duckdbHeavyPlan = `
    ┌───────────────────────────┐
    │         SEQ_SCAN          │
    │   orders (EC: 250000)     │
    └───────────────────────────┘
  `;
  assert.throws(
    () => evaluateExplainPlan(duckdbHeavyPlan, { max_estimated_rows: 100000 }),
    (err) => err instanceof SecurityViolationError && err.code === "QUERY_COST_EXCEEDED"
  );

  const pgSafePlan = `
    Index Scan using orders_pkey on orders  (cost=0.29..12.45 rows=5 width=64)
  `;
  const result = evaluateExplainPlan(pgSafePlan, { max_estimated_rows: 100000, max_explain_cost: 50000 });
  assert.equal(result.allowed, true);
  assert.equal(result.estimatedRows, 5);
});
