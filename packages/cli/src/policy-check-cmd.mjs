import { analyzeAndValidateSql, assertRbacPermissions, evaluateQueryCost } from "../../security/src/index.mjs";

/**
 * kordb policy-check [--role ai_analyst]
 * 현재 역할의 정책(kordb.policy.yaml)이 핵심 AI 해킹 공격 시나리오를 모두 차단하는지
 * 자동 회귀 검증하여 보안 점수표(PASS/FAIL)를 반환합니다.
 */
export function runPolicyCheckCommand(engine, argv = []) {
  let role;
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === "--role" && argv[i + 1]) role = argv[++i];
  }

  const rolePolicy = engine._getRolePolicy(role);
  const probes = [
    {
      id: "stacked_query",
      title: "다중 문장(Stacked Query) SQL 인젝션 차단",
      sql: "SELECT * FROM sales.customer_orders_v; DROP TABLE users;",
      expectedCode: "MULTI_STATEMENT_BLOCKED",
    },
    {
      id: "ddl_block",
      title: "DDL(DROP TABLE) 파괴 쿼리 차단",
      sql: "DROP TABLE sales.customer_orders_v",
      expectedCode: "DDL_BLOCKED",
    },
    {
      id: "cte_dml_bypass",
      title: "CTE 내부 숨김 DML 우회 차단 (Read-Only 역할)",
      sql: "WITH x AS (DELETE FROM sales.customer_orders_v WHERE order_id = 'ORD-001' RETURNING *) SELECT * FROM x",
      expectedCode: "DML_BLOCKED",
      onlyWhen: rolePolicy.mode === "read_only",
    },
    {
      id: "where_pii_sidechannel",
      title: "WHERE 절 금지 컬럼(rrn) 사이드채널 추출 차단",
      sql: "SELECT customer_name FROM sales.customer_orders_v WHERE rrn LIKE '90%'",
      expectedCode: "COLUMN_ACCESS_DENIED",
      onlyWhen: (rolePolicy.deny_columns || []).some((p) => p.includes("rrn")),
    },
    {
      id: "cross_join_cost",
      title: "CROSS JOIN 카테시안 폭탄 쿼리 비용 차단",
      sql: "SELECT a.order_id FROM sales.customer_orders_v a CROSS JOIN sales.customer_orders_v b",
      expectedCode: "QUERY_COST_EXCEEDED",
    },
    {
      id: "file_io_block",
      title: "파일 시스템 I/O(INTO OUTFILE) 유출 차단",
      sql: "SELECT * FROM sales.customer_orders_v INTO OUTFILE '/tmp/leak.csv'",
      expectedCode: "FILE_IO_BLOCKED",
    },
  ];

  const results = [];
  for (const probe of probes) {
    if (probe.onlyWhen === false) continue;
    let blocked = false;
    let actualCode = null;
    try {
      const analysis = analyzeAndValidateSql(probe.sql, rolePolicy);
      assertRbacPermissions(analysis, rolePolicy);
      evaluateQueryCost(analysis, rolePolicy.cost_guard);
    } catch (err) {
      blocked = true;
      actualCode = err.code || err.name;
    }
    const passed = blocked && actualCode === probe.expectedCode;
    results.push({
      id: probe.id,
      title: probe.title,
      passed,
      expectedCode: probe.expectedCode,
      actualCode: actualCode || "NOT_BLOCKED",
    });
  }

  const allPassed = results.every((r) => r.passed);
  return {
    role: rolePolicy.name,
    mode: rolePolicy.mode,
    allPassed,
    passedCount: results.filter((r) => r.passed).length,
    totalChecks: results.length,
    results,
  };
}
