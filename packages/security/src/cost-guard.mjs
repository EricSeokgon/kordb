import { SecurityViolationError } from "./firewall.mjs";

const DEFAULT_COST_POLICY = {
  block_on_exceed: true,
  block_cross_join: true,
  max_joins: 4,
  max_subquery_depth: 3,
  max_cost_score: 80,
  max_estimated_rows: 100000,
  max_explain_cost: 50000,
};

/**
 * 정적 SQL 복잡도·비용 가드레일 평가기
 */
export function evaluateQueryCost(analysis, costPolicy = {}) {
  const cfg = { ...DEFAULT_COST_POLICY, ...costPolicy };
  const m = analysis.metrics || {};
  const warnings = [];
  let score = 10;

  if (m.hasCrossJoin) {
    score += 75;
    warnings.push("카테시안 곱(CROSS JOIN 또는 쉼표 조인)이 감지되었습니다.");
    if (cfg.block_on_exceed && cfg.block_cross_join) {
      throw new SecurityViolationError(
        "QUERY_COST_EXCEEDED",
        "카테시안 곱(CROSS JOIN) 쿼리는 DB 과부하 방지를 위해 비용 가드레일에 의해 차단되었습니다."
      );
    }
  }

  if ((m.joinCount || 0) > cfg.max_joins) {
    score += 50;
    warnings.push(`JOIN 개수(${m.joinCount})가 허용 상한(${cfg.max_joins})을 초과했습니다.`);
    if (cfg.block_on_exceed) {
      throw new SecurityViolationError(
        "QUERY_COST_EXCEEDED",
        `JOIN 개수(${m.joinCount}개)가 최대 허용치(${cfg.max_joins}개)를 초과하여 차단되었습니다.`
      );
    }
  } else {
    score += (m.joinCount || 0) * 12;
  }

  if ((m.subqueryDepth || 0) > cfg.max_subquery_depth) {
    score += 50;
    warnings.push(`서브쿼리 중첩 깊이(${m.subqueryDepth})가 허용 상한(${cfg.max_subquery_depth})을 초과했습니다.`);
    if (cfg.block_on_exceed) {
      throw new SecurityViolationError(
        "QUERY_COST_EXCEEDED",
        `서브쿼리 중첩 깊이(${m.subqueryDepth}단계)가 최대 허용치(${cfg.max_subquery_depth}단계)를 초과하여 차단되었습니다.`
      );
    }
  } else {
    score += (m.subqueryDepth || 0) * 15;
  }

  if (m.unionCount > 0) {
    score += m.unionCount * 10;
  }

  if (m.hasLeadingWildcardLike) {
    score += 20;
    warnings.push("선행 와일드카드(LIKE '%...')로 인해 인덱스를 타지 못할 수 있습니다.");
  }

  if (m.hasSelectStar && !m.hasWhere) {
    score += 15;
    warnings.push("WHERE 조건 없는 SELECT * 조회입니다(max_rows LIMIT 자동 적용됨).");
  }

  if (score > cfg.max_cost_score && cfg.block_on_exceed) {
    throw new SecurityViolationError(
      "QUERY_COST_EXCEEDED",
      `예상 쿼리 비용 점수(${score})가 허용 상한(${cfg.max_cost_score})을 초과하여 차단되었습니다.`
    );
  }

  const riskLevel = score >= 60 ? "HIGH" : score >= 35 ? "MEDIUM" : "LOW";
  return {
    score,
    riskLevel,
    warnings,
    metrics: m,
  };
}

/**
 * PostgreSQL / DuckDB EXPLAIN 실행 계획 텍스트 파싱 및 비용 상한 검증
 */
export function evaluateExplainPlan(explainText, costPolicy = {}) {
  const cfg = { ...DEFAULT_COST_POLICY, ...costPolicy };
  const text = String(explainText || "");
  const warnings = [];

  // PostgreSQL EXPLAIN: (cost=0.00..12345.67 rows=500000 width=48)
  let maxCost = 0;
  let maxRows = 0;
  for (const m of text.matchAll(/cost=\d+(?:\.\d+)?\.\.(\d+(?:\.\d+)?)\s+rows=(\d+)/gi)) {
    maxCost = Math.max(maxCost, Number(m[1]));
    maxRows = Math.max(maxRows, Number(m[2]));
  }

  // DuckDB EXPLAIN: EC: 500000 또는 ~500000 Rows
  for (const m of text.matchAll(/(?:EC:\s*|~)(\d+)\s*(?:Rows)?/gi)) {
    maxRows = Math.max(maxRows, Number(m[1]));
  }

  const hasSeqScan = /\b(?:Seq Scan|SEQ_SCAN)\b/i.test(text);
  const hasNestedLoop = /\b(?:Nested Loop|NESTED_LOOP_JOIN)\b/i.test(text);
  if (hasSeqScan) warnings.push("Full Table Scan(Seq Scan)이 실행 계획에 포함되었습니다.");
  if (hasNestedLoop) warnings.push("Nested Loop Join이 감지되었습니다.");

  if (cfg.block_on_exceed && maxRows > cfg.max_estimated_rows) {
    throw new SecurityViolationError(
      "QUERY_COST_EXCEEDED",
      `EXPLAIN 예상 스캔 행 수(${maxRows.toLocaleString()}행)가 상한(${cfg.max_estimated_rows.toLocaleString()}행)을 초과하여 차단되었습니다.`
    );
  }

  if (cfg.block_on_exceed && maxCost > cfg.max_explain_cost) {
    throw new SecurityViolationError(
      "QUERY_COST_EXCEEDED",
      `EXPLAIN 예상 비용(${maxCost.toLocaleString()})이 상한(${cfg.max_explain_cost.toLocaleString()})을 초과하여 차단되었습니다.`
    );
  }

  return {
    estimatedCost: maxCost,
    estimatedRows: maxRows,
    hasSeqScan,
    hasNestedLoop,
    warnings,
    allowed: true,
  };
}
