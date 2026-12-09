/**
 * SQL AST 정적 분석 방화벽 (Zero-Trust SQL AST Firewall v0.4.0)
 * 렉시컬 토크나이저 기반으로 CTE·서브쿼리·UNION·WHERE 절 우회 공격까지 정밀 차단합니다.
 */
export class SecurityViolationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SecurityViolationError";
    this.code = code;
  }
}

const SQL_KEYWORDS = new Set([
  "SELECT", "FROM", "WHERE", "JOIN", "INNER", "LEFT", "RIGHT", "FULL", "OUTER", "CROSS",
  "ON", "AS", "AND", "OR", "NOT", "IN", "IS", "NULL", "TRUE", "FALSE", "LIKE", "ILIKE",
  "BETWEEN", "CASE", "WHEN", "THEN", "ELSE", "END", "GROUP", "BY", "ORDER", "ASC", "DESC",
  "HAVING", "LIMIT", "OFFSET", "DISTINCT", "UNION", "INTERSECT", "EXCEPT", "ALL", "WITH",
  "RECURSIVE", "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "MERGE", "REPLACE",
  "RETURNING", "CREATE", "DROP", "ALTER", "TRUNCATE", "GRANT", "REVOKE", "TABLE", "VIEW",
  "EXISTS", "CAST", "COUNT", "SUM", "AVG", "MIN", "MAX", "COALESCE", "LOWER", "UPPER",
  "OVER", "PARTITION", "ROWS", "RANGE", "UNBOUNDED", "PRECEDING", "FOLLOWING", "CURRENT",
  "ROW", "EXPLAIN", "ANALYZE", "USING", "NATURAL", "FETCH", "FIRST", "NEXT", "ONLY",
]);

/**
 * 주석·문자열을 안전하게 분리하는 SQL 토크나이저
 */
export function tokenizeSql(sql) {
  const tokens = [];
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];

    if (/\s/.test(ch)) {
      i++;
      continue;
    }
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
      continue;
    }
    if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i += 2;
      continue;
    }
    if (ch === "'") {
      let val = "";
      i++;
      while (i < sql.length) {
        if (sql[i] === "'" && sql[i + 1] === "'") {
          val += "'";
          i += 2;
        } else if (sql[i] === "'") {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      tokens.push({ type: "string", value: val });
      continue;
    }
    if (ch === '"' || ch === "`") {
      const quote = ch;
      let val = "";
      i++;
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          val += quote;
          i += 2;
        } else if (sql[i] === quote) {
          i++;
          break;
        } else {
          val += sql[i++];
        }
      }
      tokens.push({ type: "ident", value: val });
      continue;
    }
    if (ch === ";" || ch === "(" || ch === ")" || ch === "," || ch === "*") {
      tokens.push({ type: "punct", value: ch });
      i++;
      continue;
    }
    if (/[a-zA-Z_]/.test(ch)) {
      let val = "";
      while (i < sql.length && /[a-zA-Z0-9_.$]/.test(sql[i])) {
        val += sql[i++];
      }
      const upper = val.toUpperCase();
      tokens.push({
        type: SQL_KEYWORDS.has(upper) ? "keyword" : "ident",
        value: val,
        upper,
      });
      continue;
    }
    if (/[0-9]/.test(ch)) {
      let val = "";
      while (i < sql.length && /[0-9.]/.test(sql[i])) val += sql[i++];
      tokens.push({ type: "number", value: val });
      continue;
    }
    // 연산자
    tokens.push({ type: "op", value: ch });
    i++;
  }
  return tokens;
}

function stripStringsAndComments(sql) {
  let out = "";
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i];
    const next = sql[i + 1];
    if (ch === "-" && next === "-") {
      while (i < sql.length && sql[i] !== "\n") i++;
      out += " ";
    } else if (ch === "/" && next === "*") {
      i += 2;
      while (i < sql.length && !(sql[i] === "*" && sql[i + 1] === "/")) i++;
      i += 2;
      out += " ";
    } else if (ch === "'" || ch === '"') {
      const quote = ch;
      i++;
      while (i < sql.length) {
        if (sql[i] === quote && sql[i + 1] === quote) {
          i += 2;
        } else if (sql[i] === quote) {
          i++;
          break;
        } else {
          i++;
        }
      }
      out += " '' ";
    } else {
      out += ch;
      i++;
    }
  }
  return out;
}

function extractCteNames(tokens) {
  const ctes = new Set();
  if (tokens[0]?.upper !== "WITH") return ctes;
  let i = 1;
  if (tokens[i]?.upper === "RECURSIVE") i++;

  let depth = 0;
  while (i < tokens.length) {
    const t = tokens[i];
    if (depth === 0 && t.type === "ident") {
      // CTE 이름 뒤에는 AS ( 또는 (col1, ...) AS ( 가 온다
      let look = i + 1;
      if (tokens[look]?.value === "(") {
        let p = 1;
        look++;
        while (look < tokens.length && p > 0) {
          if (tokens[look].value === "(") p++;
          else if (tokens[look].value === ")") p--;
          look++;
        }
      }
      if (tokens[look]?.upper === "AS" && tokens[look + 1]?.value === "(") {
        ctes.add(t.value.toLowerCase());
        i = look + 1;
        continue;
      }
    }
    if (t.value === "(") depth++;
    else if (t.value === ")") {
      depth--;
      if (depth === 0) {
        // 다음 토큰이 ','가 아니면 CTE 선언부 종료
        if (tokens[i + 1]?.value !== ",") break;
      }
    }
    i++;
  }
  return ctes;
}

export function analyzeAndValidateSql(sql, rolePolicy) {
  if (!sql || typeof sql !== "string" || !sql.trim()) {
    throw new SecurityViolationError("EMPTY_SQL", "빈 SQL 쿼리는 실행할 수 없습니다.");
  }

  const fw = rolePolicy.ast_firewall || {};
  const cleaned = stripStringsAndComments(sql).trim();
  const withoutTrailingSemi = cleaned.replace(/;+\s*$/, "");

  // 1. 다중 문장(Stacked Queries) 차단
  if (fw.block_multi_statement && withoutTrailingSemi.includes(";")) {
    throw new SecurityViolationError(
      "MULTI_STATEMENT_BLOCKED",
      "다중 SQL 문장(;) 실행은 보안 정책에 의해 차단되었습니다."
    );
  }

  const tokens = tokenizeSql(sql.replace(/;+\s*$/, ""));
  if (tokens.length === 0) {
    throw new SecurityViolationError("EMPTY_SQL", "빈 SQL 쿼리는 실행할 수 없습니다.");
  }

  const upper = withoutTrailingSemi.toUpperCase();
  const firstToken = tokens[0].upper || tokens[0].value.toUpperCase();

  // 2. DDL 차단 (토큰 스트림 전체 검사)
  const ddlKeywords = new Set(["DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT", "REVOKE"]);
  if (fw.block_ddl && tokens.some((t) => t.type === "keyword" && ddlKeywords.has(t.upper))) {
    throw new SecurityViolationError(
      "DDL_BLOCKED",
      "DDL 또는 권한 변경 쿼리(DROP/ALTER/TRUNCATE/GRANT 등)는 차단되었습니다."
    );
  }

  // 3. DML 차단 (최상위 문장뿐 아니라 CTE/서브쿼리 내부 DML까지 전수 차단)
  const dmlKeywords = new Set(["INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE"]);
  const foundDml = tokens.find((t) => t.type === "keyword" && dmlKeywords.has(t.upper));
  const isDml = Boolean(foundDml);
  if (fw.block_dml && isDml) {
    throw new SecurityViolationError(
      "DML_BLOCKED",
      `Read-Only 역할에서는 쓰기 쿼리(${foundDml.upper})를 실행할 수 없습니다.`
    );
  }

  // 4. WHERE 없는 UPDATE / DELETE 차단
  if ((firstToken === "UPDATE" || firstToken === "DELETE" || foundDml?.upper === "UPDATE" || foundDml?.upper === "DELETE") && rolePolicy.require_where_clause) {
    if (!tokens.some((t) => t.upper === "WHERE")) {
      throw new SecurityViolationError(
        "MISSING_WHERE_CLAUSE",
        `WHERE 절이 없는 ${foundDml?.upper || firstToken} 쿼리는 전체 데이터 손상 방지를 위해 차단되었습니다.`
      );
    }
  }

  // 5. 시스템 카탈로그 접근 차단
  if (fw.block_system_catalogs) {
    const sysPatterns = [/\bPG_SHADOW\b/, /\bPG_AUTHID\b/, /\bMYSQL\.USER\b/, /\bINFORMATION_SCHEMA\b/, /\bSQLITE_MASTER\b/];
    if (sysPatterns.some((re) => re.test(upper))) {
      throw new SecurityViolationError(
        "SYSTEM_CATALOG_BLOCKED",
        "시스템 메타데이터/계정 테이블 직접 조회는 차단되었습니다."
      );
    }
  }

  // 6. 파일 시스템 / OS 명령 I/O 차단
  if (fw.block_file_io) {
    const ioPatterns = [/\bINTO\s+OUTFILE\b/, /\bLOAD_FILE\b/, /\bCOPY\b.*\bPROGRAM\b/, /\bATTACH\b/, /\bREAD_CSV_AUTO\b/, /\bREAD_PARQUET\b/];
    if (ioPatterns.some((re) => re.test(upper))) {
      throw new SecurityViolationError(
        "FILE_IO_BLOCKED",
        "파일 시스템 I/O 또는 외부 명령 실행 구문은 차단되었습니다."
      );
    }
  }

  // 7. CTE, 참조 뷰/테이블, 컬럼/식별자, 복잡도 메트릭 추출
  const cteNames = extractCteNames(tokens);
  const views = new Set();
  const referencedIdentifiers = new Set();
  let joinCount = 0;
  let unionCount = 0;
  let hasCrossJoin = false;
  let hasWhere = false;
  let hasLeadingWildcardLike = false;
  let hasSelectStar = false;
  let currentSubqueryDepth = 0;
  let maxSubqueryDepth = 0;
  const parenIsSubquery = [];

  for (let i = 0; i < tokens.length; i++) {
    const t = tokens[i];
    const prev = tokens[i - 1];
    const next = tokens[i + 1];

    if (t.value === "(") {
      const isSub = next?.upper === "SELECT" || next?.upper === "WITH";
      parenIsSubquery.push(isSub);
      if (isSub) {
        currentSubqueryDepth++;
        if (currentSubqueryDepth > maxSubqueryDepth) maxSubqueryDepth = currentSubqueryDepth;
      }
    } else if (t.value === ")") {
      const wasSub = parenIsSubquery.pop();
      if (wasSub && currentSubqueryDepth > 0) currentSubqueryDepth--;
    }

    if (t.upper === "JOIN") joinCount++;
    if (t.upper === "CROSS" && next?.upper === "JOIN") hasCrossJoin = true;
    if (t.upper === "UNION" || t.upper === "INTERSECT" || t.upper === "EXCEPT") unionCount++;
    if (t.upper === "WHERE") hasWhere = true;
    if ((t.upper === "LIKE" || t.upper === "ILIKE") && next?.type === "string" && next.value.startsWith("%")) {
      hasLeadingWildcardLike = true;
    }
    if (t.value === "*" && prev?.upper === "SELECT") hasSelectStar = true;

    // FROM / JOIN / UPDATE / INTO 뒤 테이블/뷰 추출 (로컬 CTE 별칭 제외)
    if (
      (prev?.upper === "FROM" || prev?.upper === "JOIN" || prev?.upper === "UPDATE" || prev?.upper === "INTO") &&
      t.type === "ident"
    ) {
      if (!cteNames.has(t.value.toLowerCase())) {
        views.add(t.value);
      }
      // 쉼표 기반 암묵적 카테시안 조인 탐지: FROM a, b
      if (prev?.upper === "FROM") {
        let k = i + 1;
        if (tokens[k]?.upper === "AS") k += 2;
        else if (tokens[k]?.type === "ident") k += 1;
        if (tokens[k]?.value === "," && tokens[k + 1]?.type === "ident") {
          hasCrossJoin = true;
          joinCount++;
          if (!cteNames.has(tokens[k + 1].value.toLowerCase())) {
            views.add(tokens[k + 1].value);
          }
        }
      }
      continue;
    }

    // 모든 비-키워드 식별자 수집 (WHERE / ORDER BY / GROUP BY / HAVING / SELECT 내 금지 컬럼 탐지용)
    if (t.type === "ident") {
      // AS 뒤 별칭은 제외
      if (prev?.upper === "AS") continue;
      // 테이블/뷰 자체 이름이나 CTE 이름은 컬럼 식별자에서 제외
      if (views.has(t.value) || cteNames.has(t.value.toLowerCase())) continue;
      referencedIdentifiers.add(t.value);
    }
  }

  // SELECT 투영 컬럼 추출 (최상위 또는 마지막 SELECT 기준)
  const columns = [];
  const selectMatches = [...withoutTrailingSemi.matchAll(/\bSELECT\s+(?:DISTINCT\s+)?([\s\S]+?)\s+FROM\b/gi)];
  if (selectMatches.length > 0) {
    const primarySelect = selectMatches[selectMatches.length - 1][1];
    for (const part of primarySelect.split(",")) {
      const col = part.trim().split(/\s+AS\s+/i)[0].trim();
      if (col) columns.push(col);
    }
  }

  const effectiveType = firstToken === "WITH" && !isDml ? "SELECT" : (foundDml?.upper || firstToken);

  return {
    statementType: effectiveType,
    isWrite: isDml,
    cteNames: [...cteNames],
    referencedViews: [...views],
    selectedColumns: columns,
    referencedIdentifiers: [...referencedIdentifiers],
    metrics: {
      joinCount,
      subqueryDepth: maxSubqueryDepth,
      unionCount,
      hasCrossJoin,
      hasWhere,
      hasLeadingWildcardLike,
      hasSelectStar: hasSelectStar || columns.includes("*"),
    },
    boundedSql: injectRowLimit(withoutTrailingSemi, effectiveType, rolePolicy.max_rows),
  };
}

function injectRowLimit(sql, statementType, maxRows) {
  if (statementType !== "SELECT" || !maxRows) return sql;
  if (/\bLIMIT\s+\d+/i.test(sql)) {
    return sql.replace(/\bLIMIT\s+(\d+)/i, (_, n) => `LIMIT ${Math.min(Number(n), maxRows)}`);
  }
  return `${sql} LIMIT ${maxRows}`;
}
