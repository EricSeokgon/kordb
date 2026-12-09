/**
 * SQL 정적 분석 방화벽 (Zero-Trust SQL Firewall)
 * 문자열/주석을 제거한 정규화 토큰 스트림을 분석하여 우회 공격을 차단합니다.
 */
export class SecurityViolationError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SecurityViolationError";
    this.code = code;
  }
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

  const upper = withoutTrailingSemi.toUpperCase();
  const firstToken = upper.split(/\s+/)[0];

  // 2. DDL 차단
  const ddlKeywords = ["DROP", "ALTER", "TRUNCATE", "CREATE", "GRANT", "REVOKE"];
  if (fw.block_ddl && ddlKeywords.some((kw) => new RegExp(`\\b${kw}\\b`).test(upper))) {
    throw new SecurityViolationError(
      "DDL_BLOCKED",
      "DDL 또는 권한 변경 쿼리(DROP/ALTER/TRUNCATE/GRANT 등)는 차단되었습니다."
    );
  }

  // 3. DML 차단 (Read-Only 역할)
  const dmlKeywords = ["INSERT", "UPDATE", "DELETE", "MERGE", "REPLACE"];
  const isDml = dmlKeywords.includes(firstToken) || dmlKeywords.some((kw) => new RegExp(`^${kw}\\b`).test(upper));
  if (fw.block_dml && isDml) {
    throw new SecurityViolationError(
      "DML_BLOCKED",
      `Read-Only 역할에서는 쓰기 쿼리(${firstToken})를 실행할 수 없습니다.`
    );
  }

  // 4. WHERE 없는 UPDATE / DELETE 차단
  if ((firstToken === "UPDATE" || firstToken === "DELETE") && rolePolicy.require_where_clause) {
    if (!/\bWHERE\b/.test(upper)) {
      throw new SecurityViolationError(
        "MISSING_WHERE_CLAUSE",
        `WHERE 절이 없는 ${firstToken} 쿼리는 전체 데이터 손상 방지를 위해 차단되었습니다.`
      );
    }
  }

  // 5. 시스템 카탈로그 접근 차단
  if (fw.block_system_catalogs) {
    const sysPatterns = [/\bPG_SHADOW\b/, /\bPG_AUTHID\b/, /\bMYSQL\.USER\b/, /\bINFORMATION_SCHEMA\b/];
    if (sysPatterns.some((re) => re.test(upper))) {
      throw new SecurityViolationError(
        "SYSTEM_CATALOG_BLOCKED",
        "시스템 메타데이터/계정 테이블 직접 조회는 차단되었습니다."
      );
    }
  }

  // 6. 파일 시스템 / OS 명령 I/O 차단
  if (fw.block_file_io) {
    const ioPatterns = [/\bINTO\s+OUTFILE\b/, /\bLOAD_FILE\b/, /\bCOPY\b.*\bPROGRAM\b/, /\bATTACH\b/];
    if (ioPatterns.some((re) => re.test(upper))) {
      throw new SecurityViolationError(
        "FILE_IO_BLOCKED",
        "파일 시스템 I/O 또는 외부 명령 실행 구문은 차단되었습니다."
      );
    }
  }

  // 참조 테이블/뷰 추출
  const views = [];
  const viewRegex = /(?:FROM|JOIN|UPDATE|INTO)\s+([a-zA-Z0-9_]+(?:\.[a-zA-Z0-9_]+)?)/gi;
  let match;
  while ((match = viewRegex.exec(withoutTrailingSemi)) !== null) {
    views.push(match[1]);
  }

  // SELECT 컬럼 추출
  const columns = [];
  const selectMatch = withoutTrailingSemi.match(/^SELECT\s+([\s\S]+?)\s+FROM\b/i);
  if (selectMatch) {
    for (const part of selectMatch[1].split(",")) {
      const col = part.trim().split(/\s+AS\s+/i)[0].trim();
      columns.push(col);
    }
  }

  return {
    statementType: firstToken,
    isWrite: isDml,
    referencedViews: [...new Set(views)],
    selectedColumns: columns,
    boundedSql: injectRowLimit(withoutTrailingSemi, firstToken, rolePolicy.max_rows),
  };
}

function injectRowLimit(sql, firstToken, maxRows) {
  if (firstToken !== "SELECT" || !maxRows) return sql;
  if (/\bLIMIT\s+\d+/i.test(sql)) {
    return sql.replace(/\bLIMIT\s+(\d+)/i, (_, n) => `LIMIT ${Math.min(Number(n), maxRows)}`);
  }
  return `${sql} LIMIT ${maxRows}`;
}
