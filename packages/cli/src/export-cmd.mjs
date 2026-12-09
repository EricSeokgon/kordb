import fs from "node:fs";
import path from "node:path";

/**
 * CSV 수식 인젝션(Formula Injection / DDE 공격) 방어:
 * 셀 값이 =, +, -, @, \t, \r 로 시작하면 앞에 작은따옴표(')를 붙여 Excel 실행을 무력화합니다.
 */
export function neutralizeCsvCell(value) {
  if (value === null || value === undefined) return "";
  let str = String(value);
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

export function rowsToSafeCsv(rows) {
  if (!rows || rows.length === 0) return "";
  const cols = Object.keys(rows[0]);
  const header = cols.map(neutralizeCsvCell).join(",");
  const body = rows.map((row) => cols.map((c) => neutralizeCsvCell(row[c])).join(","));
  return [header, ...body].join("\n") + "\n";
}

/**
 * kordb export <SQL> --format csv|json --out <path> [--role ai_analyst]
 * 반드시 AST 방화벽 · RBAC · 비용 가드레일 · 한국형 PII 마스킹을 통과한 결과만 내보냅니다.
 */
export function runExportCommand(engine, argv = []) {
  let format = "csv";
  let outPath = null;
  let role;
  const sqlParts = [];

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--format" && argv[i + 1]) format = argv[++i].toLowerCase();
    else if ((a === "--out" || a === "-o") && argv[i + 1]) outPath = argv[++i];
    else if (a === "--role" && argv[i + 1]) role = argv[++i];
    else sqlParts.push(a);
  }

  const sql = sqlParts.join(" ").trim();
  if (!sql) throw new Error("내보낼 SELECT SQL을 입력하세요. 예: kordb export \"SELECT * FROM sales.customer_orders_v\" --format csv --out report.csv");
  if (!["csv", "json"].includes(format)) {
    throw new Error(`지원하지 않는 내보내기 형식입니다: ${format} (csv 또는 json만 지원)`);
  }

  const res = engine.query({ sql, role, actor: "cli_export" });
  const content =
    format === "json"
      ? JSON.stringify(res.rows, null, 2) + "\n"
      : rowsToSafeCsv(res.rows);

  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, content, "utf8");
    return {
      status: "EXPORTED",
      format,
      path: resolved,
      rowCount: res.row_count,
      maskedColumns: res.masked_columns,
      formulaInjectionProtected: format === "csv",
    };
  }

  return {
    status: "OK",
    format,
    rowCount: res.row_count,
    maskedColumns: res.masked_columns,
    formulaInjectionProtected: format === "csv",
    content,
  };
}
