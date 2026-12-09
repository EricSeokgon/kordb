function escapeSqlStr(val) {
  return String(val ?? "").replace(/'/g, "''");
}

function escapeOdbcVal(val) {
  const str = String(val ?? "");
  return /[;{}]/.test(str) ? `{${str.replace(/}/g, "}}")}}` : str;
}

/**
 * 한국 엔터프라이즈 DB 커넥터 (Oracle · MSSQL · Tibero)
 * DuckDB 네이티브 확장 또는 ODBC 브리지(nanodbc) 기반 읽기 전용 마운트 구문을 생성합니다.
 */
export const ENTERPRISE_DB_DEFAULTS = {
  oracle: { port: 1521, driver: "Oracle ODBC Driver" },
  mssql: { port: 1433, driver: "ODBC Driver 18 for SQL Server" },
  sqlserver: { port: 1433, driver: "ODBC Driver 18 for SQL Server" },
  tibero: { port: 8629, driver: "Tibero ODBC Driver" },
};

export function isEnterpriseDbType(type) {
  return Object.prototype.hasOwnProperty.call(ENTERPRISE_DB_DEFAULTS, String(type || "").toLowerCase());
}

export function buildEnterpriseMountStatements(safeAlias, source, creds = {}) {
  const type = String(source.type || "").toLowerCase();
  const readOnlyOpt = source.read_only !== false ? ", READ_ONLY" : "";
  const host = source.host;
  const user = creds.user || source.user || "";
  const password = creds.password || "";

  if (!host) {
    throw new Error(`[CONFIG] 엔터프라이즈 DB 소스 '${safeAlias}'에 host가 지정되지 않았습니다.`);
  }

  // 1. Microsoft SQL Server (MSSQL)
  if (type === "mssql" || type === "sqlserver") {
    const port = source.port || ENTERPRISE_DB_DEFAULTS.mssql.port;
    const database = source.database || "master";
    const encrypt = source.encrypt !== false ? "yes" : "no";
    const trustCert = source.trust_server_certificate ? "yes" : "no";
    const driver = source.odbc_driver || ENTERPRISE_DB_DEFAULTS.mssql.driver;

    if (source.connector_mode === "odbc") {
      const odbcStr = `DRIVER={${driver}};SERVER=${host},${port};DATABASE=${database};UID=${escapeOdbcVal(user)};PWD=${escapeOdbcVal(password)};Encrypt=${encrypt};TrustServerCertificate=${trustCert};ApplicationIntent=ReadOnly;`;
      return [
        "INSTALL nanodbc FROM community;",
        "LOAD nanodbc;",
        `ATTACH '${escapeSqlStr(odbcStr)}' AS ${safeAlias} (TYPE ODBC${readOnlyOpt});`,
      ];
    }

    const connStr = `Server=${host},${port};Database=${database};User Id=${user};Password=${password};Encrypt=${encrypt};TrustServerCertificate=${trustCert};`;
    return [
      "INSTALL mssql FROM community;",
      "LOAD mssql;",
      `ATTACH '${escapeSqlStr(connStr)}' AS ${safeAlias} (TYPE MSSQL${readOnlyOpt});`,
    ];
  }

  // 2. Oracle Database (Service Name 또는 SID 지원)
  if (type === "oracle") {
    const port = source.port || ENTERPRISE_DB_DEFAULTS.oracle.port;
    const service = source.service_name || source.sid || source.database || "ORCL";
    const driver = source.odbc_driver || ENTERPRISE_DB_DEFAULTS.oracle.driver;
    const dbq = source.sid ? `${host}:${port}:${service}` : `${host}:${port}/${service}`;
    const odbcStr = `DRIVER={${driver}};DBQ=${dbq};UID=${escapeOdbcVal(user)};PWD=${escapeOdbcVal(password)};ReadOnly=True;`;

    return [
      "INSTALL nanodbc FROM community;",
      "LOAD nanodbc;",
      `ATTACH '${escapeSqlStr(odbcStr)}' AS ${safeAlias} (TYPE ODBC${readOnlyOpt});`,
    ];
  }

  // 3. Tibero (TmaxSoft 티베로 — 한국 공공·금융권 핵심 DBMS)
  if (type === "tibero") {
    const port = source.port || ENTERPRISE_DB_DEFAULTS.tibero.port;
    const dbName = source.sid || source.database || "tibero";
    const driver = source.odbc_driver || ENTERPRISE_DB_DEFAULTS.tibero.driver;
    const odbcStr = `DRIVER={${driver}};SERVER=${host};PORT=${port};DB=${dbName};UID=${escapeOdbcVal(user)};PWD=${escapeOdbcVal(password)};`;

    return [
      "INSTALL nanodbc FROM community;",
      "LOAD nanodbc;",
      `ATTACH '${escapeSqlStr(odbcStr)}' AS ${safeAlias} (TYPE ODBC${readOnlyOpt});`,
    ];
  }

  throw new Error(`지원하지 않는 엔터프라이즈 DB 타입입니다: ${source.type}`);
}
