import path from "node:path";
import { buildEnterpriseMountStatements, isEnterpriseDbType } from "./enterprise-connectors.mjs";
import { SshTunnelManager } from "./ssh-tunnel.mjs";

function escapeSqlStr(val) {
  return String(val ?? "").replace(/'/g, "''");
}

function assertSafeIdent(ident) {
  if (!/^[a-zA-Z_][a-zA-Z0-9_]*(\.[a-zA-Z_][a-zA-Z0-9_]*)?$/.test(ident)) {
    throw new Error(`[SECURITY] 허용되지 않은 식별자입니다: ${ident}`);
  }
  return ident;
}

/**
 * credential_ref (vault://, env://)에서 실제 접속 문자열/비밀번호를 메모리로만 해석
 */
export function resolveCredential(ref, vault) {
  if (!ref) return {};
  if (ref.startsWith("vault://") || ref.startsWith("keychain://")) {
    const key = ref.replace(/^(vault|keychain):\/\//, "").replace(/^kordb\//, "");
    const raw = vault?.getSecret(key);
    if (!raw) throw new Error(`볼트에서 자격증명을 찾을 수 없습니다: ${ref}`);
    try {
      return JSON.parse(raw);
    } catch {
      return { password: raw };
    }
  }
  if (ref.startsWith("env://")) {
    const envName = ref.slice("env://".length);
    const val = process.env[envName];
    if (!val) throw new Error(`환경 변수를 찾을 수 없습니다: ${envName}`);
    try {
      return JSON.parse(val);
    } catch {
      return { password: val };
    }
  }
  throw new Error(`지원하지 않는 credential_ref 형식입니다: ${ref}`);
}

/**
 * 소스 정의를 DuckDB ATTACH / CREATE VIEW SQL 구문으로 컴파일
 * PostgreSQL · MySQL · SQLite · Parquet/CSV/JSON · Oracle · MSSQL · Tibero 지원
 */
export function buildMountStatements(alias, source, creds = {}) {
  const safeAlias = assertSafeIdent(alias);
  const type = (source.type || "").toLowerCase();
  const readOnlyOpt = source.read_only !== false ? ", READ_ONLY" : "";

  if (type === "postgres" || type === "postgresql") {
    const user = creds.user || source.user || "postgres";
    const password = creds.password || "";
    const port = source.port || 5432;
    const ssl = source.ssl_mode ? ` sslmode=${source.ssl_mode}` : "";
    const connStr = `host=${source.host} port=${port} dbname=${source.database} user=${user} password=${password}${ssl}`;
    return [
      "INSTALL postgres;",
      "LOAD postgres;",
      `ATTACH '${escapeSqlStr(connStr)}' AS ${safeAlias} (TYPE POSTGRES${readOnlyOpt});`,
    ];
  }

  if (type === "mysql" || type === "mariadb") {
    const user = creds.user || source.user || "root";
    const password = creds.password || "";
    const port = source.port || 3306;
    const connStr = `host=${source.host} port=${port} database=${source.database} user=${user} password=${password}`;
    return [
      "INSTALL mysql;",
      "LOAD mysql;",
      `ATTACH '${escapeSqlStr(connStr)}' AS ${safeAlias} (TYPE MYSQL${readOnlyOpt});`,
    ];
  }

  if (type === "sqlite") {
    const filePath = escapeSqlStr(path.resolve(source.path || source.database));
    return [
      "INSTALL sqlite;",
      "LOAD sqlite;",
      `ATTACH '${filePath}' AS ${safeAlias} (TYPE SQLITE${readOnlyOpt});`,
    ];
  }

  if (type === "file" || type === "parquet" || type === "csv") {
    const filePath = escapeSqlStr(path.resolve(source.path));
    const ext = path.extname(source.path || "").toLowerCase();
    const reader =
      ext === ".csv"
        ? `read_csv_auto('${filePath}')`
        : ext === ".json" || ext === ".jsonl"
        ? `read_json_auto('${filePath}')`
        : `read_parquet('${filePath}')`;
    return [`CREATE OR REPLACE VIEW ${safeAlias} AS SELECT * FROM ${reader};`];
  }

  if (isEnterpriseDbType(type)) {
    return buildEnterpriseMountStatements(safeAlias, source, creds);
  }

  throw new Error(`지원하지 않는 소스 타입입니다: ${source.type}`);
}

/**
 * 실제 @duckdb/node-api 기반 멀티 DB 연합 실행 어댑터 (SSH 터널링 + 엔터프라이즈 DB 지원)
 */
export class DuckDbFederationAdapter {
  constructor({ catalog, vault = null, connection = null, tunnelManager = null } = {}) {
    this.catalog = catalog;
    this.vault = vault;
    this.connection = connection; // 테스트 시 목(Mock) 커넥션 주입 가능
    this.tunnelManager = tunnelManager || new SshTunnelManager();
    this.instance = null;
    this.initialized = false;
  }

  async init() {
    if (this.initialized) return;

    if (!this.connection) {
      let duckdb;
      try {
        duckdb = await import("@duckdb/node-api");
      } catch (err) {
        throw new Error(
          `@duckdb/node-api 패키지를 로드할 수 없습니다(${err.message}). 실제 멀티 DB 연결을 위해 \`npm install @duckdb/node-api\`를 실행하세요.`
        );
      }
      this.instance = await duckdb.DuckDBInstance.create(":memory:");
      this.connection = await this.instance.connect();
    }

    const eng = this.catalog.engine || {};
    if (eng.memory_limit) {
      await this._exec(`SET memory_limit='${escapeSqlStr(eng.memory_limit)}';`);
    }
    if (eng.threads) {
      await this._exec(`SET threads=${Number(eng.threads)};`);
    }

    // 1. 이기종 원천 소스 마운트 (SSH 터널 자동 오픈 + PostgreSQL/MySQL/SQLite/Oracle/MSSQL/Tibero/Parquet/CSV)
    for (const [alias, source] of Object.entries(this.catalog.sources || {})) {
      let effectiveSource = source;
      if (source.ssh_tunnel) {
        const tunnel = await this.tunnelManager.openTunnel(alias, source);
        effectiveSource = {
          ...source,
          host: tunnel.localHost,
          port: tunnel.localPort,
        };
      }
      const creds = effectiveSource.credential_ref
        ? resolveCredential(effectiveSource.credential_ref, this.vault)
        : {};
      const stmts = buildMountStatements(alias, effectiveSource, creds);
      for (const stmt of stmts) {
        await this._exec(stmt);
      }
    }

    // 2. 통합 가상 뷰(Virtual Views) 등록
    for (const [viewName, viewMeta] of Object.entries(this.catalog.virtual_views || {})) {
      if (!viewMeta.sql) continue;
      const safeView = assertSafeIdent(viewName);
      if (safeView.includes(".")) {
        const schema = safeView.split(".")[0];
        await this._exec(`CREATE SCHEMA IF NOT EXISTS ${schema};`);
      }
      await this._exec(`CREATE OR REPLACE VIEW ${safeView} AS ${viewMeta.sql.replace(/;+\s*$/, "")};`);
    }

    this.initialized = true;
  }

  async _exec(sql) {
    if (typeof this.connection.run === "function") {
      return this.connection.run(sql);
    }
    return this.connection.runAndReadAll(sql);
  }

  async query(sql) {
    if (!this.initialized) await this.init();
    const reader = await this.connection.runAndReadAll(sql);
    if (typeof reader.getRowObjectsJson === "function") {
      return reader.getRowObjectsJson();
    }
    if (typeof reader.getRowObjects === "function") {
      return reader.getRowObjects();
    }
    return Array.isArray(reader) ? reader : [];
  }

  async close() {
    this.tunnelManager?.closeAll?.();
    if (this.connection && typeof this.connection.closeSync === "function") {
      this.connection.closeSync();
    }
    this.initialized = false;
  }
}
