import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AuditLogger,
  SecretVault,
  DEFAULT_POLICY,
  loadKorDbConfigs,
} from "../../packages/core/src/index.mjs";
import { DuckDbFederationAdapter, KorDbEngine } from "../../packages/federation/src/index.mjs";
import { buildMountStatements, resolveCredential } from "../../packages/federation/src/duckdb-adapter.mjs";
import { PrivacyFilter, wrapAsUntrustedData } from "../../packages/security/src/index.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "../..");

export function checkTcpPort(host, port, timeoutMs = 1500) {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port });
    let settled = false;
    const done = (ok) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      resolve(ok);
    };
    socket.setTimeout(timeoutMs, () => done(false));
    socket.once("connect", () => done(true));
    socket.once("error", () => done(false));
  });
}

async function waitForPort(host, port, retries = 20, delayMs = 1000) {
  for (let i = 0; i < retries; i++) {
    if (await checkTcpPort(host, port, 1500)) return true;
    await new Promise((r) => setTimeout(r, delayMs));
  }
  return false;
}

/**
 * Docker 크로스 DB (PostgreSQL + MySQL + CSV) 실전 연합 쿼리 검증기
 * - dryRun=true: 카탈로그 보안·마운트 SQL 생성·가상 뷰·PII/RBAC 정책 검증
 * - dryRun=false (--live): 실제 PostgreSQL(5433) + MySQL(3307) + CSV를 DuckDB에 마운트해 실시간 3중 조인 및 PII 마스킹 검증
 */
export async function runDockerFederationVerification({
  catalogPath = path.join(__dirname, "kordb.catalog.yaml"),
  policyPath = path.join(REPO_ROOT, "kordb.policy.yaml"),
  dryRun = true,
  pgPassword = process.env.KORDB_PG_PASSWORD || "kordb_demo_pg_pw",
  mysqlPassword = process.env.KORDB_MYSQL_PASSWORD || "kordb_demo_my_pw",
} = {}) {
  const { catalog, policy } = await loadKorDbConfigs({
    catalogPath,
    policyPath: fs.existsSync(policyPath) ? policyPath : path.join(REPO_ROOT, "kordb.policy.yaml"),
  });

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-docker-verify-"));
  const vault = new SecretVault(path.join(tmpDir, "vault.enc"), "kordb-docker-verify-ephemeral-key");
  vault.setSecret("demo_pg_ro", JSON.stringify({ user: "kordb_pg_ro", password: pgPassword }));
  vault.setSecret("demo_mysql_ro", JSON.stringify({ user: "my_ro", password: mysqlPassword }));

  const auditLogger = new AuditLogger(path.join(tmpDir, "audit.jsonl"));

  const mountStatements = [];
  for (const [alias, src] of Object.entries(catalog.sources || {})) {
    const creds = src.credential_ref ? resolveCredential(src.credential_ref, vault) : {};
    mountStatements.push(...buildMountStatements(alias, src, creds));
  }

  const pgOpen = await checkTcpPort("127.0.0.1", 5433, 500);
  const mysqlOpen = await checkTcpPort("127.0.0.1", 3307, 500);

  if (dryRun) {
    const engine = new KorDbEngine({
      catalog,
      policy: policy || DEFAULT_POLICY,
      auditLogger,
    });
    const explain = engine.explainCost({
      sql: "SELECT customer_name, phone, amount, target_amount FROM sales.customer_orders_v",
      role: "ai_analyst",
    });
    const rrnCheck = engine.explainCost({
      sql: "SELECT rrn FROM sales.customer_orders_v",
      role: "ai_analyst",
    });

    return {
      mode: "dry-run",
      ports: { postgres_5433: pgOpen, mysql_3307: mysqlOpen },
      sourcesMounted: Object.keys(catalog.sources || {}),
      mountStatementsCount: mountStatements.length,
      explainAllowed: explain.allowed,
      rrnBlocked: rrnCheck.allowed === false && rrnCheck.code === "COLUMN_ACCESS_DENIED",
      auditIntegrity: auditLogger.verify().valid,
    };
  }

  // Live Docker mode
  const pgReady = pgOpen || (await waitForPort("127.0.0.1", 5433, 60, 1000));
  const mysqlReady = mysqlOpen || (await waitForPort("127.0.0.1", 3307, 60, 1000));
  if (!pgReady || !mysqlReady) {
    throw new Error(
      `Docker DB 컨테이너가 준비되지 않았습니다 (PG 5433=${pgReady}, MySQL 3307=${mysqlReady}). 'cd examples/federated-docker && docker compose up -d'를 먼저 실행하세요.`
    );
  }

  const adapter = new DuckDbFederationAdapter({ catalog, vault });
  await adapter.init();
  try {
    const rawRows = await adapter.query(
      "SELECT order_id, customer_name, phone, email, dept_code, dept_name, amount, target_amount, memo FROM sales.customer_orders_v"
    );
    const colMeta = catalog.virtual_views["sales.customer_orders_v"]?.columns || {};
    const privacy = new PrivacyFilter((policy || DEFAULT_POLICY).privacy);
    const sanitized = privacy.sanitizeRows(rawRows, colMeta);
    const wrapped = wrapAsUntrustedData(sanitized);

    auditLogger.record({
      actor: "docker_live_verify",
      role: "ai_analyst",
      action: "QUERY",
      sql: "SELECT ... FROM sales.customer_orders_v",
      status: "ALLOWED",
      rowCount: wrapped.row_count,
      maskedColumns: wrapped.masked_columns,
    });

    return {
      mode: "live-docker",
      ports: { postgres_5433: true, mysql_3307: true },
      rowCount: wrapped.row_count,
      maskedColumns: wrapped.masked_columns,
      injectionWarnings: wrapped.injection_warnings,
      sampleRow: wrapped.rows[0] || null,
      auditIntegrity: auditLogger.verify().valid,
    };
  } finally {
    await adapter.close();
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const isLive = process.argv.includes("--live");
  runDockerFederationVerification({ dryRun: !isLive })
    .then((report) => {
      console.log(JSON.stringify(report, null, 2));
      if (report.mode === "dry-run" && (!report.explainAllowed || !report.rrnBlocked)) {
        process.exitCode = 1;
      }
    })
    .catch((err) => {
      console.error(`[docker-verify] 실패: ${err.message}`);
      process.exitCode = 1;
    });
}
