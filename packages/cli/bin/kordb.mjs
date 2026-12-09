#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../../core/src/index.mjs";
import { KorDbEngine } from "../../federation/src/index.mjs";
import { startStdioMcpServer } from "../../mcp/src/server.mjs";
import { runMcpSetup } from "../../mcp/src/setup.mjs";
import { runSecretCommand } from "../src/secret-cmd.mjs";
import { runInitCommand } from "../src/init-cmd.mjs";

const __filename = fileURLToPath(import.meta.url);
const auditLogger = new AuditLogger(path.resolve(".kordb/audit.jsonl"));
const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY, auditLogger });

const [cmd, ...args] = process.argv.slice(2);

function parseSetupFlags(argv) {
  const opts = { dryRun: false, remove: false, includeProject: false, clients: null, offline: true, role: "ai_analyst" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--remove" || a === "--uninstall") opts.remove = true;
    else if (a === "--project") opts.includeProject = true;
    else if (a === "--online") opts.offline = false;
    else if (a === "--clients" && argv[i + 1]) opts.clients = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--role" && argv[i + 1]) opts.role = argv[++i];
  }
  return opts;
}

try {
  if (cmd === "init") {
    const report = runInitCommand(args);
    console.log(JSON.stringify(report, null, 2));
  } else if (cmd === "mcp") {
    startStdioMcpServer(engine);
  } else if (cmd === "secret") {
    const out = await runSecretCommand(args, { auditLogger });
    console.log(JSON.stringify(out, null, 2));
  } else if (cmd === "setup") {
    const opts = parseSetupFlags(args);
    const report = runMcpSetup({ cliBinPath: __filename, ...opts });
    if (report.detectedCount === 0) {
      console.log("탐지된 AI 클라이언트가 없습니다. `--project` 옵션으로 현재 폴더에 `.mcp.json`을 생성하거나 `--clients cursor,claude-desktop`을 지정하세요.");
    } else {
      console.log(JSON.stringify(report, null, 2));
    }
  } else if (cmd === "catalog") {
    console.log(JSON.stringify(engine.listCatalog(), null, 2));
  } else if (cmd === "query") {
    const sql = args.join(" ");
    console.log(JSON.stringify(engine.query({ sql, actor: "cli_user" }), null, 2));
  } else if (cmd === "audit" && args[0] === "verify") {
    console.log(JSON.stringify(auditLogger.verify(), null, 2));
  } else if (cmd === "demo") {
    console.log("=== [1] 가상 카탈로그 목록 (ai_analyst) ===");
    console.log(engine.listCatalog("ai_analyst"));

    console.log("\n=== [2] 멀티 DB 가상 뷰 통합 조회 + PII 가명처리/마스킹 + 인젝션 탐지 ===");
    const res = engine.query({
      sql: "SELECT customer_name, phone, email, amount, memo, target_amount FROM sales.customer_orders_v",
      role: "ai_analyst",
      actor: "demo_agent",
    });
    console.log(JSON.stringify(res, null, 2));

    console.log("\n=== [3] 감사 로그 해시 체인 무결성 검증 ===");
    console.log(auditLogger.verify());
  } else {
    console.log("Usage: kordb <init [--preset strict|dev] [--force]|secret <set|list|rm|check>|setup [--dry-run] [--project] [--remove]|demo|catalog|query <SQL>|audit verify|mcp>");
  }
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
}
