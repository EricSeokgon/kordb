#!/usr/bin/env node
import path from "node:path";
import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../../core/src/index.mjs";
import { KorDbEngine } from "../../federation/src/index.mjs";
import { startStdioMcpServer } from "../../mcp/src/server.mjs";

const auditLogger = new AuditLogger(path.resolve(".kordb/audit.jsonl"));
const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY, auditLogger });

const [cmd, ...args] = process.argv.slice(2);

if (cmd === "mcp") {
  startStdioMcpServer(engine);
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
  console.log("Usage: kordb <demo|catalog|query <SQL>|audit verify|mcp>");
}
