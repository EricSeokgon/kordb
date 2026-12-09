import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, TicketStore, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { runComplianceCommand } from "../packages/cli/src/compliance-cmd.mjs";

test("kordb compliance: 감사 로그·차단 이력·PII 마스킹 집계 및 Markdown 리포트 생성", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-comp-"));
  const auditLogger = new AuditLogger(path.join(dir, "audit.jsonl"));
  const ticketStore = new TicketStore(path.join(dir, "tickets.json"));
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger,
    ticketStore,
  });

  // 정상 조회 + 차단 시도 + 쓰기 승인 시뮬레이션
  engine.query({ sql: "SELECT customer_name, phone FROM sales.customer_orders_v", role: "ai_analyst" });
  assert.throws(() => engine.query({ sql: "DROP TABLE sales.customer_orders_v", role: "ai_analyst" }));
  const tkt = engine.proposeWrite({
    sql: "UPDATE sales.customer_orders_v SET amount = 550000 WHERE order_id = 'ORD-001'",
    role: "dev_writer",
  });
  engine.approveWrite(tkt.ticketId, "security_officer");

  const outFile = path.join(dir, "compliance-report.md");
  const result = runComplianceCommand(["--out", outFile], {
    auditLogger,
    ticketStore,
    policy: DEFAULT_POLICY,
    catalog: DEFAULT_CATALOG,
  });

  assert.equal(result.status, "WRITTEN");
  assert.equal(result.integrityValid, true);
  assert.equal(result.summary.allowedCount, 1);
  assert.equal(result.summary.blockedCount, 1);
  assert.equal(result.summary.approvedWrites, 1);

  const md = fs.readFileSync(outFile, "utf8");
  assert.equal(md.includes("정상 (VERIFIED)"), true);
  assert.equal(md.includes("DDL_BLOCKED"), true);
  assert.equal(md.includes("`phone`"), true);
});

test("GitHub Actions 릴리스 워크플로우: Tauri 데스크톱 및 MCP Registry 워크플로우 존재 검증", () => {
  assert.equal(fs.existsSync(path.resolve(".github/workflows/desktop-release.yml")), true);
  assert.equal(fs.existsSync(path.resolve(".github/workflows/mcp-registry.yml")), true);
});
