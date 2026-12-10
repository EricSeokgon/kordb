import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  AuditLogger,
  SecurityAlerter,
  DEFAULT_CATALOG,
  DEFAULT_POLICY,
  resolveRuntimeConfigs,
} from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { executeShellLine } from "../packages/cli/src/shell-cmd.mjs";

test("런타임 설정 로더: 로컬 YAML 자동 로드 및 평문 비밀번호 포함 카탈로그 원천 차단", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-rt-"));

  // 1) 파일 미존재 시 기본값 폴백
  const fallback = await resolveRuntimeConfigs({
    baseDir: tmpDir,
    defaultCatalog: DEFAULT_CATALOG,
    defaultPolicy: DEFAULT_POLICY,
  });
  assert.equal(fallback.loadedFrom.catalog, "default");
  assert.equal(fallback.loadedFrom.policy, "default");

  // 2) 안전한 YAML 존재 시 자동 로드
  fs.writeFileSync(
    path.join(tmpDir, "kordb.catalog.yaml"),
    `version: "1.0"\nsources:\n  erp:\n    type: postgres\n    credential_ref: "vault://erp_ro"\n`,
    "utf8"
  );
  const loaded = await resolveRuntimeConfigs({
    baseDir: tmpDir,
    defaultCatalog: DEFAULT_CATALOG,
    defaultPolicy: DEFAULT_POLICY,
  });
  assert.equal(loaded.loadedFrom.catalog, path.join(tmpDir, "kordb.catalog.yaml"));
  assert.equal(loaded.catalog.sources.erp.credential_ref, "vault://erp_ro");

  // 3) 평문 비밀번호 포함 시 즉시 차단
  fs.writeFileSync(
    path.join(tmpDir, "kordb.catalog.yaml"),
    `version: "1.0"\nsources:\n  erp:\n    type: postgres\n    password: "leaked_password"\n`,
    "utf8"
  );
  await assert.rejects(
    () =>
      resolveRuntimeConfigs({
        baseDir: tmpDir,
        defaultCatalog: DEFAULT_CATALOG,
        defaultPolicy: DEFAULT_POLICY,
      }),
    /평문 자격증명/
  );
});

test("KorDbEngine + SecurityAlerter 실시간 연동: 차단된 SQL 공격 및 쓰기 제안 시 자동 알림 트리거", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-alert-"));
  const auditLogger = new AuditLogger(path.join(tmpDir, "audit.jsonl"));
  const sentPayloads = [];

  const alerter = new SecurityAlerter({
    webhookUrl: "https://siem.internal.local/kordb-hook",
    offline: false,
    fetchFn: async (_url, opts) => {
      sentPayloads.push(JSON.parse(opts.body));
      return { ok: true, status: 200 };
    },
  });

  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger,
    alerter,
  });

  // 1) DDL 공격 차단 -> 보안 알림 발송
  assert.throws(() => engine.query({ sql: "DROP TABLE sales.customer_orders_v", actor: "rogue_agent" }));
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(sentPayloads.length, 1);
  assert.equal(sentPayloads[0].status, "BLOCKED");
  assert.equal(sentPayloads[0].reason, "DDL_BLOCKED");

  // 2) 쓰기 제안(PROPOSE_WRITE) -> 승인 대기 알림 발송 (본문 PII 마스킹 검증)
  engine.proposeWrite({
    sql: "UPDATE sales.customer_orders_v SET memo = '연락처 010-1234-5678' WHERE order_id = 'ORD-001'",
    role: "dev_writer",
    actor: "dev_agent",
  });
  await new Promise((r) => setTimeout(r, 15));
  assert.equal(sentPayloads.length, 2);
  assert.equal(sentPayloads[1].action, "PROPOSE_WRITE");
  assert.doesNotMatch(sentPayloads[1].summary, /010-1234-5678/);
});

test("kordb shell (REPL): .catalog · .describe · .role · .audit 및 SQL 실행/차단 검증", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-shell-"));
  const auditLogger = new AuditLogger(path.join(tmpDir, "audit.jsonl"));
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger,
  });
  const state = { engine, auditLogger, role: "ai_analyst", actor: "cli_shell" };

  const catRes = executeShellLine(".catalog", state);
  assert.equal(catRes.action, "OUTPUT");
  assert.equal(catRes.data[0].view, "sales.customer_orders_v");

  // ai_analyst는 rrn 컬럼이 자동 제외됨
  const descRes = executeShellLine(".describe sales.customer_orders_v", state);
  assert.equal(descRes.action, "OUTPUT");
  assert.equal("rrn" in descRes.data.columns, false);
  assert.equal("customer_name" in descRes.data.columns, true);

  // 정상 SQL 실행 및 PII 마스킹 확인
  const sqlRes = executeShellLine("SELECT customer_name, phone FROM sales.customer_orders_v", state);
  assert.equal(sqlRes.action, "QUERY_OK");
  assert.equal(sqlRes.data.rows[0].phone, "010-****-9034");

  // 금지 SQL 차단 확인
  const blockedRes = executeShellLine("SELECT rrn FROM sales.customer_orders_v", state);
  assert.equal(blockedRes.action, "BLOCKED");
  assert.match(blockedRes.output, /COLUMN_ACCESS_DENIED/);

  // 역할 전환 (.role dev_writer) 및 감사 로그 무결성 검증 (.audit)
  const roleRes = executeShellLine(".role dev_writer", state);
  assert.equal(roleRes.action, "OUTPUT");
  assert.equal(state.role, "dev_writer");

  const auditRes = executeShellLine(".audit", state);
  assert.equal(auditRes.action, "OUTPUT");
  assert.equal(auditRes.data.valid, true);
});

test("kordb describe CLI: 금지 컬럼 제외된 스키마 JSON 출력 및 버전 1.4.0 확인", () => {
  const cliPath = path.resolve("packages/cli/bin/kordb.mjs");
  const ver = execFileSync(process.execPath, [cliPath, "--version"], { encoding: "utf8" }).trim();
  assert.equal(ver, JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")).version);

  const raw = execFileSync(process.execPath, [cliPath, "describe", "sales.customer_orders_v", "--role", "ai_analyst"], {
    encoding: "utf8",
  });
  const parsed = JSON.parse(raw);
  assert.equal(parsed.view, "sales.customer_orders_v");
  assert.equal("rrn" in parsed.columns, false);
  assert.equal("amount" in parsed.columns, true);
});
