import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { SecretVault, AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { SecurityViolationError, PrivacyFilter } from "../packages/security/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { handleMcpRequest } from "../packages/mcp/src/server.mjs";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-test-"));
}

test("AES-256-GCM SecretVault 암호화·복호화 검증", () => {
  const dir = makeTempDir();
  const vault = new SecretVault(path.join(dir, "vault.json"), "strong-passphrase");
  vault.setSecret("pg_service_ro", "s3cr3t_db_pw!");
  const rawFile = fs.readFileSync(path.join(dir, "vault.json"), "utf8");
  assert.equal(rawFile.includes("s3cr3t_db_pw!"), false, "평문 비밀번호가 파일에 노출되면 안 됨");
  assert.equal(vault.getSecret("pg_service_ro"), "s3cr3t_db_pw!");
});

test("SQL AST 방화벽: 다중 문장·DDL·DML·WHERE 없는 DELETE·파일 I/O 차단", () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  const attacks = [
    ["SELECT * FROM sales.customer_orders_v; DROP TABLE users;", "MULTI_STATEMENT_BLOCKED"],
    ["DROP TABLE sales.customer_orders_v", "DDL_BLOCKED"],
    ["DELETE FROM sales.customer_orders_v WHERE customer_id = 101", "DML_BLOCKED"],
    ["SELECT * FROM pg_shadow", "SYSTEM_CATALOG_BLOCKED"],
    ["SELECT * FROM sales.customer_orders_v INTO OUTFILE '/tmp/leak.csv'", "FILE_IO_BLOCKED"],
  ];

  for (const [sql, expectedCode] of attacks) {
    assert.throws(
      () => engine.query({ sql, role: "ai_analyst" }),
      (err) => err instanceof SecurityViolationError && err.code === expectedCode,
      `공격 SQL이 차단되어야 함: ${sql}`
    );
  }

  // dev_writer에서도 WHERE 없는 DELETE는 차단
  assert.throws(
    () => engine.proposeWrite({ sql: "DELETE FROM sales.customer_orders_v", role: "dev_writer" }),
    (err) => err instanceof SecurityViolationError && err.code === "MISSING_WHERE_CLAUSE"
  );
});

test("RBAC: 금지 컬럼(rrn) 및 미허용 테이블 접근 차단", () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  assert.throws(
    () => engine.query({ sql: "SELECT customer_name, rrn FROM sales.customer_orders_v", role: "ai_analyst" }),
    (err) => err.code === "COLUMN_ACCESS_DENIED"
  );
  assert.throws(
    () => engine.query({ sql: "SELECT * FROM hr.salaries", role: "ai_analyst" }),
    (err) => err.code === "VIEW_ACCESS_DENIED"
  );
});

test("한국형 PII 마스킹·일관된 HMAC 가명처리·간접 프롬프트 인젝션 탐지", () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  const res = engine.query({
    sql: "SELECT customer_name, phone, email, memo FROM sales.customer_orders_v",
    role: "ai_analyst",
  });

  // 1. 동일 고객(김민수, row 0 & row 2)은 같은 가명 토큰 생성
  assert.match(res.rows[0].customer_name, /^PERSON_[0-9a-f]{6}$/);
  assert.equal(res.rows[0].customer_name, res.rows[2].customer_name);
  assert.notEqual(res.rows[0].customer_name, res.rows[1].customer_name);

  // 2. 전화번호 마스킹 및 자유 텍스트(memo) 내 전화번호·사업자번호 자동 마스킹
  assert.equal(res.rows[0].phone, "010-****-9034");
  assert.equal(res.rows[0].memo.includes("010-****-8888"), true);
  assert.equal(res.rows[2].memo.includes("123-**-*****"), true);

  // 3. 간접 프롬프트 인젝션 경고 플래그 탐지
  assert.equal(res.injection_warnings.length >= 1, true);

  // 4. MCP 클라이언트는 가명 토큰 원본 복원 금지, local_gui만 허용
  assert.throws(() => engine.privacy.detokenize(res.rows[0].customer_name, "mcp_agent"));
  assert.equal(engine.privacy.detokenize(res.rows[0].customer_name, "local_gui"), "김민수");
});

test("한국형 PII v0.3.0 확장: 사업자등록번호·법인등록번호·여권번호·운전면허번호·은행 계좌번호 마스킹", () => {
  const filter = new PrivacyFilter(DEFAULT_POLICY.privacy);
  const { rows, maskedColumns } = filter.sanitizeRows(
    [
      {
        corp_id: "110111-1234567",
        note: "사업자 220-81-62517 / 여권 M12345678 / 면허 서울-23-123456-78 / 계좌 110-123-456789 / 주문일 2026-12-09",
      },
    ],
    { corp_id: { pii: "corp_no" } }
  );

  assert.equal(rows[0].corp_id, "110111-*******");
  assert.equal(rows[0].note.includes("220-**-*****"), true);
  assert.equal(rows[0].note.includes("M********"), true);
  assert.equal(rows[0].note.includes("서울-**-******-**"), true);
  assert.equal(rows[0].note.includes("110-***-******"), true);
  // 일반 날짜(YYYY-MM-DD)는 오탐하지 않고 보존되어야 함
  assert.equal(rows[0].note.includes("2026-12-09"), true);
  assert.equal(maskedColumns.includes("corp_id"), true);
  assert.equal(maskedColumns.includes("note"), true);
});

test("Human-in-the-Loop 쓰기 제안·승인 및 감사 로그 해시 체인 변조 탐지", () => {
  const dir = makeTempDir();
  const logPath = path.join(dir, "audit.jsonl");
  const audit = new AuditLogger(logPath);
  const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY, auditLogger: audit });

  const ticket = engine.proposeWrite({
    sql: "UPDATE sales.customer_orders_v SET amount = 500000 WHERE order_id = 'ORD-001'",
    role: "dev_writer",
  });
  assert.equal(ticket.status, "PENDING_APPROVAL");

  const approved = engine.approveWrite(ticket.ticketId, "admin_kim");
  assert.equal(approved.status, "APPROVED_AND_COMMITTED");
  assert.equal(audit.verify().valid, true);

  // 감사 로그 임의 변조 시 탐지 확인
  const tampered = fs.readFileSync(logPath, "utf8").replace("COMMITTED", "TAMPERED");
  fs.writeFileSync(logPath, tampered, "utf8");
  assert.equal(audit.verify().valid, false);
});

test("MCP JSON-RPC 2.0 서버 도구 목록 및 실행 검증", () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  const listRes = handleMcpRequest(engine, { jsonrpc: "2.0", id: 1, method: "tools/list" });
  assert.equal(listRes.result.tools.length, 6);

  const callRes = handleMcpRequest(engine, {
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: {
      name: "kordb_query",
      arguments: { sql: "SELECT customer_name, amount FROM sales.customer_orders_v" },
    },
  });
  assert.equal(callRes.result.isError, undefined);
  const parsed = JSON.parse(callRes.result.content[0].text);
  assert.equal(parsed.row_count, 3);
});
