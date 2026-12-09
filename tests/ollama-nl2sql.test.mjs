import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import {
  KorDbEngine,
  assertLoopbackEndpoint,
  buildSafeSchemaPrompt,
  generateValidatedSqlWithOllama,
} from "../packages/federation/src/index.mjs";
import { SecurityViolationError } from "../packages/security/src/index.mjs";
import { startUiServer } from "../packages/ui-server/src/server.mjs";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-ollama-"));
}

test("오프라인 Ollama NL2SQL: 외부 엔드포인트 차단 · 금지 컬럼(rrn) 스키마 제외 · 위험 SQL 차단", async () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  // 1. 오프라인 모드에서는 외부 API 주소 호출 원천 차단
  assert.throws(
    () => assertLoopbackEndpoint("https://api.openai.com/v1", true),
    /로컬 루프백/
  );
  assert.equal(assertLoopbackEndpoint("http://127.0.0.1:11434/", true), "http://127.0.0.1:11434");

  // 2. 로컬 LLM에 전달되는 스키마 프롬프트에도 금지 컬럼(rrn)은 포함되지 않아야 함
  const schemaPrompt = buildSafeSchemaPrompt(engine, "ai_analyst");
  assert.equal(schemaPrompt.includes("customer_name"), true);
  assert.equal(schemaPrompt.includes("rrn"), false);

  // 3. 정상 SQL 생성 및 비용 가드레일 통과
  const okRes = await generateValidatedSqlWithOllama({
    engine,
    question: "최근 고객별 주문 금액 조회해줘",
    role: "ai_analyst",
    fetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({
        response: "```sql\nSELECT customer_name, amount FROM sales.customer_orders_v\n```",
      }),
    }),
  });
  assert.equal(okRes.sql, "SELECT customer_name, amount FROM sales.customer_orders_v");
  assert.equal(okRes.costGuard.riskLevel, "LOW");

  // 4. 로컬 LLM이 위험한 SQL(DROP TABLE)을 환각 생성하더라도 AST 방화벽이 즉시 차단
  await assert.rejects(
    () =>
      generateValidatedSqlWithOllama({
        engine,
        question: "주문 전부 지워줘",
        role: "ai_analyst",
        fetchFn: async () => ({
          ok: true,
          status: 200,
          json: async () => ({ response: "DROP TABLE sales.customer_orders_v;" }),
        }),
      }),
    (err) => err instanceof SecurityViolationError && err.code === "DDL_BLOCKED"
  );
});

test("kordb ui /api/nl2sql 엔드포인트 E2E 검증", async () => {
  const dir = makeTempDir();
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(path.join(dir, "audit.jsonl")),
  });

  const { server, url, sessionToken } = await startUiServer({
    engine,
    auditLogger: engine.auditLogger,
    port: 0,
    ollamaFetchFn: async () => ({
      ok: true,
      status: 200,
      json: async () => ({ response: "SELECT order_id, amount FROM sales.customer_orders_v" }),
    }),
  });

  try {
    const res = await fetch(`${url}/api/nl2sql`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-Kordb-Token": sessionToken },
      body: JSON.stringify({ question: "주문 번호와 금액 보여줘", role: "ai_analyst" }),
    });
    assert.equal(res.status, 200);
    const body = await res.json();
    assert.equal(body.sql, "SELECT order_id, amount FROM sales.customer_orders_v");
    assert.equal(body.cost_guard.risk_level, "LOW");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
