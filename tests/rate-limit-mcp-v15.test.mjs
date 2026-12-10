import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { AuditLogger, SecurityAlerter, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { QueryRateLimiter } from "../packages/security/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { handleMcpRequest } from "../packages/mcp/src/server.mjs";

test("QueryRateLimiter: 액터별 분당 쿼리 속도 제한(RATE_LIMIT_EXCEEDED) 및 연속 위반 서킷 브레이커(CIRCUIT_BREAKER_OPEN)", () => {
  let now = 1_000_000;
  const limiter = new QueryRateLimiter({
    maxQueriesPerMinute: 2,
    maxConsecutiveBlocks: 2,
    cooldownMs: 10_000,
    nowFn: () => now,
  });

  limiter.check("agent_a");
  limiter.check("agent_a");
  assert.throws(() => limiter.check("agent_a"), (err) => err.code === "RATE_LIMIT_EXCEEDED");

  // 1분 경과 후 슬라이딩 윈도우 회복
  now += 61_000;
  limiter.check("agent_a");

  // 연속 2회 보안 위반 -> 서킷 브레이커 오픈
  limiter.recordBlock("agent_b");
  const second = limiter.recordBlock("agent_b");
  assert.equal(second.circuitOpen, true);
  assert.throws(() => limiter.check("agent_b"), (err) => err.code === "CIRCUIT_BREAKER_OPEN");

  // 쿨다운 경과 후 정상 복구
  now += 11_000;
  limiter.check("agent_b");
});

test("KorDbEngine 서킷 브레이커 + SecurityAlerter 연동: 연속 공격 시도 시 즉시 차단 및 알림", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-cb-"));
  const auditLogger = new AuditLogger(path.join(tmpDir, "audit.jsonl"));
  const alerts = [];
  const alerter = new SecurityAlerter({
    webhookUrl: "https://siem.internal.local/hook",
    offline: false,
    fetchFn: async (_u, opts) => {
      alerts.push(JSON.parse(opts.body));
      return { ok: true, status: 200 };
    },
  });

  const rateLimiter = new QueryRateLimiter({ maxQueriesPerMinute: 10, maxConsecutiveBlocks: 2, cooldownMs: 30_000 });
  const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY, auditLogger, alerter, rateLimiter });

  assert.throws(() => engine.query({ sql: "DROP TABLE sales.customer_orders_v", actor: "bot_x" }));
  assert.throws(() => engine.query({ sql: "SELECT rrn FROM sales.customer_orders_v", actor: "bot_x" }));

  // 3번째 요청은 정상 SQL이어도 서킷 브레이커로 차단됨
  assert.throws(
    () => engine.query({ sql: "SELECT amount FROM sales.customer_orders_v", actor: "bot_x" }),
    (err) => err.code === "CIRCUIT_BREAKER_OPEN"
  );

  await new Promise((r) => setTimeout(r, 15));
  assert.equal(alerts.some((a) => a.reason === "CIRCUIT_BREAKER_OPEN"), true);
});

test("MCP v1.5.0: kordb_explain_cost 도구 및 resources/list · resources/read 스키마 노출(금지 컬럼 제외)", () => {
  const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY });

  const init = handleMcpRequest(engine, { jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(init.result.serverInfo.version, JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8")).version);
  assert.ok(init.result.capabilities.resources);

  const tools = handleMcpRequest(engine, { jsonrpc: "2.0", id: 2, method: "tools/list" });
  assert.equal(tools.result.tools.some((t) => t.name === "kordb_explain_cost"), true);

  // kordb_explain_cost: 정상 SQL 허용, CROSS JOIN 차단 시뮬레이션
  const okExplain = handleMcpRequest(engine, {
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "kordb_explain_cost", arguments: { sql: "SELECT amount FROM sales.customer_orders_v" } },
  });
  assert.equal(JSON.parse(okExplain.result.content[0].text).allowed, true);

  const blockedExplain = handleMcpRequest(engine, {
    jsonrpc: "2.0",
    id: 4,
    method: "tools/call",
    params: { name: "kordb_explain_cost", arguments: { sql: "SELECT rrn FROM sales.customer_orders_v" } },
  });
  const blockedData = JSON.parse(blockedExplain.result.content[0].text);
  assert.equal(blockedData.allowed, false);
  assert.equal(blockedData.code, "COLUMN_ACCESS_DENIED");

  // resources/list & resources/read
  const resList = handleMcpRequest(engine, { jsonrpc: "2.0", id: 5, method: "resources/list" });
  assert.equal(resList.result.resources[0].uri, "kordb://catalog/sales.customer_orders_v");

  const resRead = handleMcpRequest(engine, {
    jsonrpc: "2.0",
    id: 6,
    method: "resources/read",
    params: { uri: "kordb://catalog/sales.customer_orders_v" },
  });
  const schema = JSON.parse(resRead.result.contents[0].text);
  assert.equal("rrn" in schema.columns, false);
  assert.equal("customer_name" in schema.columns, true);
});

test("kordb explain CLI: 데이터 조회 없이 SQL 보안·비용 사전 검증", () => {
  const cliPath = path.resolve("packages/cli/bin/kordb.mjs");
  const out = execFileSync(
    process.execPath,
    [cliPath, "explain", "SELECT customer_name, amount FROM sales.customer_orders_v"],
    { encoding: "utf8" }
  );
  const parsed = JSON.parse(out);
  assert.equal(parsed.allowed, true);
  assert.equal(parsed.cost_guard.risk_level, "LOW");
});
