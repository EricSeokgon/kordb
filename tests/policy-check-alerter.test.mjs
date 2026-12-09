import test from "node:test";
import assert from "node:assert/strict";

import { DEFAULT_CATALOG, DEFAULT_POLICY, SecurityAlerter } from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { runPolicyCheckCommand } from "../packages/cli/src/policy-check-cmd.mjs";

test("kordb policy-check: 안전한 기본 정책 전체 통과 및 취약한 정책(block_ddl=false) 실패 탐지", () => {
  const safeEngine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY });
  const safeReport = runPolicyCheckCommand(safeEngine, ["--role", "ai_analyst"]);
  assert.equal(safeReport.allPassed, true);
  assert.equal(safeReport.passedCount, safeReport.totalChecks);

  // 의도적으로 DDL 차단을 끈 취약 정책 시뮬레이션
  const weakPolicy = structuredClone(DEFAULT_POLICY);
  weakPolicy.roles.ai_analyst.ast_firewall.block_ddl = false;
  const weakEngine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: weakPolicy });
  const weakReport = runPolicyCheckCommand(weakEngine, ["--role", "ai_analyst"]);
  assert.equal(weakReport.allPassed, false);
  const ddlCheck = weakReport.results.find((r) => r.id === "ddl_block");
  assert.equal(ddlCheck.passed, false);
});

test("SecurityAlerter: 오프라인 모드 외부 전송 차단 및 온라인 모드 PII 마스킹 웹훅 전송 검증", async () => {
  let called = 0;
  const mockFetch = async (_url, opts) => {
    called++;
    return { ok: true, status: 200, sentBody: JSON.parse(opts.body) };
  };

  // 1. 오프라인 모드(기본)에서는 웹훅이 설정되어 있어도 전송 차단
  const offlineAlerter = new SecurityAlerter({
    webhookUrl: "https://hooks.internal.corp/kordb",
    offline: true,
    fetchFn: mockFetch,
  });
  const suppressed = await offlineAlerter.notify({
    action: "QUERY",
    status: "BLOCKED",
    reason: "DDL_BLOCKED",
    sql: "DROP TABLE users",
  });
  assert.equal(suppressed.sent, false);
  assert.equal(suppressed.reason, "OFFLINE_MODE_SUPPRESSED");
  assert.equal(called, 0);

  // 2. 온라인 모드에서는 고위험 이벤트 전송 + 본문 내 PII 자동 마스킹
  const onlineAlerter = new SecurityAlerter({
    webhookUrl: "https://hooks.internal.corp/kordb",
    offline: false,
    fetchFn: mockFetch,
  });
  const sent = await onlineAlerter.notify({
    action: "QUERY",
    status: "BLOCKED",
    reason: "COLUMN_ACCESS_DENIED",
    actor: "mcp_agent",
    role: "ai_analyst",
    sql: "SELECT * FROM sales.customer_orders_v WHERE rrn = '900101-1234567' AND phone = '010-1234-5678'",
  });
  assert.equal(sent.sent, true);
  assert.equal(called, 1);
  assert.equal(sent.payload.summary.includes("900101-*******"), true);
  assert.equal(sent.payload.summary.includes("010-****-5678"), true);
  assert.equal(sent.payload.summary.includes("1234567"), false);
});
