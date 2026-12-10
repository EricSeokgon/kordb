import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { applyPolicyProfile, listPolicyProfiles } from "../packages/security/src/index.mjs";
import { KorDbEngine, SafeQueryCache } from "../packages/federation/src/index.mjs";
import { runBenchmarkCommand } from "../packages/cli/src/benchmark-cmd.mjs";

test("v2.0.0 환경별 보안 정책 프로필: strict_prod 단조 강화(max_rows 상한 · 추가 금지 컬럼 · 승인 강제)", () => {
  const profiles = listPolicyProfiles();
  assert.equal(profiles.length, 3);

  const prodPolicy = applyPolicyProfile(DEFAULT_POLICY, "strict_prod");
  assert.equal(prodPolicy.active_profile, "strict_prod");
  assert.equal(prodPolicy.roles.ai_analyst.max_rows <= 50, true);
  assert.equal(prodPolicy.roles.ai_analyst.deny_columns.includes("*.card_number"), true);
  assert.equal(prodPolicy.roles.dev_writer.require_human_approval, true);
  assert.equal(prodPolicy.roles.ai_analyst.rate_limit.max_queries_per_minute, 30);
});

test("v2.0.0 SafeQueryCache: 역할 격리 · PII 마스킹 결과 캐시 히트 · 쓰기 승인 시 자동 무효화", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-cache-v20-"));
  const auditLogger = new AuditLogger(path.join(tmpDir, "audit.jsonl"));
  const queryCache = new SafeQueryCache({ ttlMs: 30_000, maxEntries: 50 });
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger,
    queryCache,
  });

  const sql = "SELECT customer_name, phone, amount FROM sales.customer_orders_v";
  const first = engine.query({ sql, role: "ai_analyst", actor: "agent_1" });
  assert.equal(first.cache_hit, false);
  assert.equal(first.rows[0].phone, "010-****-9034");

  const second = engine.query({ sql, role: "ai_analyst", actor: "agent_2" });
  assert.equal(second.cache_hit, true);
  assert.equal(second.rows[0].phone, "010-****-9034");
  assert.equal(queryCache.stats().hits, 1);

  // 쓰기 승인 커밋 시 캐시 즉시 무효화
  const ticket = engine.proposeWrite({
    sql: "UPDATE sales.customer_orders_v SET amount = 500000 WHERE order_id = 'ORD-001'",
    role: "dev_writer",
    actor: "dev_agent",
  });
  engine.approveWrite(ticket.ticketId, "admin");
  assert.equal(queryCache.stats().size, 0);

  const third = engine.query({ sql, role: "ai_analyst", actor: "agent_3" });
  assert.equal(third.cache_hit, false);
});

test("v2.0.0 kordb benchmark & kordb profiles CLI 검증", () => {
  const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY });
  const bench = runBenchmarkCommand(engine, ["--iterations", "30"]);
  assert.equal(bench.iterations, 30);
  assert.equal(bench.ast_firewall_avg_ms >= 0, true);
  assert.equal(bench.pii_masking_avg_ms >= 0, true);
  assert.equal(bench.cache_stats.hits >= 30, true);

  const cliPath = path.resolve("packages/cli/bin/kordb.mjs");
  const profilesOut = JSON.parse(execFileSync(process.execPath, [cliPath, "profiles"], { encoding: "utf8" }));
  assert.equal(profilesOut.some((p) => p.profile === "strict_prod"), true);

  const benchOut = JSON.parse(
    execFileSync(process.execPath, [cliPath, "benchmark", "--iterations", "20"], { encoding: "utf8" })
  );
  assert.equal(benchOut.iterations, 20);
});
