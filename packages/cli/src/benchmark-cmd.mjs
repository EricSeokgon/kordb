import { performance } from "node:perf_hooks";
import { analyzeAndValidateSql, PrivacyFilter } from "../../security/src/index.mjs";

/**
 * 제로트러스트 보안 계층(SQL AST 방화벽 · 한국형 PII 10종 마스킹 · 캐시) 로컬 성능 벤치마크
 */
export function runBenchmarkCommand(engine, args = []) {
  const iterIdx = args.indexOf("--iterations");
  const iterations = Math.max(10, Math.min(2000, Number(iterIdx !== -1 ? args[iterIdx + 1] : 200) || 200));

  const rolePolicy = engine._getRolePolicy(engine.policy.default_role);
  const sampleSql = "SELECT customer_name, phone, email, amount, memo FROM sales.customer_orders_v";

  // 1. AST Firewall benchmark
  const t0 = performance.now();
  for (let i = 0; i < iterations; i++) {
    analyzeAndValidateSql(sampleSql, rolePolicy);
  }
  const astMs = performance.now() - t0;

  // 2. Korean PII masking benchmark
  const privacy = new PrivacyFilter(engine.policy.privacy);
  const sampleRows = [
    {
      customer_name: "김민수",
      phone: "010-4821-9034",
      email: "minsu.kim@corp.kr",
      memo: "주민번호 900101-1234567 사업자 123-45-67890",
    },
  ];
  const colMeta = engine.catalog.virtual_views["sales.customer_orders_v"]?.columns || {};
  const t1 = performance.now();
  for (let i = 0; i < iterations; i++) {
    privacy.sanitizeRows(sampleRows, colMeta);
  }
  const piiMs = performance.now() - t1;

  // 3. End-to-end Engine query (with SafeQueryCache)
  engine.queryCache?.invalidateAll();
  const tColdStart = performance.now();
  engine.query({ sql: sampleSql, actor: "benchmark_runner" });
  const coldMs = performance.now() - tColdStart;

  const tWarmStart = performance.now();
  for (let i = 0; i < iterations; i++) {
    engine.query({ sql: sampleSql, actor: `bench_${i % 20}` });
  }
  const warmMs = performance.now() - tWarmStart;

  return {
    iterations,
    ast_firewall_avg_ms: Number((astMs / iterations).toFixed(4)),
    pii_masking_avg_ms: Number((piiMs / iterations).toFixed(4)),
    cold_query_ms: Number(coldMs.toFixed(4)),
    cached_query_avg_ms: Number((warmMs / iterations).toFixed(4)),
    cache_stats: engine.queryCache?.stats() || null,
  };
}
