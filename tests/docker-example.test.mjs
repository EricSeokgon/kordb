import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";

import { loadKorDbConfigs } from "../packages/core/src/index.mjs";
import { buildMountStatements } from "../packages/federation/src/index.mjs";

test("Docker 실전 크로스 DB 예제 카탈로그 보안·마운트 구문 검증", async () => {
  const { catalog } = await loadKorDbConfigs({
    catalogPath: path.resolve("examples/federated-docker/kordb.catalog.yaml"),
    policyPath: path.resolve("kordb.policy.yaml"),
  });

  assert.equal(catalog.sources.pg_service.port, 5433);
  assert.equal(catalog.sources.mysql_legacy.port, 3307);

  const pgSql = buildMountStatements("pg_service", catalog.sources.pg_service, { user: "pg_ro", password: "pw" });
  const mySql = buildMountStatements("mysql_legacy", catalog.sources.mysql_legacy, { user: "my_ro", password: "pw" });
  const csvSql = buildMountStatements("targets_2026", catalog.sources.targets_2026);

  assert.equal(pgSql.some((s) => s.includes("port=5433") && s.includes("TYPE POSTGRES, READ_ONLY")), true);
  assert.equal(mySql.some((s) => s.includes("port=3307") && s.includes("TYPE MYSQL, READ_ONLY")), true);
  assert.equal(csvSql[0].includes("read_csv_auto("), true);
});
