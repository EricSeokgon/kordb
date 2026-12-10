import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { runDockerFederationVerification } from "../examples/federated-docker/verify-live.mjs";

test("Docker 크로스 DB 실전 검증기 (dry-run): 3중 소스 마운트 구문·RBAC 차단·감사 무결성 검증", async () => {
  const report = await runDockerFederationVerification({ dryRun: true });
  assert.equal(report.mode, "dry-run");
  assert.deepEqual(report.sourcesMounted.sort(), ["mysql_legacy", "pg_service", "targets_2026"]);
  assert.equal(report.mountStatementsCount >= 3, true);
  assert.equal(report.explainAllowed, true);
  assert.equal(report.rrnBlocked, true);
  assert.equal(report.auditIntegrity, true);
});

test("GitHub Actions Docker E2E 워크플로우(.github/workflows/docker-e2e.yml) 존재 및 라이브 스크립트 연결 검증", () => {
  const wfPath = path.resolve(".github/workflows/docker-e2e.yml");
  assert.equal(fs.existsSync(wfPath), true);
  const yml = fs.readFileSync(wfPath, "utf8");
  assert.match(yml, /docker compose up -d/);
  assert.match(yml, /verify-live\.mjs --live/);
  assert.match(yml, /docker compose down -v/);
});
