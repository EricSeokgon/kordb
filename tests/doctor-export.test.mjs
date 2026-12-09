import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { runDoctorCommand } from "../packages/cli/src/doctor-cmd.mjs";
import { neutralizeCsvCell, runExportCommand } from "../packages/cli/src/export-cmd.mjs";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-doc-exp-"));
}

test("kordb doctor: 로컬 런타임·카탈로그·감사 로그 해시 체인 일괄 진단", async () => {
  const dir = makeTempDir();
  const auditLogger = new AuditLogger(path.join(dir, "audit.jsonl"));
  const report = await runDoctorCommand({
    baseDir: dir,
    auditLogger,
    checkOllama: true,
    fetchFn: async () => ({ ok: true, status: 200 }),
  });

  assert.equal(report.healthy, true);
  assert.equal(report.checks.some((c) => c.name === "node_runtime" && c.ok), true);
  assert.equal(report.checks.some((c) => c.name === "audit_hash_chain" && c.ok), true);
  assert.equal(report.checks.some((c) => c.name === "local_ollama" && c.ok), true);
});

test("kordb export: PII 마스킹 적용된 CSV/JSON 내보내기 및 CSV 수식 인젝션 무력화", () => {
  const dir = makeTempDir();
  const auditLogger = new AuditLogger(path.join(dir, "audit.jsonl"));
  const engine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger,
  });

  // 1. CSV 수식 인젝션 방어 단위 검증
  assert.equal(neutralizeCsvCell("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
  assert.equal(neutralizeCsvCell("=SUM(A1,A2)"), `"'=SUM(A1,A2)"`);
  assert.equal(neutralizeCsvCell("+1+1"), "'+1+1");
  assert.equal(neutralizeCsvCell("@SUM(A1:A5)"), "'@SUM(A1:A5)");
  assert.equal(neutralizeCsvCell("정상텍스트"), "정상텍스트");

  // 2. 안전한 CSV 파일 내보내기 (PII 마스킹 + 감사 로그 기록 검증)
  const outCsv = path.join(dir, "safe_orders.csv");
  const res = runExportCommand(engine, [
    "SELECT customer_name, phone, amount FROM sales.customer_orders_v",
    "--format",
    "csv",
    "--out",
    outCsv,
  ]);
  assert.equal(res.status, "EXPORTED");
  assert.equal(res.rowCount, 3);
  assert.equal(res.formulaInjectionProtected, true);

  const csvBody = fs.readFileSync(outCsv, "utf8");
  assert.equal(csvBody.includes("김민수"), false, "원본 실명이 CSV에 노출되면 안 됨");
  assert.equal(csvBody.includes("010-****-9034"), true, "마스킹된 전화번호가 출력되어야 함");
  assert.equal(auditLogger.verify().valid, true);
});
