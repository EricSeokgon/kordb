import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, SecretVault } from "../packages/core/src/index.mjs";
import { runSecretCommand } from "../packages/cli/src/secret-cmd.mjs";

function makeTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-secret-cli-"));
}

test("kordb secret set/list/check/rm 전체 수명주기 및 평문 비노출 검증", async () => {
  const dir = makeTmp();
  const vaultPath = path.join(dir, "vault.json");
  const auditPath = path.join(dir, "audit.jsonl");
  const auditLogger = new AuditLogger(auditPath);

  // 1. --user 포함 저장
  const saved = await runSecretCommand(["set", "pg_service_ro", "--user", "pg_ro"], {
    vaultPath,
    masterKey: "master-1234",
    auditLogger,
    passwordReader: async () => "super-secret-pw!",
  });
  assert.equal(saved.status, "SAVED");
  assert.equal(saved.ref, "vault://pg_service_ro");
  assert.equal(saved.hasUser, true);

  // 파일 및 감사 로그에 평문 비밀번호가 절대 노출되지 않음
  assert.equal(fs.readFileSync(vaultPath, "utf8").includes("super-secret-pw!"), false);
  assert.equal(fs.readFileSync(auditPath, "utf8").includes("super-secret-pw!"), false);

  // 2. list는 메타데이터만 반환
  const listed = await runSecretCommand(["list"], { vaultPath, masterKey: "master-1234" });
  assert.equal(listed.secrets.length, 1);
  assert.equal(listed.secrets[0].name, "pg_service_ro");
  assert.equal(JSON.stringify(listed).includes("super-secret-pw!"), false);

  // 3. check: 올바른 마스터 키 OK, 틀린 마스터 키 DECRYPT_FAILED
  const okCheck = await runSecretCommand(["check", "pg_service_ro"], { vaultPath, masterKey: "master-1234" });
  assert.equal(okCheck.status, "OK");
  assert.equal(okCheck.valid, true);

  const badCheck = await runSecretCommand(["check", "pg_service_ro"], { vaultPath, masterKey: "wrong-key" });
  assert.equal(badCheck.status, "DECRYPT_FAILED");
  assert.equal(badCheck.valid, false);

  // 볼트 내부 복호화 JSON 구조 확인
  const vault = new SecretVault(vaultPath, "master-1234");
  assert.deepEqual(JSON.parse(vault.getSecret("pg_service_ro")), { user: "pg_ro", password: "super-secret-pw!" });

  // 4. rm 삭제 검증
  const removed = await runSecretCommand(["rm", "pg_service_ro"], { vaultPath, masterKey: "master-1234", auditLogger });
  assert.equal(removed.status, "DELETED");
  assert.equal(vault.hasSecret("pg_service_ro"), false);
  assert.equal(auditLogger.verify().valid, true);
});

test("kordb secret set: 셸 히스토리 보호를 위해 CLI 인자 평문 비밀번호 차단", async () => {
  const dir = makeTmp();
  await assert.rejects(
    () =>
      runSecretCommand(["set", "pg_service_ro", "plaintext_in_cli_arg"], {
        vaultPath: path.join(dir, "vault.json"),
        passwordReader: async () => "unused",
      }),
    /셸 히스토리 유출 방지/
  );
});
