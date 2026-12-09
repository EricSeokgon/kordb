import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { SecretVault, validateCatalogSecurity } from "../packages/core/src/index.mjs";
import {
  buildMountStatements,
  buildSshArgs,
  DuckDbFederationAdapter,
  SshTunnelManager,
} from "../packages/federation/src/index.mjs";

test("SSH 터널링: 127.0.0.1 루프백 바인딩·BatchMode·StrictHostKeyChecking 인자 생성 및 호스트 인젝션 차단", () => {
  const args = buildSshArgs(
    {
      bastion_host: "bastion.corp.internal",
      bastion_port: 2222,
      user: "dbops",
      private_key_path: "~/.ssh/id_ed25519",
    },
    15432,
    "10.0.10.25",
    1521
  );

  assert.equal(args.includes("127.0.0.1:15432:10.0.10.25:1521"), true);
  assert.equal(args.includes("BatchMode=yes"), true);
  assert.equal(args.includes("ExitOnForwardFailure=yes"), true);
  assert.equal(args.includes("StrictHostKeyChecking=accept-new"), true);
  assert.equal(args.includes("dbops@bastion.corp.internal"), true);

  // 호스트명 셸 메타문자 인젝션 차단
  assert.throws(() =>
    buildSshArgs({ bastion_host: "evil.host; rm -rf /", user: "ops" }, 15432, "10.0.0.1", 5432)
  );
  // StrictHostKeyChecking=no 차단
  assert.throws(() =>
    buildSshArgs(
      { bastion_host: "bastion.corp.internal", user: "ops", strict_host_key_checking: "no" },
      15432,
      "10.0.0.1",
      5432
    )
  );
});

test("제로트러스트 카탈로그 검증: ssh_tunnel 내 평문 password·passphrase·private_key 차단", () => {
  assert.throws(
    () =>
      validateCatalogSecurity({
        sources: {
          erp_oracle: {
            type: "oracle",
            host: "10.0.10.25",
            credential_ref: "vault://kordb/oracle_ro",
            ssh_tunnel: { bastion_host: "bastion.corp.kr", user: "ops", password: "plain-password" },
          },
        },
      }),
    /ssh_tunnel에 평문/
  );
});

test("엔터프라이즈 DB 커넥터: Oracle · MSSQL · Tibero 읽기 전용 마운트 SQL 생성 검증", () => {
  const oracleStmts = buildMountStatements(
    "erp_oracle",
    { type: "oracle", host: "10.0.10.25", port: 1521, service_name: "ORCLPDB1", read_only: true },
    { user: "readonly_usr", password: "pw!" }
  );
  assert.equal(oracleStmts.some((s) => s.includes("DBQ=10.0.10.25:1521/ORCLPDB1") && s.includes("READ_ONLY")), true);

  const mssqlStmts = buildMountStatements(
    "crm_mssql",
    { type: "mssql", host: "10.0.20.11", database: "CRM_PROD", read_only: true },
    { user: "crm_ro", password: "pw!" }
  );
  assert.equal(mssqlStmts.some((s) => s.includes("TYPE MSSQL, READ_ONLY") && s.includes("Encrypt=yes")), true);

  const tiberoStmts = buildMountStatements(
    "gov_tibero",
    { type: "tibero", host: "10.0.30.9", sid: "TIBERO_MAIN", read_only: true },
    { user: "gov_ro", password: "pw!" }
  );
  assert.equal(
    tiberoStmts.some((s) => s.includes("Tibero ODBC Driver") && s.includes("PORT=8629") && s.includes("READ_ONLY")),
    true
  );
});

test("DuckDbFederationAdapter + SshTunnelManager: Bastion 터널 자동 오픈 → 127.0.0.1 리다이렉트 → 종료 시 터널 정리", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-ssh-"));
  const vault = new SecretVault(path.join(tmpDir, "vault.json"), "test-master-key");
  vault.setSecret("tibero_ro", JSON.stringify({ user: "gov_ro", password: "vault-secret-pw" }));

  let killed = false;
  const spawnedCalls = [];
  const tunnelManager = new SshTunnelManager({
    findPortFn: async () => 18629,
    spawnFn: (bin, args) => {
      spawnedCalls.push({ bin, args });
      return { kill: () => { killed = true; } };
    },
  });

  const executedSql = [];
  const mockConn = {
    run: async (sql) => executedSql.push(sql),
    runAndReadAll: async (sql) => {
      executedSql.push(sql);
      return [{ ok: 1 }];
    },
  };

  const adapter = new DuckDbFederationAdapter({
    catalog: {
      sources: {
        gov_tibero: {
          type: "tibero",
          host: "10.99.0.5",
          port: 8629,
          sid: "GOVDB",
          read_only: true,
          credential_ref: "vault://kordb/tibero_ro",
          ssh_tunnel: {
            bastion_host: "bastion.gov.internal",
            user: "kordb_tunnel",
            private_key_path: "~/.ssh/kordb_ed25519",
          },
        },
      },
      virtual_views: {},
    },
    vault,
    connection: mockConn,
    tunnelManager,
  });

  await adapter.init();

  assert.equal(spawnedCalls.length, 1);
  assert.equal(spawnedCalls[0].bin, "ssh");
  assert.equal(spawnedCalls[0].args.includes("127.0.0.1:18629:10.99.0.5:8629"), true);
  // 실제 DB 마운트는 원격 IP 대신 로컬 터널(127.0.0.1:18629)로 연결되어야 함
  assert.equal(
    executedSql.some((s) => s.includes("SERVER=127.0.0.1;PORT=18629") && s.includes("READ_ONLY")),
    true
  );

  await adapter.close();
  assert.equal(killed, true);
});
