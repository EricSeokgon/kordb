import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { loadKorDbConfigs } from "../packages/core/src/index.mjs";
import { runInitCommand } from "../packages/cli/src/init-cmd.mjs";

function makeTmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-init-"));
}

test("kordb init: 새 폴더에 YAML 설정·.gitignore 생성 및 보안 로더 검증 통과", async () => {
  const dir = makeTmp();
  const report = runInitCommand([], { cwd: dir });
  assert.equal(report.preset, "strict");
  assert.equal(fs.existsSync(path.join(dir, "kordb.catalog.yaml")), true);
  assert.equal(fs.existsSync(path.join(dir, "kordb.policy.yaml")), true);
  assert.equal(fs.existsSync(path.join(dir, ".gitignore")), true);

  // 생성된 파일이 실제 제로트러스트 로더에서 오류 없이 파싱되는지 검증
  const { catalog, policy } = await loadKorDbConfigs({
    catalogPath: path.join(dir, "kordb.catalog.yaml"),
    policyPath: path.join(dir, "kordb.policy.yaml"),
  });
  assert.equal(catalog.engine.offline_mode, true);
  assert.equal(policy.roles.ai_analyst.max_rows, 200);

  const gi = fs.readFileSync(path.join(dir, ".gitignore"), "utf8");
  assert.equal(gi.includes(".kordb/"), true);
  assert.equal(gi.includes("*.kordb.bak"), true);
});

test("kordb init: 멱등성(기존 파일 보호 · .gitignore 중복 추가 방지) 및 --force 덮어쓰기", () => {
  const dir = makeTmp();
  fs.writeFileSync(path.join(dir, ".gitignore"), "node_modules/\n", "utf8");

  runInitCommand([], { cwd: dir });
  const second = runInitCommand([], { cwd: dir });
  assert.equal(second.results[0].status, "SKIPPED_EXISTS");
  assert.equal(second.results[1].status, "SKIPPED_EXISTS");
  assert.equal(second.results[2].status, "UNCHANGED");

  // 기존 node_modules/ 보존 확인
  const gi = fs.readFileSync(path.join(dir, ".gitignore"), "utf8");
  assert.equal(gi.includes("node_modules/"), true);

  // --force --preset dev로 덮어쓰기 검증
  const forced = runInitCommand(["--force", "--preset", "dev"], { cwd: dir });
  assert.equal(forced.preset, "dev");
  assert.equal(forced.results[0].status, "WRITTEN");
  assert.equal(fs.readFileSync(path.join(dir, "kordb.catalog.yaml"), "utf8").includes("local_app"), true);
});
