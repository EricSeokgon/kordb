import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { syncReleaseDocs } from "../scripts/sync-release-docs.mjs";

test("배포 매니페스트: package.json · server.json · README · CHANGELOG 자동 동기화 검증", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  const srv = JSON.parse(fs.readFileSync(path.resolve("server.json"), "utf8"));
  const readme = fs.readFileSync(path.resolve("README.md"), "utf8");

  assert.equal(pkg.version, srv.version);
  assert.equal(srv.packages[0].identifier, pkg.name);
  assert.equal(srv.packages[0].version, pkg.version);
  assert.equal(srv.packages[0].transport.type, "stdio");
  assert.equal(fs.existsSync(path.resolve("README-EN.md")), true);

  // README에 현재 버전 상태 및 최신 릴리스 노트가 자동 반영되어 있는지 검증
  assert.match(readme, new RegExp(`v${pkg.version.replace(/\./g, "\\.")} 정식 릴리스`));
  assert.match(readme, new RegExp(`### v${pkg.version.replace(/\./g, "\\.")}`));

  const check = syncReleaseDocs({ checkOnly: true });
  assert.equal(check.synced, true, `동기화 누락 파일: ${check.outdated.join(", ")}`);
});
