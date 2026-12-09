import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

test("Tauri v2 데스크톱 앱 스캐폴딩: 버전 일치·127.0.0.1 제로트러스트 CSP·최소 권한·사이드카 정리 검증", () => {
  const rootPkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  const desktopPkg = JSON.parse(fs.readFileSync(path.resolve("apps/desktop/package.json"), "utf8"));
  const tauriConf = JSON.parse(fs.readFileSync(path.resolve("apps/desktop/src-tauri/tauri.conf.json"), "utf8"));
  const capability = JSON.parse(
    fs.readFileSync(path.resolve("apps/desktop/src-tauri/capabilities/default.json"), "utf8")
  );
  const cargoToml = fs.readFileSync(path.resolve("apps/desktop/src-tauri/Cargo.toml"), "utf8");
  const mainRs = fs.readFileSync(path.resolve("apps/desktop/src-tauri/src/main.rs"), "utf8");

  // 1. 버전 동기화
  assert.equal(desktopPkg.version, rootPkg.version);
  assert.equal(tauriConf.version, rootPkg.version);
  assert.equal(cargoToml.includes(`version = "${rootPkg.version}"`), true);

  // 2. 제로트러스트 보안 정책 (127.0.0.1 전용 + frame-ancestors none + 최소 권한)
  assert.equal(tauriConf.build.devUrl.startsWith("http://127.0.0.1:"), true);
  assert.equal(tauriConf.app.security.csp.includes("frame-ancestors 'none'"), true);
  assert.deepEqual(capability.permissions, ["core:default"]);

  // 3. 사이드카 오프라인 모드 및 앱 종료 시 자식 프로세스 정리 검증
  assert.equal(mainRs.includes('"KORDB_OFFLINE"'), true);
  assert.equal(mainRs.includes("RunEvent::Exit"), true);
  assert.equal(mainRs.includes("child.kill()"), true);
});
