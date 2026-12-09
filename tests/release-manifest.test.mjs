import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";

test("배포 매니페스트: package.json · server.json 버전 및 MCP Registry 스키마 일치 검증", () => {
  const pkg = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
  const srv = JSON.parse(fs.readFileSync(path.resolve("server.json"), "utf8"));

  assert.equal(pkg.version, srv.version);
  assert.equal(srv.packages[0].identifier, pkg.name);
  assert.equal(srv.packages[0].version, pkg.version);
  assert.equal(srv.packages[0].transport.type, "stdio");
  assert.equal(fs.existsSync(path.resolve("README-EN.md")), true);
});
