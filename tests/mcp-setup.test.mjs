import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { getClientTargets, runMcpSetup } from "../packages/mcp/src/setup.mjs";

function makeTempHome() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-setup-"));
}

test("OS별 Claude Desktop · Claude Code · Cursor 설정 경로 해석", () => {
  const winTargets = getClientTargets({
    platform: "win32",
    homeDir: "C:\\Users\\eric",
    appData: "C:\\Users\\eric\\AppData\\Roaming",
  });
  assert.equal(winTargets[0].configPath.includes("Claude"), true);
  assert.equal(winTargets[0].configPath.endsWith("claude_desktop_config.json"), true);

  const macTargets = getClientTargets({ platform: "darwin", homeDir: "/Users/eric" });
  assert.equal(macTargets[0].configPath, "/Users/eric/Library/Application Support/Claude/claude_desktop_config.json");
  assert.equal(macTargets[2].configPath, "/Users/eric/.cursor/mcp.json");
});

test("kordb setup: 기존 MCP 서버 보존 + 백업 생성 + 원클릭 등록 및 제거", () => {
  const home = makeTempHome();
  const appData = path.join(home, "AppData", "Roaming");
  const cursorDir = path.join(home, ".cursor");
  const claudeDir = path.join(home, ".claude");
  const claudeDesktopDir = path.join(appData, "Claude");
  fs.mkdirSync(cursorDir, { recursive: true });
  fs.mkdirSync(claudeDir, { recursive: true });
  fs.mkdirSync(claudeDesktopDir, { recursive: true });

  // 기존 Cursor 설정에 kordoc 서버가 이미 등록된 상태 시뮬레이션
  const cursorCfgPath = path.join(cursorDir, "mcp.json");
  fs.writeFileSync(
    cursorCfgPath,
    JSON.stringify({ mcpServers: { kordoc: { command: "npx", args: ["-y", "kordoc", "mcp"] } } }, null, 2),
    "utf8"
  );

  // 1. Dry-run은 파일을 수정하지 않음
  const dry = runMcpSetup({
    cliBinPath: "packages/cli/bin/kordb.mjs",
    platform: "win32",
    homeDir: home,
    appData,
    dryRun: true,
  });
  assert.equal(dry.detectedCount, 3);
  assert.equal(dry.results.every((r) => r.status === "DRY_RUN_REGISTER"), true);
  assert.equal(JSON.parse(fs.readFileSync(cursorCfgPath, "utf8")).mcpServers.kordb, undefined);

  // 2. 실제 등록 실행
  const applied = runMcpSetup({
    cliBinPath: "packages/cli/bin/kordb.mjs",
    platform: "win32",
    homeDir: home,
    appData,
  });
  assert.equal(applied.results.every((r) => r.status === "REGISTERED"), true);

  // 기존 kordoc 서버 보존 + kordb 추가 + 백업 생성 검증
  const updatedCursor = JSON.parse(fs.readFileSync(cursorCfgPath, "utf8"));
  assert.ok(updatedCursor.mcpServers.kordoc, "기존 MCP 서버(kordoc)가 보존되어야 함");
  assert.equal(updatedCursor.mcpServers.kordb.env.KORDB_OFFLINE, "1");
  assert.equal(updatedCursor.mcpServers.kordb.env.KORDB_ROLE, "ai_analyst");
  assert.equal(fs.existsSync(`${cursorCfgPath}.kordb.bak`), true);

  // 3. --remove로 kordb만 깔끔하게 제거
  const removed = runMcpSetup({
    cliBinPath: "packages/cli/bin/kordb.mjs",
    platform: "win32",
    homeDir: home,
    appData,
    remove: true,
  });
  assert.equal(removed.results.every((r) => r.status === "REMOVED"), true);
  const afterRemove = JSON.parse(fs.readFileSync(cursorCfgPath, "utf8"));
  assert.equal(afterRemove.mcpServers.kordb, undefined);
  assert.ok(afterRemove.mcpServers.kordoc, "제거 후에도 기존 서버는 남아있어야 함");
});

test("kordb setup --project: 프로젝트 루트 .mcp.json 생성 검증", () => {
  const home = makeTempHome();
  const projectDir = makeTempHome();
  const res = runMcpSetup({
    cliBinPath: "packages/cli/bin/kordb.mjs",
    homeDir: home,
    cwd: projectDir,
    clients: ["project-mcp"],
    includeProject: true,
  });
  assert.equal(res.results.length, 1);
  assert.equal(res.results[0].status, "REGISTERED");
  assert.equal(fs.existsSync(path.join(projectDir, ".mcp.json")), true);
});
