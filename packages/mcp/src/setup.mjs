import fs from "node:fs";
import os from "node:os";
import path from "node:path";

/**
 * OS별 AI 에이전트(Claude Desktop, Claude Code, Cursor) MCP 설정 파일 경로 해석
 */
export function getClientTargets({
  platform = process.platform,
  homeDir = os.homedir(),
  appData = process.env.APPDATA || (platform === "win32" ? path.win32.join(homeDir, "AppData", "Roaming") : path.posix.join(homeDir, "AppData", "Roaming")),
  cwd = process.cwd(),
  includeProject = false,
} = {}) {
  const p = platform === "win32" ? path.win32 : path.posix;
  const claudeDesktopPath =
    platform === "win32"
      ? p.join(appData, "Claude", "claude_desktop_config.json")
      : platform === "darwin"
      ? p.join(homeDir, "Library", "Application Support", "Claude", "claude_desktop_config.json")
      : p.join(homeDir, ".config", "Claude", "claude_desktop_config.json");

  const targets = [
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      configPath: claudeDesktopPath,
      detectDir: p.dirname(claudeDesktopPath),
    },
    {
      id: "claude-code",
      name: "Claude Code",
      configPath: p.join(homeDir, ".claude.json"),
      detectDir: homeDir,
      requireExistingFileOrDir: p.join(homeDir, ".claude"),
    },
    {
      id: "cursor",
      name: "Cursor",
      configPath: p.join(homeDir, ".cursor", "mcp.json"),
      detectDir: p.join(homeDir, ".cursor"),
    },
  ];

  if (includeProject) {
    targets.push({
      id: "project-mcp",
      name: "Project (.mcp.json)",
      configPath: p.join(cwd, ".mcp.json"),
      detectDir: cwd,
      alwaysInclude: true,
    });
  }

  return targets;
}

export function buildKordbMcpEntry({
  cliBinPath,
  offline = true,
  role = "ai_analyst",
  cwd = process.cwd(),
} = {}) {
  return {
    command: "node",
    args: [path.resolve(cliBinPath), "mcp"],
    env: {
      KORDB_OFFLINE: offline ? "1" : "0",
      KORDB_ROLE: role,
      KORDB_CWD: path.resolve(cwd),
    },
  };
}

function isTargetDetected(target) {
  if (target.alwaysInclude) return true;
  if (fs.existsSync(target.configPath)) return true;
  if (target.requireExistingFileOrDir && fs.existsSync(target.requireExistingFileOrDir)) return true;
  if (target.id !== "claude-code" && fs.existsSync(target.detectDir)) return true;
  return false;
}

function readJsonSafe(filePath) {
  if (!fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, "utf8").trim();
  if (!raw) return {};
  return JSON.parse(raw);
}

/**
 * 탐지된 클라이언트에 kordb MCP 서버를 안전하게 등록(또는 제거)합니다.
 * 기존 설정은 덮어쓰지 않고 보존하며, 수정 전 `.kordb.bak` 백업을 생성합니다.
 */
export function runMcpSetup({
  cliBinPath,
  platform = process.platform,
  homeDir = os.homedir(),
  appData = process.env.APPDATA,
  cwd = process.cwd(),
  clients = null,
  includeProject = false,
  dryRun = false,
  remove = false,
  offline = true,
  role = "ai_analyst",
} = {}) {
  const allTargets = getClientTargets({ platform, homeDir, appData, cwd, includeProject });
  const selected = clients && clients.length > 0
    ? allTargets.filter((t) => clients.includes(t.id))
    : allTargets.filter((t) => isTargetDetected(t));

  const entry = buildKordbMcpEntry({ cliBinPath, offline, role, cwd });
  const results = [];

  for (const target of selected) {
    const existed = fs.existsSync(target.configPath);
    const config = readJsonSafe(target.configPath);
    if (!config.mcpServers || typeof config.mcpServers !== "object") {
      config.mcpServers = {};
    }

    if (remove) {
      if (!config.mcpServers.kordb) {
        results.push({ id: target.id, name: target.name, path: target.configPath, status: "SKIPPED_NOT_REGISTERED" });
        continue;
      }
      delete config.mcpServers.kordb;
    } else {
      config.mcpServers.kordb = entry;
    }

    if (dryRun) {
      results.push({
        id: target.id,
        name: target.name,
        path: target.configPath,
        status: remove ? "DRY_RUN_REMOVE" : "DRY_RUN_REGISTER",
        preview: config.mcpServers.kordb || null,
      });
      continue;
    }

    fs.mkdirSync(path.dirname(target.configPath), { recursive: true });
    let backupPath = null;
    if (existed) {
      backupPath = `${target.configPath}.kordb.bak`;
      fs.copyFileSync(target.configPath, backupPath);
    }
    fs.writeFileSync(target.configPath, JSON.stringify(config, null, 2) + "\n", "utf8");

    results.push({
      id: target.id,
      name: target.name,
      path: target.configPath,
      backupPath,
      status: remove ? "REMOVED" : "REGISTERED",
    });
  }

  return {
    detectedCount: selected.length,
    dryRun,
    remove,
    entry,
    results,
  };
}
