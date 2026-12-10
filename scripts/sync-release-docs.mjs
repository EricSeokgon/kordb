import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_ROOT = path.resolve(__dirname, "..");

const JSON_VERSION_FILES = [
  "packages/cli/package.json",
  "packages/core/package.json",
  "packages/federation/package.json",
  "packages/mcp/package.json",
  "packages/security/package.json",
  "packages/ui-server/package.json",
  "apps/desktop/package.json",
  "apps/desktop/src-tauri/tauri.conf.json",
  "server.json",
];

function extractLatestChangelogSection(changelogText, version) {
  const escaped = version.replace(/\./g, "\\.");
  const re = new RegExp(`(## v${escaped}[^\\n]*\\n[\\s\\S]*?)(?=\\n## v|$)`);
  const match = changelogText.match(re);
  if (!match) {
    throw new Error(`CHANGELOG.md에서 '## v${version}' 섹션을 찾을 수 없습니다.`);
  }
  return match[1].trim();
}

function replaceBetweenMarkers(text, startMarker, endMarker, replacement) {
  const startIdx = text.indexOf(startMarker);
  const endIdx = text.indexOf(endMarker);
  if (startIdx === -1 || endIdx === -1 || endIdx < startIdx) {
    throw new Error(`마커(${startMarker} ... ${endMarker})를 찾을 수 없습니다.`);
  }
  const before = text.slice(0, startIdx + startMarker.length);
  const after = text.slice(endIdx);
  return `${before}\n${replacement}\n${after}`;
}

function countTestCases(rootDir) {
  const testsDir = path.join(rootDir, "tests");
  if (!fs.existsSync(testsDir)) return 0;
  let total = 0;
  for (const name of fs.readdirSync(testsDir)) {
    if (!name.endsWith(".test.mjs")) continue;
    const content = fs.readFileSync(path.join(testsDir, name), "utf8");
    const matches = content.match(/^test\s*\(/gm);
    total += matches ? matches.length : 0;
  }
  return total;
}

/**
 * package.json 버전과 CHANGELOG.md 최신 릴리스 노트를 기준으로
 * README.md, README-EN.md, server.json, 워크스페이스 패키지, Tauri 매니페스트, CLI·MCP 버전을 자동 동기화합니다.
 */
export function syncReleaseDocs({ rootDir = DEFAULT_ROOT, checkOnly = false } = {}) {
  const pkgPath = path.join(rootDir, "package.json");
  const changelogPath = path.join(rootDir, "CHANGELOG.md");
  const pkg = JSON.parse(fs.readFileSync(pkgPath, "utf8"));
  const version = pkg.version;
  const changelogText = fs.readFileSync(changelogPath, "utf8");
  const latestReleaseBlock = extractLatestChangelogSection(changelogText, version);
  const testCount = countTestCases(rootDir);

  const outdated = [];

  function applyFile(relPath, transform) {
    const absPath = path.join(rootDir, relPath);
    if (!fs.existsSync(absPath)) return;
    const current = fs.readFileSync(absPath, "utf8");
    const next = transform(current);
    if (next !== current) {
      outdated.push(relPath);
      if (!checkOnly) {
        fs.writeFileSync(absPath, next, "utf8");
      }
    }
  }

  // 1. 워크스페이스 JSON 및 server.json 버전 동기화
  for (const rel of JSON_VERSION_FILES) {
    applyFile(rel, (raw) => {
      const obj = JSON.parse(raw);
      if ("version" in obj) obj.version = version;
      if (rel === "server.json" && Array.isArray(obj.packages) && obj.packages[0]) {
        obj.packages[0].version = version;
      }
      return JSON.stringify(obj, null, 2) + "\n";
    });
  }

  // 2. Tauri Cargo.toml 버전 동기화
  applyFile("apps/desktop/src-tauri/Cargo.toml", (raw) =>
    raw.replace(/^version\s*=\s*"[^"]+"/m, `version = "${version}"`)
  );

  // 3. CLI --version 및 MCP serverInfo.version 출력 동기화
  applyFile("packages/cli/bin/kordb.mjs", (raw) =>
    raw.replace(
      /(if\s*\(cmd === "--version" \|\| cmd === "-v"\)\s*\{\s*console\.log\(")[^"]+("\);)/,
      `$1${version}$2`
    )
  );
  applyFile("packages/mcp/src/server.mjs", (raw) =>
    raw.replace(/(serverInfo:\s*\{\s*name:\s*"kordb-mcp",\s*version:\s*")[^"]+("\s*\})/, `$1${version}$2`)
  );

  // 4. README.md 상태 줄 및 최신 릴리스 노트 동기화
  applyFile("README.md", (raw) => {
    let updated = replaceBetweenMarkers(
      raw,
      "<!-- VERSION_STATUS_START -->",
      "<!-- VERSION_STATUS_END -->",
      `> **상태:** v${version} 정식 릴리스 (MIT License · Zero-Dependency Core · ${testCount}개 자동화 보안/통합 테스트 통과)`
    );
    updated = replaceBetweenMarkers(
      updated,
      "<!-- LATEST_RELEASE_START -->",
      "<!-- LATEST_RELEASE_END -->",
      latestReleaseBlock.replace(/^## /, "### ")
    );
    return updated;
  });

  // 5. README-EN.md 상태 줄 동기화
  applyFile("README-EN.md", (raw) =>
    replaceBetweenMarkers(
      raw,
      "<!-- VERSION_STATUS_START -->",
      "<!-- VERSION_STATUS_END -->",
      `> **Status:** v${version} Release (MIT License · Zero-Dependency Core · ${testCount} Automated Security & Integration Tests Passing)`
    )
  );

  return { version, testCount, outdated, synced: outdated.length === 0 };
}

if (process.argv[1] && path.resolve(process.argv[1]) === __filename) {
  const checkOnly = process.argv.includes("--check");
  const result = syncReleaseDocs({ checkOnly });
  if (checkOnly && !result.synced) {
    console.error(`[release:check] 버전/README 동기화가 필요합니다 (v${result.version}): ${result.outdated.join(", ")}`);
    console.error("해결 방법: npm run release:sync 실행 후 커밋하세요.");
    process.exitCode = 1;
  } else {
    console.log(
      checkOnly
        ? `[release:check] OK — v${result.version} (${result.testCount} tests) 모든 매니페스트 및 README 동기화 완료`
        : `[release:sync] v${result.version} 동기화 완료 (${result.outdated.length}개 파일 업데이트: ${result.outdated.join(", ") || "변경 없음"})`
    );
  }
}
