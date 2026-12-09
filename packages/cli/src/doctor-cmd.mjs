import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { loadKorDbConfigs } from "../../core/src/index.mjs";

async function checkOptionalModule(name) {
  try {
    await import(name);
    return { installed: true };
  } catch {
    return { installed: false };
  }
}

function checkBinary(cmd, args = ["-V"]) {
  try {
    const res = spawnSync(cmd, args, { encoding: "utf8", timeout: 2000, windowsHide: true });
    if (res.error) return { available: false };
    const out = (res.stdout || res.stderr || "").trim().split("\n")[0];
    return { available: res.status === 0 || Boolean(out), version: out || "ok" };
  } catch {
    return { available: false };
  }
}

/**
 * kordb doctor: 로컬 환경·제로트러스트 설정·감사 로그·선택 드라이버·SSH/Ollama 상태 일괄 진단
 */
export async function runDoctorCommand({
  baseDir = process.cwd(),
  auditLogger = null,
  checkOllama = false,
  ollamaUrl = process.env.KORDB_OLLAMA_URL || "http://127.0.0.1:11434",
  fetchFn = globalThis.fetch,
} = {}) {
  const checks = [];

  // 1. Node.js 버전
  const nodeMajor = Number(process.versions.node.split(".")[0]);
  checks.push({
    name: "node_runtime",
    ok: nodeMajor >= 18,
    detail: `Node.js v${process.versions.node} (권장: >=18.0.0)`,
  });

  // 2. 카탈로그 & 정책 파일 제로트러스트 검증
  const catalogPath = path.join(baseDir, "kordb.catalog.yaml");
  const policyPath = path.join(baseDir, "kordb.policy.yaml");
  if (fs.existsSync(catalogPath) && fs.existsSync(policyPath)) {
    try {
      const { catalog, policy } = await loadKorDbConfigs({ catalogPath, policyPath });
      checks.push({
        name: "zero_trust_configs",
        ok: true,
        detail: `소스 ${Object.keys(catalog.sources || {}).length}개 · 역할 ${Object.keys(policy.roles || {}).length}개 검증 통과`,
      });
    } catch (err) {
      checks.push({ name: "zero_trust_configs", ok: false, detail: err.message });
    }
  } else {
    checks.push({
      name: "zero_trust_configs",
      ok: true,
      detail: "사용자 YAML 미생성 상태 (내장 기본 정책으로 동작 중 — `kordb init`으로 생성 가능)",
    });
  }

  // 3. 감사 로그 해시 체인 무결성
  if (auditLogger) {
    const v = auditLogger.verify();
    checks.push({
      name: "audit_hash_chain",
      ok: v.valid,
      detail: v.valid ? `무결성 정상 (총 ${v.totalEntries}건)` : `변조 감지됨 (#${v.brokenAt})`,
    });
  }

  // 4. 선택 드라이버 상태 (@duckdb/node-api, yaml, node-sql-parser)
  const [duckdb, yamlPkg, sqlParser] = await Promise.all([
    checkOptionalModule("@duckdb/node-api"),
    checkOptionalModule("yaml"),
    checkOptionalModule("node-sql-parser"),
  ]);
  checks.push({
    name: "optional_drivers",
    ok: true,
    detail: {
      duckdb: duckdb.installed ? "installed" : "not_installed (in-memory fallback)",
      yaml: yamlPkg.installed ? "installed" : "built-in parser",
      nodeSqlParser: sqlParser.installed ? "installed" : "built-in AST firewall",
    },
  });

  // 5. OpenSSH 바이너리 (SSH 터널링용)
  const ssh = checkBinary("ssh", ["-V"]);
  checks.push({
    name: "ssh_client",
    ok: ssh.available,
    detail: ssh.available ? ssh.version : "ssh 바이너리를 찾을 수 없음 (SSH 터널링 사용 시 OpenSSH 설치 필요)",
  });

  // 6. 로컬 Ollama 도달 가능 여부 (옵션)
  if (checkOllama) {
    try {
      const res = await fetchFn(`${ollamaUrl.replace(/\/$/, "")}/api/tags`);
      checks.push({
        name: "local_ollama",
        ok: res.ok,
        detail: res.ok ? `연결 정상 (${ollamaUrl})` : `HTTP ${res.status}`,
      });
    } catch {
      checks.push({
        name: "local_ollama",
        ok: false,
        detail: `미실행 또는 연결 불가 (${ollamaUrl})`,
      });
    }
  }

  const healthy = checks.every((c) => c.name === "ssh_client" || c.name === "local_ollama" || c.ok);
  return {
    version: "1.1.0",
    offlineMode: process.env.KORDB_OFFLINE !== "0",
    healthy,
    checks,
  };
}
