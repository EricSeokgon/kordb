#!/usr/bin/env node
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  AuditLogger,
  TicketStore,
  SecurityAlerter,
  DEFAULT_CATALOG,
  DEFAULT_POLICY,
  resolveRuntimeConfigs,
} from "../../core/src/index.mjs";
import { KorDbEngine, generateValidatedSqlWithOllama } from "../../federation/src/index.mjs";
import { startStdioMcpServer } from "../../mcp/src/server.mjs";
import { runMcpSetup } from "../../mcp/src/setup.mjs";
import { startUiServer } from "../../ui-server/src/server.mjs";
import { runSecretCommand } from "../src/secret-cmd.mjs";
import { runInitCommand } from "../src/init-cmd.mjs";
import { runDoctorCommand } from "../src/doctor-cmd.mjs";
import { runExportCommand } from "../src/export-cmd.mjs";
import { runComplianceCommand } from "../src/compliance-cmd.mjs";
import { runPolicyCheckCommand } from "../src/policy-check-cmd.mjs";
import { startInteractiveShell } from "../src/shell-cmd.mjs";
import { runAuditCommand } from "../src/audit-cmd.mjs";
import { runPiiTestCommand } from "../src/pii-test-cmd.mjs";
import { runBenchmarkCommand } from "../src/benchmark-cmd.mjs";
import { applyPolicyProfile, listPolicyProfiles } from "../../security/src/index.mjs";

const __filename = fileURLToPath(import.meta.url);
const baseDir = process.env.KORDB_CWD ? path.resolve(process.env.KORDB_CWD) : process.cwd();
const [cmd, ...args] = process.argv.slice(2);

function parseSetupFlags(argv) {
  const opts = { dryRun: false, remove: false, includeProject: false, clients: null, offline: true, role: "ai_analyst" };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--dry-run") opts.dryRun = true;
    else if (a === "--remove" || a === "--uninstall") opts.remove = true;
    else if (a === "--project") opts.includeProject = true;
    else if (a === "--online") opts.offline = false;
    else if (a === "--clients" && argv[i + 1]) opts.clients = argv[++i].split(",").map((s) => s.trim()).filter(Boolean);
    else if (a === "--role" && argv[i + 1]) opts.role = argv[++i];
  }
  return opts;
}

function getFlagValue(argv, flag, fallback = undefined) {
  const idx = argv.indexOf(flag);
  return idx !== -1 && argv[idx + 1] ? argv[idx + 1] : fallback;
}

try {
  if (cmd === "--version" || cmd === "-v") {
    console.log("2.0.0");
  } else if (cmd === "init") {
    console.log(JSON.stringify(runInitCommand(args), null, 2));
  } else {
    const { catalog, policy: basePolicy } = await resolveRuntimeConfigs({
      baseDir,
      defaultCatalog: DEFAULT_CATALOG,
      defaultPolicy: DEFAULT_POLICY,
    });
    const profileName = getFlagValue(args, "--profile", process.env.KORDB_PROFILE || null);
    const policy = profileName ? applyPolicyProfile(basePolicy, profileName) : basePolicy;
    const auditLogger = new AuditLogger(path.join(baseDir, ".kordb", "audit.jsonl"));
    const ticketStore = new TicketStore(path.join(baseDir, ".kordb", "tickets.json"));
    const alerter = new SecurityAlerter();
    const engine = new KorDbEngine({ catalog, policy, auditLogger, ticketStore, alerter });

    if (cmd === "profiles") {
      console.log(JSON.stringify(listPolicyProfiles(), null, 2));
    } else if (cmd === "benchmark") {
      console.log(JSON.stringify(runBenchmarkCommand(engine, args), null, 2));
    } else if (cmd === "doctor") {
      const checkOllama = args.includes("--ollama");
      const report = await runDoctorCommand({ baseDir, auditLogger, checkOllama });
      console.log(JSON.stringify(report, null, 2));
    } else if (cmd === "policy-check") {
      const report = runPolicyCheckCommand(engine, args);
      console.log(JSON.stringify(report, null, 2));
      if (!report.allPassed) process.exitCode = 1;
    } else if (cmd === "pii-test") {
      console.log(JSON.stringify(runPiiTestCommand(args, { policy }), null, 2));
    } else if (cmd === "export") {
      const report = runExportCommand(engine, args);
      console.log(JSON.stringify(report, null, 2));
    } else if (cmd === "compliance") {
      const report = runComplianceCommand(args, {
        auditLogger,
        ticketStore,
        policy,
        catalog,
      });
      console.log(report.status === "WRITTEN" ? JSON.stringify(report, null, 2) : report.markdown);
    } else if (cmd === "explain") {
      const roleIdx = args.indexOf("--role");
      const role = roleIdx !== -1 && args[roleIdx + 1] ? args[roleIdx + 1] : policy.default_role;
      const sql = args.filter((a, idx) => a !== "--role" && !(roleIdx !== -1 && idx === roleIdx + 1)).join(" ").trim();
      if (!sql) throw new Error('사용법: kordb explain "<SQL>" [--role <role>]');
      const report = engine.explainCost({ sql, role });
      console.log(JSON.stringify(report, null, 2));
      if (!report.allowed) process.exitCode = 1;
    } else if (cmd === "describe") {
      const role = getFlagValue(args, "--role", policy.default_role);
      const viewName = args.find((a, idx) => !a.startsWith("--") && args[idx - 1] !== "--role");
      if (!viewName) {
        throw new Error("사용법: kordb describe <view_name> [--role <role>]");
      }
      console.log(JSON.stringify(engine.describeView(viewName, role), null, 2));
    } else if (cmd === "shell") {
      const role = getFlagValue(args, "--role", policy.default_role);
      startInteractiveShell({ engine, auditLogger, initialRole: role });
    } else if (cmd === "ui") {
      const port = Number(getFlagValue(args, "--port", "4310"));
      const { url } = await startUiServer({ engine, auditLogger, port });
      console.log(`kordb 로컬 제로트러스트 워크벤치 실행 중: ${url}`);
      console.log("보안 바인딩: 127.0.0.1 전용 · 256-bit 세션 CSRF 토큰 + MCP 실시간 SSE 승인 브리지 + 로컬 Ollama NL2SQL 활성");
    } else if (cmd === "ask") {
      const execute = args.includes("--execute");
      const modelIdx = args.indexOf("--model");
      const model = modelIdx !== -1 && args[modelIdx + 1] ? args[modelIdx + 1] : undefined;
      const questionParts = args.filter((a, idx) => a !== "--execute" && a !== "--model" && idx !== modelIdx + 1);
      const question = questionParts.join(" ").trim();
      const generated = await generateValidatedSqlWithOllama({ engine, question, model });
      const out = {
        model: generated.model,
        sql: generated.sql,
        boundedSql: generated.boundedSql,
        cost_guard: generated.costGuard,
      };
      if (execute) {
        out.result = engine.query({ sql: generated.sql, actor: "ollama_local_cli" });
      }
      console.log(JSON.stringify(out, null, 2));
    } else if (cmd === "mcp") {
      startStdioMcpServer(engine);
    } else if (cmd === "secret") {
      console.log(JSON.stringify(await runSecretCommand(args, { auditLogger }), null, 2));
    } else if (cmd === "setup") {
      const opts = parseSetupFlags(args);
      const report = runMcpSetup({ cliBinPath: __filename, ...opts });
      if (report.detectedCount === 0) {
        console.log("탐지된 AI 클라이언트가 없습니다. `--project` 옵션으로 `.mcp.json`을 생성하거나 `--clients cursor,claude-desktop`을 지정하세요.");
      } else {
        console.log(JSON.stringify(report, null, 2));
      }
    } else if (cmd === "catalog") {
      const role = getFlagValue(args, "--role", policy.default_role);
      console.log(JSON.stringify(engine.listCatalog(role), null, 2));
    } else if (cmd === "query") {
      console.log(JSON.stringify(engine.query({ sql: args.join(" "), actor: "cli_user" }), null, 2));
    } else if (cmd === "audit") {
      console.log(JSON.stringify(runAuditCommand(args, { auditLogger }), null, 2));
    } else if (cmd === "demo") {
      console.log("=== [1] 가상 카탈로그 목록 (ai_analyst) ===");
      console.log(engine.listCatalog("ai_analyst"));
      console.log("\n=== [2] 멀티 DB 가상 뷰 통합 조회 + PII 가명처리/마스킹 + 인젝션 탐지 ===");
      console.log(JSON.stringify(engine.query({
        sql: "SELECT customer_name, phone, email, amount, memo, target_amount FROM sales.customer_orders_v",
        role: "ai_analyst",
        actor: "demo_agent",
      }), null, 2));
      console.log("\n=== [3] 감사 로그 해시 체인 무결성 검증 ===");
      console.log(auditLogger.verify());
    } else {
      console.log("Usage: kordb <shell|describe <view>|explain <SQL>|pii-test <text>|audit <verify|tail|search|stats>|doctor|policy-check|compliance [--out report.md]|export <SQL> --format csv|json --out <file>|ui|ask \"<질문>\"|init|secret|setup|demo|catalog|query <SQL>|mcp|--version>");
    }
  }
} catch (err) {
  console.error(err.message);
  process.exitCode = 1;
}
