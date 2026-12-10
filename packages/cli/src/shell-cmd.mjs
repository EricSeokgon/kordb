import readline from "node:readline";

/**
 * 로컬 제로트러스트 대화형 SQL REPL 단일 명령 처리기
 */
export function executeShellLine(rawLine, state) {
  const line = String(rawLine || "").trim();
  if (!line) return { action: "NOOP" };

  if (line === ".exit" || line === ".quit") {
    return { action: "EXIT", output: "kordb 로컬 셸을 종료합니다." };
  }

  if (line === ".help") {
    return {
      action: "OUTPUT",
      output: [
        "kordb 제로트러스트 SQL 셸 명령어:",
        "  .catalog              현재 역할에서 조회 가능한 가상 뷰 목록",
        "  .describe <view>      가상 뷰 스키마 확인 (deny_columns 자동 제외)",
        "  .role [role_name]     현재 역할 확인 또는 전환 (예: .role dev_writer)",
        "  .tickets              Human-in-the-Loop 쓰기 승인 티켓 목록",
        "  .audit                감사 로그 해시 체인 무결성 검증",
        "  .exit / .quit         셸 종료",
        "  <SQL>                 PII 마스킹 + AST 방화벽이 적용된 SQL 실행",
      ].join("\n"),
    };
  }

  if (line === ".catalog") {
    const views = state.engine.listCatalog(state.role);
    return { action: "OUTPUT", data: views, output: JSON.stringify(views, null, 2) };
  }

  if (line.startsWith(".describe")) {
    const viewName = line.slice(".describe".length).trim();
    if (!viewName) {
      return { action: "ERROR", output: "사용법: .describe <view_name> (예: .describe sales.customer_orders_v)" };
    }
    try {
      const schema = state.engine.describeView(viewName, state.role);
      return { action: "OUTPUT", data: schema, output: JSON.stringify(schema, null, 2) };
    } catch (err) {
      return { action: "ERROR", output: `[ERROR] ${err.message}` };
    }
  }

  if (line === ".role" || line.startsWith(".role ")) {
    const nextRole = line.slice(".role".length).trim();
    if (!nextRole) {
      return { action: "OUTPUT", data: { role: state.role }, output: `현재 역할: ${state.role}` };
    }
    try {
      state.engine.listCatalog(nextRole);
      state.role = nextRole;
      return { action: "OUTPUT", data: { role: state.role }, output: `역할이 '${state.role}'(으)로 전환되었습니다.` };
    } catch (err) {
      return { action: "ERROR", output: `[ERROR] ${err.message}` };
    }
  }

  if (line === ".tickets") {
    const tickets = state.engine.listTickets();
    return { action: "OUTPUT", data: tickets, output: JSON.stringify(tickets, null, 2) };
  }

  if (line === ".audit") {
    const verify = state.auditLogger ? state.auditLogger.verify() : { valid: true, entries: 0 };
    return { action: "OUTPUT", data: verify, output: JSON.stringify(verify, null, 2) };
  }

  try {
    const result = state.engine.query({
      sql: line,
      role: state.role,
      actor: state.actor || "cli_shell",
    });
    return {
      action: "QUERY_OK",
      data: result,
      output: JSON.stringify(
        {
          role: state.role,
          row_count: result.row_count,
          rows: result.rows,
          masked_columns: result.masked_columns,
          cost_guard: result.cost_guard,
          injection_warnings: result.injection_warnings,
        },
        null,
        2
      ),
    };
  } catch (err) {
    return {
      action: "BLOCKED",
      errorCode: err.code || "QUERY_ERROR",
      output: `[BLOCKED${err.code ? `:${err.code}` : ""}] ${err.message}`,
    };
  }
}

export function startInteractiveShell({
  engine,
  auditLogger,
  initialRole = "ai_analyst",
  input = process.stdin,
  output = process.stdout,
} = {}) {
  const state = { engine, auditLogger, role: initialRole, actor: "cli_shell" };
  const rl = readline.createInterface({
    input,
    output,
    prompt: `kordb[${state.role}]> `,
  });

  output.write("kordb 로컬 제로트러스트 SQL 셸 (도움말: .help, 종료: .exit)\n");
  rl.prompt();

  rl.on("line", (line) => {
    const res = executeShellLine(line, state);
    if (res.output) output.write(`${res.output}\n`);
    if (res.action === "EXIT") {
      rl.close();
      return;
    }
    rl.setPrompt(`kordb[${state.role}]> `);
    rl.prompt();
  });

  return rl;
}
