import readline from "node:readline";

const TOOLS = [
  {
    name: "kordb_list_catalog",
    description: "접근 가능한 멀티 DB 가상 뷰 목록과 한글 설명을 조회합니다.",
    inputSchema: { type: "object", properties: { role: { type: "string" } } },
  },
  {
    name: "kordb_describe_view",
    description: "특정 가상 뷰의 컬럼, 타입, 코멘트, PII 태그를 조회합니다(금지 컬럼 자동 제외).",
    inputSchema: {
      type: "object",
      required: ["view"],
      properties: { view: { type: "string" }, role: { type: "string" } },
    },
  },
  {
    name: "kordb_explain_cost",
    description: "실제 데이터를 조회하지 않고 SQL의 AST 방화벽·RBAC·비용 가드레일 통과 여부를 사전 시뮬레이션(Dry-run)합니다.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: { sql: { type: "string" }, role: { type: "string" } },
    },
  },
  {
    name: "kordb_query",
    description: "DuckDB 가상화 엔진으로 통합 SELECT 쿼리를 실행합니다(AST 방화벽·PII 가명처리·속도 제한 자동 적용).",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: { sql: { type: "string" }, role: { type: "string" } },
    },
  },
  {
    name: "kordb_propose_write",
    description: "쓰기 쿼리를 즉시 실행하지 않고 Dry-run 시뮬레이션과 사람 승인용 Diff 티켓을 생성하여 kordb ui로 실시간 전송합니다.",
    inputSchema: {
      type: "object",
      required: ["sql"],
      properties: { sql: { type: "string" }, role: { type: "string" } },
    },
  },
  {
    name: "kordb_ticket_status",
    description: "kordb_propose_write로 생성한 승인 티켓의 현재 상태(PENDING_APPROVAL / APPROVED_AND_COMMITTED / REJECTED)를 조회합니다.",
    inputSchema: {
      type: "object",
      required: ["ticketId"],
      properties: { ticketId: { type: "string" } },
    },
  },
];

/**
 * 제로 의존성 JSON-RPC 2.0 MCP 요청 핸들러 (Tools + Resources 지원)
 */
export function handleMcpRequest(engine, message) {
  const { id, method, params } = message;

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {}, resources: {} },
        serverInfo: { name: "kordb-mcp", version: "1.5.0" },
      },
    };
  }

  if (method === "tools/list") {
    return { jsonrpc: "2.0", id, result: { tools: TOOLS } };
  }

  if (method === "resources/list") {
    const views = engine.listCatalog(params?.role);
    const resources = views.map((v) => ({
      uri: `kordb://catalog/${v.view}`,
      name: v.view,
      description: v.description,
      mimeType: "application/json",
    }));
    return { jsonrpc: "2.0", id, result: { resources } };
  }

  if (method === "resources/read") {
    const uri = params?.uri || "";
    const prefix = "kordb://catalog/";
    if (!uri.startsWith(prefix)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `지원하지 않는 리소스 URI입니다: ${uri}` },
      };
    }
    try {
      const viewName = uri.slice(prefix.length);
      const schema = engine.describeView(viewName, params?.role);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          contents: [
            {
              uri,
              mimeType: "application/json",
              text: JSON.stringify(schema, null, 2),
            },
          ],
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: err.message },
      };
    }
  }

  if (method === "tools/call") {
    const { name, arguments: args = {} } = params || {};
    try {
      let data;
      if (name === "kordb_list_catalog") data = engine.listCatalog(args.role);
      else if (name === "kordb_describe_view") data = engine.describeView(args.view, args.role);
      else if (name === "kordb_explain_cost") data = engine.explainCost({ sql: args.sql, role: args.role });
      else if (name === "kordb_query") data = engine.query({ sql: args.sql, role: args.role });
      else if (name === "kordb_propose_write") data = engine.proposeWrite({ sql: args.sql, role: args.role });
      else if (name === "kordb_ticket_status") {
        const ticket = engine.getTicket(args.ticketId);
        if (!ticket) throw new Error(`승인 티켓을 찾을 수 없습니다: ${args.ticketId}`);
        data = ticket;
      } else throw new Error(`알 수 없는 도구입니다: ${name}`);

      return {
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }] },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: `[SECURITY/ERROR] ${err.message}` }],
        },
      };
    }
  }

  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

export function startStdioMcpServer(engine) {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on("line", (line) => {
    if (!line.trim()) return;
    try {
      const req = JSON.parse(line);
      if (req.id === undefined) return; // notification
      const res = handleMcpRequest(engine, req);
      process.stdout.write(JSON.stringify(res) + "\n");
    } catch (err) {
      process.stdout.write(
        JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } }) + "\n"
      );
    }
  });
}
