import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";

import { AuditLogger, TicketStore, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { handleMcpRequest } from "../packages/mcp/src/server.mjs";
import { startUiServer } from "../packages/ui-server/src/server.mjs";

function makeTempDir() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "kordb-bridge-"));
}

test("MCP ↔ kordb ui 실시간 승인 브리지 (TicketStore + SSE + kordb_ticket_status)", async () => {
  const dir = makeTempDir();
  const ticketsPath = path.join(dir, "tickets.json");
  const auditPath = path.join(dir, "audit.jsonl");

  const uiEngine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(auditPath),
    ticketStore: new TicketStore(ticketsPath),
  });
  const mcpEngine = new KorDbEngine({
    catalog: DEFAULT_CATALOG,
    policy: DEFAULT_POLICY,
    auditLogger: new AuditLogger(auditPath),
    ticketStore: new TicketStore(ticketsPath),
  });

  const { server, url, sessionToken } = await startUiServer({
    engine: uiEngine,
    auditLogger: uiEngine.auditLogger,
    port: 0,
    watchIntervalMs: 50,
  });

  try {
    // 1. 토큰 없이 SSE 연결 시 403 차단
    const unauth = await fetch(`${url}/api/events`);
    assert.equal(unauth.status, 403);

    // 2. 유효 토큰으로 SSE 스트림 연결 후 MCP 측에서 쓰기 제안 발생 시 실시간 수신 검증
    let sseTicketId = null;
    const sseReceived = new Promise((resolve, reject) => {
      const timeout = setTimeout(() => {
        req.destroy();
        reject(new Error("SSE 실시간 티켓 푸시 타임아웃"));
      }, 4000);

      const req = http.get(`${url}/api/events?token=${encodeURIComponent(sessionToken)}`, (res) => {
        assert.equal(res.statusCode, 200);
        let buffer = "";
        res.on("data", (chunk) => {
          buffer += chunk.toString("utf8");
          if (sseTicketId && buffer.includes(sseTicketId)) {
            clearTimeout(timeout);
            req.destroy();
            resolve(buffer);
          }
        });
      });
      req.on("error", (err) => {
        if (!sseTicketId) {
          clearTimeout(timeout);
          reject(err);
        }
      });
    });

    await new Promise((r) => setTimeout(r, 80));
    const proposeRes = handleMcpRequest(mcpEngine, {
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: {
        name: "kordb_propose_write",
        arguments: {
          sql: "UPDATE sales.customer_orders_v SET amount = 600000 WHERE order_id = 'ORD-001'",
          role: "dev_writer",
        },
      },
    });
    const proposedTicket = JSON.parse(proposeRes.result.content[0].text);
    sseTicketId = proposedTicket.ticketId;
    assert.equal(proposedTicket.status, "PENDING_APPROVAL");

    const ssePayload = await sseReceived;
    assert.equal(ssePayload.includes("event: tickets"), true);
    assert.equal(ssePayload.includes(sseTicketId), true);

    // 3. 사람이 kordb ui에서 승인
    const approveRes = await fetch(`${url}/api/tickets/${sseTicketId}/approve`, {
      method: "POST",
      headers: { "X-Kordb-Token": sessionToken },
    });
    assert.equal(approveRes.status, 200);

    // 4. MCP 에이전트가 kordb_ticket_status로 승인 완료 상태 확인
    const statusRes = handleMcpRequest(mcpEngine, {
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: {
        name: "kordb_ticket_status",
        arguments: { ticketId: sseTicketId },
      },
    });
    const finalTicket = JSON.parse(statusRes.result.content[0].text);
    assert.equal(finalTicket.status, "APPROVED_AND_COMMITTED");
    assert.equal(finalTicket.approvedBy, "local_gui_admin");
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
