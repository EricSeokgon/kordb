import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { AuditLogger, DEFAULT_CATALOG, DEFAULT_POLICY } from "../packages/core/src/index.mjs";
import { KorDbEngine } from "../packages/federation/src/index.mjs";
import { startUiServer } from "../packages/ui-server/src/server.mjs";

test("kordb ui 로컬 서버: 세션 토큰 CSRF 방어 · 실시간 쿼리 · PII 복원 · Diff 승인 · 감사 로그 E2E", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "kordb-ui-"));
  const auditLogger = new AuditLogger(path.join(dir, "audit.jsonl"));
  const engine = new KorDbEngine({ catalog: DEFAULT_CATALOG, policy: DEFAULT_POLICY, auditLogger });

  const { server, url, sessionToken } = await startUiServer({ engine, auditLogger, port: 0 });
  try {
    // 1. HTML 페이지에 세션 토큰 주입 확인
    const homeRes = await fetch(url);
    assert.equal(homeRes.status, 200);
    const html = await homeRes.text();
    assert.equal(html.includes(sessionToken), true);

    // 2. 토큰 없는 API 호출 차단 (403)
    const noTokenRes = await fetch(`${url}/api/catalog`);
    assert.equal(noTokenRes.status, 403);

    const headers = { "Content-Type": "application/json", "X-Kordb-Token": sessionToken };

    // 3. 유효 토큰으로 카탈로그 조회
    const catRes = await fetch(`${url}/api/catalog?role=ai_analyst`, { headers });
    assert.equal(catRes.status, 200);
    const catData = await catRes.json();
    assert.equal(catData.views.length, 1);

    // 4. SQL 인젝션 차단 (403)
    const injRes = await fetch(`${url}/api/query`, {
      method: "POST",
      headers,
      body: JSON.stringify({ sql: "SELECT * FROM sales.customer_orders_v; DROP TABLE users;", role: "ai_analyst" }),
    });
    assert.equal(injRes.status, 403);
    assert.equal((await injRes.json()).error, "MULTI_STATEMENT_BLOCKED");

    // 5. 정상 조회: 가명처리 vs 로컬 GUI 원본 복원
    const maskedRes = await fetch(`${url}/api/query`, {
      method: "POST",
      headers,
      body: JSON.stringify({ sql: "SELECT customer_name FROM sales.customer_orders_v", role: "ai_analyst", unmask: false }),
    });
    const maskedData = await maskedRes.json();
    assert.match(maskedData.rows[0].customer_name, /^PERSON_[0-9a-f]{6}$/);

    const unmaskedRes = await fetch(`${url}/api/query`, {
      method: "POST",
      headers,
      body: JSON.stringify({ sql: "SELECT customer_name FROM sales.customer_orders_v", role: "ai_analyst", unmask: true }),
    });
    const unmaskedData = await unmaskedRes.json();
    assert.equal(unmaskedData.rows[0].customer_name, "김민수");

    // 6. 쓰기 제안 -> 승인 -> 감사 로그 해시 체인 검증
    const propRes = await fetch(`${url}/api/tickets/propose`, {
      method: "POST",
      headers,
      body: JSON.stringify({ sql: "UPDATE sales.customer_orders_v SET amount = 520000 WHERE order_id = 'ORD-001'", role: "dev_writer" }),
    });
    const { ticket } = await propRes.json();
    assert.equal(ticket.status, "PENDING_APPROVAL");

    const appRes = await fetch(`${url}/api/tickets/${ticket.ticketId}/approve`, { method: "POST", headers });
    assert.equal((await appRes.json()).ticket.status, "APPROVED_AND_COMMITTED");

    const verRes = await fetch(`${url}/api/audit/verify`, { method: "POST", headers });
    assert.equal((await verRes.json()).valid, true);
  } finally {
    server.close();
  }
});
