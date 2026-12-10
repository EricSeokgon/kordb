import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { generateValidatedSqlWithOllama } from "../../federation/src/ollama-nl2sql.mjs";
import { runAuditCommand } from "../../cli/src/audit-cmd.mjs";
import { runPiiTestCommand } from "../../cli/src/pii-test-cmd.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_HTML_PATH = path.resolve(__dirname, "../../../apps/desktop/public/index.html");

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ""), "utf8");
  const bufB = Buffer.from(String(b || ""), "utf8");
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = "";
    req.on("data", (chunk) => {
      raw += chunk;
      if (raw.length > 1024 * 1024) {
        reject(new Error("요청 본문이 너무 큽니다."));
      }
    });
    req.on("end", () => {
      if (!raw.trim()) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error("유효하지 않은 JSON 본문입니다."));
      }
    });
    req.on("error", reject);
  });
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
  });
  res.end(body);
}

function readAuditEntries(auditLogger, limit = 50) {
  if (!auditLogger?.logPath || !fs.existsSync(auditLogger.logPath)) return [];
  const lines = fs.readFileSync(auditLogger.logPath, "utf8").trim().split("\n").filter(Boolean);
  return lines
    .slice(-limit)
    .reverse()
    .map((line) => JSON.parse(line));
}

function detokenizeRowsForLocalGui(engine, rows) {
  return rows.map((row) => {
    const out = {};
    for (const [k, v] of Object.entries(row)) {
      if (typeof v === "string" && /^(PERSON|EMAIL|TOKEN)_[0-9a-f]{6}$/.test(v)) {
        out[k] = engine.privacy.detokenize(v, "local_gui") ?? v;
      } else {
        out[k] = v;
      }
    }
    return out;
  });
}

/**
 * 127.0.0.1 전용 제로트러스트 로컬 워크벤치 HTTP + SSE 서버
 */
export function createUiServer({
  engine,
  auditLogger,
  htmlPath = DEFAULT_HTML_PATH,
  watchIntervalMs = 250,
  ollamaFetchFn = globalThis.fetch,
} = {}) {
  const sessionToken = crypto.randomBytes(24).toString("hex");
  const sseClients = new Set();

  function broadcastTickets(tickets = engine.listTickets()) {
    const payload = `event: tickets\ndata: ${JSON.stringify({ tickets })}\n\n`;
    for (const client of sseClients) {
      try {
        client.write(payload);
      } catch {
        sseClients.delete(client);
      }
    }
  }

  const stopWatching = engine.ticketStore
    ? engine.ticketStore.watch((tickets) => broadcastTickets(tickets), watchIntervalMs)
    : () => {};

  const server = http.createServer(async (req, res) => {
    const urlObj = new URL(req.url, "http://127.0.0.1");
    const pathname = urlObj.pathname;

    // 1. Serve workbench HTML with injected session token
    if (req.method === "GET" && (pathname === "/" || pathname === "/index.html")) {
      const html = fs.readFileSync(htmlPath, "utf8").replace(
        "</head>",
        `<script>window.__KORDB_TOKEN__ = ${JSON.stringify(sessionToken)};</script></head>`
      );
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Frame-Options": "DENY",
      });
      res.end(html);
      return;
    }

    // 2. Zero-Trust API Guard (Origin + X-Kordb-Token or SSE query token)
    if (pathname.startsWith("/api/")) {
      const origin = req.headers.origin;
      if (origin && !/^http:\/\/(127\.0\.0\.1|localhost)(:\d+)?$/.test(origin)) {
        return sendJson(res, 403, { error: "ORIGIN_BLOCKED", message: "로컬 호스트 외의 Origin 요청은 차단됩니다." });
      }
      const reqToken =
        pathname === "/api/events"
          ? req.headers["x-kordb-token"] || urlObj.searchParams.get("token")
          : req.headers["x-kordb-token"];
      if (!safeEqual(reqToken, sessionToken)) {
        return sendJson(res, 403, { error: "INVALID_SESSION_TOKEN", message: "유효한 kordb 로컬 세션 토큰이 필요합니다." });
      }
    }

    // 3. SSE 실시간 승인 브리지 (/api/events)
    if (req.method === "GET" && pathname === "/api/events") {
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
        "X-Content-Type-Options": "nosniff",
      });
      sseClients.add(res);
      res.write(`event: tickets\ndata: ${JSON.stringify({ tickets: engine.listTickets() })}\n\n`);
      req.on("close", () => sseClients.delete(res));
      return;
    }

    try {
      // GET /api/catalog
      if (req.method === "GET" && pathname === "/api/catalog") {
        const role = urlObj.searchParams.get("role") || engine.policy.default_role;
        const views = engine.listCatalog(role).map((v) => engine.describeView(v.view, role));
        const sources = Object.entries(engine.catalog.sources || {}).map(([id, s]) => ({
          id,
          type: s.type,
          host: s.host || s.path || "",
          readOnly: s.read_only !== false,
          credentialRef: s.credential_ref || "local-file",
        }));
        return sendJson(res, 200, { role, sources, views });
      }

      // POST /api/query
      if (req.method === "POST" && pathname === "/api/query") {
        const { sql, role, unmask = false } = await readJsonBody(req);
        const result = engine.query({ sql, role, actor: "local_gui" });
        const rows = unmask ? detokenizeRowsForLocalGui(engine, result.rows) : result.rows;
        return sendJson(res, 200, {
          ...result,
          unmasked_local_gui: Boolean(unmask),
          rows,
        });
      }

      // POST /api/explain (데이터 조회 없이 AST 방화벽·RBAC·비용 사전 검증)
      if (req.method === "POST" && pathname === "/api/explain") {
        const { sql, role } = await readJsonBody(req);
        const report = engine.explainCost({ sql, role });
        return sendJson(res, 200, report);
      }

      // POST /api/pii-test (한국형 PII 마스킹 및 간접 프롬프트 인젝션 실시간 시뮬레이터)
      if (req.method === "POST" && pathname === "/api/pii-test") {
        const { text } = await readJsonBody(req);
        const result = runPiiTestCommand([String(text || "")], { policy: engine.policy });
        return sendJson(res, 200, result);
      }

      // POST /api/nl2sql (로컬 Ollama 오프라인 NL2SQL + AST/RBAC/비용 사전 검증)
      if (req.method === "POST" && pathname === "/api/nl2sql") {
        const { question, role, model, ollamaUrl } = await readJsonBody(req);
        const generated = await generateValidatedSqlWithOllama({
          engine,
          question,
          role,
          model,
          ollamaUrl,
          fetchFn: ollamaFetchFn,
        });
        return sendJson(res, 200, {
          model: generated.model,
          sql: generated.sql,
          boundedSql: generated.boundedSql,
          cost_guard: {
            score: generated.costGuard.score,
            risk_level: generated.costGuard.riskLevel,
            warnings: generated.costGuard.warnings,
          },
        });
      }

      // GET /api/tickets
      if (req.method === "GET" && pathname === "/api/tickets") {
        return sendJson(res, 200, { tickets: engine.listTickets() });
      }

      // POST /api/tickets/propose
      if (req.method === "POST" && pathname === "/api/tickets/propose") {
        const { sql, role = "dev_writer" } = await readJsonBody(req);
        const ticket = engine.proposeWrite({ sql, role, actor: "local_gui" });
        broadcastTickets();
        return sendJson(res, 200, { ticket });
      }

      // POST /api/tickets/:id/approve
      const approveMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/approve$/);
      if (req.method === "POST" && approveMatch) {
        const ticket = engine.approveWrite(approveMatch[1], "local_gui_admin");
        broadcastTickets();
        return sendJson(res, 200, { ticket });
      }

      // POST /api/tickets/:id/reject
      const rejectMatch = pathname.match(/^\/api\/tickets\/([^/]+)\/reject$/);
      if (req.method === "POST" && rejectMatch) {
        const ticket = engine.rejectWrite(rejectMatch[1], "local_gui_admin", "USER_REJECTED");
        broadcastTickets();
        return sendJson(res, 200, { ticket });
      }

      // GET /api/audit
      if (req.method === "GET" && pathname === "/api/audit") {
        return sendJson(res, 200, {
          verification: auditLogger ? auditLogger.verify() : { valid: true, totalEntries: 0 },
          entries: readAuditEntries(auditLogger),
        });
      }

      // GET /api/audit/stats (감사 로그 통계 대시보드)
      if (req.method === "GET" && pathname === "/api/audit/stats") {
        const stats = auditLogger
          ? runAuditCommand(["stats"], { auditLogger })
          : { integrity: { valid: true, totalEntries: 0 }, totalEntries: 0, byStatus: {}, byAction: {}, byActor: {}, blockReasons: {}, totalMaskedColumns: 0 };
        return sendJson(res, 200, stats);
      }

      // GET /api/audit/search (상태·액터·역할별 감사 로그 필터 검색)
      if (req.method === "GET" && pathname === "/api/audit/search") {
        const searchArgs = ["search"];
        for (const [param, flag] of [
          ["status", "--status"],
          ["actor", "--actor"],
          ["role", "--role"],
          ["action", "--action"],
          ["limit", "--limit"],
        ]) {
          const val = urlObj.searchParams.get(param);
          if (val) searchArgs.push(flag, val);
        }
        const result = auditLogger
          ? runAuditCommand(searchArgs, { auditLogger })
          : { matched: 0, filters: {}, entries: [] };
        return sendJson(res, 200, { ...result, entries: [...result.entries].reverse() });
      }

      // POST /api/audit/verify
      if (req.method === "POST" && pathname === "/api/audit/verify") {
        return sendJson(res, 200, auditLogger ? auditLogger.verify() : { valid: true, totalEntries: 0 });
      }

      sendJson(res, 404, { error: "NOT_FOUND", message: `알 수 없는 경로: ${pathname}` });
    } catch (err) {
      const status = err.name === "SecurityViolationError" ? 403 : 400;
      sendJson(res, status, { error: err.code || "BAD_REQUEST", message: err.message });
    }
  });

  server.on("close", () => {
    stopWatching();
    for (const client of sseClients) {
      try {
        client.end();
      } catch {}
    }
    sseClients.clear();
  });

  return { server, sessionToken, broadcastTickets };
}

export function startUiServer({
  engine,
  auditLogger,
  port = 4310,
  htmlPath = DEFAULT_HTML_PATH,
  watchIntervalMs = 250,
  ollamaFetchFn = globalThis.fetch,
} = {}) {
  const { server, sessionToken, broadcastTickets } = createUiServer({
    engine,
    auditLogger,
    htmlPath,
    watchIntervalMs,
    ollamaFetchFn,
  });
  return new Promise((resolve, reject) => {
    server.on("error", reject);
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      resolve({
        server,
        sessionToken,
        broadcastTickets,
        port: addr.port,
        url: `http://127.0.0.1:${addr.port}`,
      });
    });
  });
}
