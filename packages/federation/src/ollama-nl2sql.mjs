import { analyzeAndValidateSql, assertRbacPermissions, evaluateQueryCost } from "../../security/src/index.mjs";

const DEFAULT_OLLAMA_URL = "http://127.0.0.1:11434";
const DEFAULT_MODEL = "qwen2.5-coder:7b";

/**
 * 에어갭/오프라인 모드에서 외부 LLM 엔드포인트 유출을 원천 차단하는 URL 검증기
 */
export function assertLoopbackEndpoint(baseUrl, offline = true) {
  let parsed;
  try {
    parsed = new URL(baseUrl);
  } catch {
    throw new Error(`[SECURITY] 유효하지 않은 Ollama 엔드포인트 URL입니다: ${baseUrl}`);
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1";
  if (offline && !isLoopback) {
    throw new Error(
      `[SECURITY] 오프라인(KORDB_OFFLINE=1) 모드에서는 로컬 루프백(127.0.0.1/localhost) Ollama 외의 외부 엔드포인트(${host})를 호출할 수 없습니다.`
    );
  }
  return parsed.toString().replace(/\/$/, "");
}

/**
 * RBAC 허용 뷰와 비금지 컬럼만 추출하여 안전한 스키마 프롬프트 구성
 */
export function buildSafeSchemaPrompt(engine, roleName) {
  const views = engine.listCatalog(roleName);
  const lines = [];
  for (const v of views) {
    const desc = engine.describeView(v.view, roleName);
    const cols = Object.entries(desc.columns)
      .map(([c, meta]) => `  - ${c} (${meta.type || "TEXT"}): ${meta.comment || ""}${meta.pii ? ` [PII:${meta.pii}]` : ""}`)
      .join("\n");
    lines.push(`VIEW ${desc.view} -- ${desc.description}\n${cols}`);
  }
  return lines.join("\n\n");
}

export function extractSqlFromLlmOutput(text) {
  const raw = String(text || "").trim();
  const fenced = raw.match(/```(?:sql)?\s*([\s\S]*?)```/i);
  const candidate = fenced ? fenced[1].trim() : raw;
  return candidate.replace(/;+\s*$/, "").trim();
}

/**
 * 로컬 Ollama 기반 제로트러스트 NL2SQL 생성 및 AST/RBAC/비용 사전 검증기
 */
export async function generateValidatedSqlWithOllama({
  engine,
  question,
  role,
  ollamaUrl = process.env.KORDB_OLLAMA_URL || DEFAULT_OLLAMA_URL,
  model = process.env.KORDB_OLLAMA_MODEL || DEFAULT_MODEL,
  offline = process.env.KORDB_OFFLINE !== "0",
  fetchFn = globalThis.fetch,
} = {}) {
  if (!question || !String(question).trim()) {
    throw new Error("자연어 질문이 비어 있습니다.");
  }

  const endpoint = assertLoopbackEndpoint(ollamaUrl, offline);
  const rolePolicy = engine._getRolePolicy(role);
  const schemaPrompt = buildSafeSchemaPrompt(engine, rolePolicy.name);

  const prompt = [
    "당신은 한국어/영어 자연어를 안전한 읽기 전용 SQL(SELECT)로 변환하는 kordb 로컬 엔진입니다.",
    "규칙: 반드시 아래 허용된 가상 뷰와 컬럼만 사용하고, SQL 문장 하나만 반환하세요. DDL/DML/다중문장은 절대 금지합니다.",
    "",
    "[허용 스키마]",
    schemaPrompt,
    "",
    `[사용자 질문] ${question}`,
    "",
    "SQL:",
  ].join("\n");

  const res = await fetchFn(`${endpoint}/api/generate`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      model,
      prompt,
      stream: false,
      options: { temperature: 0 },
    }),
  });

  if (!res.ok) {
    throw new Error(`로컬 Ollama 호출 실패 (HTTP ${res.status}). Ollama가 실행 중인지 확인하세요 (${endpoint}).`);
  }

  const data = await res.json();
  const sql = extractSqlFromLlmOutput(data.response || "");

  // LLM이 생성한 SQL도 실행 전 AST 방화벽 · RBAC · 비용 가드레일 3중 검증 강제
  const analysis = analyzeAndValidateSql(sql, rolePolicy);
  assertRbacPermissions(analysis, rolePolicy);
  const costGuard = evaluateQueryCost(analysis, rolePolicy.cost_guard);

  return {
    model,
    endpoint,
    question,
    sql,
    boundedSql: analysis.boundedSql,
    costGuard,
    schemaSent: schemaPrompt,
  };
}
