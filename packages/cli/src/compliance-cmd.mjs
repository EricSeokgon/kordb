import fs from "node:fs";
import path from "node:path";

/**
 * kordb compliance [--out compliance-report.md]
 * .kordb/audit.jsonl 해시 체인과 티켓 승인 이력을 집계하여
 * ISMS-P / 개인정보보호법 내부 감사 제출용 Markdown 컴플라이언스 리포트를 생성합니다.
 */
export function buildComplianceReport({ auditLogger, ticketStore = null, policy = null, catalog = null } = {}) {
  const verification = auditLogger ? auditLogger.verify() : { valid: true, totalEntries: 0, brokenAt: null };
  let entries = [];
  if (auditLogger?.logPath && fs.existsSync(auditLogger.logPath)) {
    const lines = fs.readFileSync(auditLogger.logPath, "utf8").trim().split("\n").filter(Boolean);
    entries = lines.map((l) => JSON.parse(l));
  }

  const totalQueries = entries.filter((e) => e.action === "QUERY").length;
  const blockedCount = entries.filter((e) => e.status === "BLOCKED").length;
  const allowedCount = entries.filter((e) => e.status === "ALLOWED").length;
  const approvedWrites = entries.filter((e) => e.action === "APPROVE_WRITE").length;
  const rejectedWrites = entries.filter((e) => e.action === "REJECT_WRITE").length;
  const maskedColCounts = {};
  for (const e of entries) {
    for (const col of e.maskedColumns || []) {
      maskedColCounts[col] = (maskedColCounts[col] || 0) + 1;
    }
  }

  const tickets = ticketStore ? ticketStore.list() : [];
  const pendingTickets = tickets.filter((t) => t.status === "PENDING_APPROVAL").length;
  const generatedAt = new Date().toISOString();

  const maskedSummary =
    Object.keys(maskedColCounts).length > 0
      ? Object.entries(maskedColCounts)
          .map(([col, cnt]) => `- \`${col}\`: ${cnt}회 마스킹/가명처리`)
          .join("\n")
      : "- 기록된 마스킹 이력 없음";

  const recentBlocked = entries
    .filter((e) => e.status === "BLOCKED")
    .slice(-10)
    .reverse();

  const blockedRows = recentBlocked.length
    ? recentBlocked
        .map((e) => `| ${e.timestamp || "-"} | ${e.actor || "-"} | ${e.role || "-"} | \`${e.reason || "BLOCKED"}\` |`)
        .join("\n")
    : "| - | - | - | 차단 이력 없음 |";

  const markdown = [
    "# kordb 제로트러스트 보안·감사 컴플라이언스 리포트",
    "",
    `- **생성 시각 (UTC)**: ${generatedAt}`,
    `- **감사 로그 해시 체인 무결성**: ${verification.valid ? "정상 (VERIFIED)" : `변조 감지 (#${verification.brokenAt})`}`,
    `- **총 감사 레코드 수**: ${verification.totalEntries}건`,
    `- **등록된 원천 데이터 소스**: ${Object.keys(catalog?.sources || {}).length}개`,
    `- **정의된 RBAC 역할**: ${Object.keys(policy?.roles || {}).join(", ") || "기본 정책"}`,
    "",
    "## 1. 쿼리 및 AI 쓰기 승인 요약",
    "",
    "| 항목 | 건수 |",
    "| :--- | ---: |",
    `| 전체 SELECT 조회 | ${totalQueries} |`,
    `| 정책 허용 (ALLOWED) | ${allowedCount} |`,
    `| 보안 차단 (BLOCKED) | ${blockedCount} |`,
    `| Human-in-the-Loop 쓰기 승인 | ${approvedWrites} |`,
    `| Human-in-the-Loop 쓰기 거부 | ${rejectedWrites} |`,
    `| 현재 승인 대기 티켓 | ${pendingTickets} |`,
    "",
    "## 2. 한국형 PII 마스킹·가명처리 현황",
    "",
    maskedSummary,
    "",
    "## 3. 최근 보안 차단 이력 (최대 10건)",
    "",
    "| 시각 | 행위자 | 역할 | 차단 사유 |",
    "| :--- | :--- | :--- | :--- |",
    blockedRows,
    "",
  ].join("\n");

  return {
    generatedAt,
    integrityValid: verification.valid,
    summary: {
      totalEntries: verification.totalEntries,
      totalQueries,
      allowedCount,
      blockedCount,
      approvedWrites,
      rejectedWrites,
      pendingTickets,
      maskedColCounts,
    },
    markdown,
  };
}

export function runComplianceCommand(args = [], ctx = {}) {
  let outPath = null;
  for (let i = 0; i < args.length; i++) {
    if ((args[i] === "--out" || args[i] === "-o") && args[i + 1]) {
      outPath = args[++i];
    }
  }
  const report = buildComplianceReport(ctx);
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, report.markdown, "utf8");
    return { status: "WRITTEN", path: resolved, integrityValid: report.integrityValid, summary: report.summary };
  }
  return report;
}
