const HIGH_SEVERITY_REASONS = new Set([
  "MULTI_STATEMENT_BLOCKED",
  "DDL_BLOCKED",
  "DML_BLOCKED",
  "COLUMN_ACCESS_DENIED",
  "VIEW_ACCESS_DENIED",
  "SYSTEM_CATALOG_BLOCKED",
  "FILE_IO_BLOCKED",
  "QUERY_COST_EXCEEDED",
  "RATE_LIMIT_EXCEEDED",
  "CIRCUIT_BREAKER_OPEN",
]);

function redactAlertText(str) {
  return String(str || "")
    .replace(/\b(\d{6})[-]?([1-8]\d{6})\b/g, "$1-*******")
    .replace(/\b(01[016789])-?(\d{3,4})-?(\d{4})\b/g, "$1-****-$3")
    .slice(0, 300);
}

/**
 * 사내 Slack/Teams/SIEM 연동용 제로트러스트 보안 알림기
 * - KORDB_OFFLINE=1(기본값)에서는 외부 전송을 원천 차단합니다.
 * - 알림 본문에서도 한국형 PII를 한 번 더 자동 마스킹합니다.
 */
export class SecurityAlerter {
  constructor({
    webhookUrl = process.env.KORDB_ALERT_WEBHOOK || "",
    offline = process.env.KORDB_OFFLINE !== "0",
    fetchFn = globalThis.fetch,
  } = {}) {
    this.webhookUrl = webhookUrl;
    this.offline = offline;
    this.fetchFn = fetchFn;
  }

  shouldAlert(event) {
    if (!event) return false;
    if (event.action === "PROPOSE_WRITE") return true;
    return event.status === "BLOCKED" && HIGH_SEVERITY_REASONS.has(event.reason);
  }

  async notify(event) {
    if (!this.shouldAlert(event)) return { sent: false, reason: "IGNORED_SEVERITY" };
    if (this.offline) return { sent: false, reason: "OFFLINE_MODE_SUPPRESSED" };
    if (!this.webhookUrl) return { sent: false, reason: "NO_WEBHOOK_CONFIGURED" };

    const payload = {
      source: "kordb-security",
      timestamp: new Date().toISOString(),
      action: event.action,
      status: event.status,
      actor: event.actor || "unknown",
      role: event.role || "unknown",
      reason: event.reason || "PENDING_APPROVAL",
      summary: redactAlertText(event.sql || event.message || ""),
    };

    const res = await this.fetchFn(this.webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    });
    return { sent: Boolean(res?.ok), status: res?.status ?? 0, payload };
  }
}
