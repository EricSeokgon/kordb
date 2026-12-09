import crypto from "node:crypto";

// 한국형 PII 자동 탐지 정규식
const KR_PATTERNS = {
  rrn: /\b(\d{6})[-]?([1-4]\d{6})\b/g,
  phone_kr: /\b(01[016789])-?(\d{3,4})-?(\d{4})\b/g,
  card: /\b(\d{4})-?(\d{4})-?(\d{4})-?(\d{4})\b/g,
  email: /\b([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b/g,
};

/**
 * 한국형 PII 마스킹 및 세션 HMAC 기반 일관된 가명처리 엔진
 */
export class PrivacyFilter {
  constructor(privacyConfig, sessionKey = null) {
    this.config = privacyConfig || { rules: {}, detokenize_allowed_clients: ["local_gui"] };
    this.sessionKey = sessionKey || crypto.randomBytes(32);
    this.tokenMap = new Map(); // 로컬 GUI 복원 전용 (외부 AI 노출 금지)
  }

  _hmacToken(prefix, value) {
    const digest = crypto
      .createHmac("sha256", this.sessionKey)
      .update(String(value))
      .digest("hex")
      .slice(0, 6);
    const token = `${prefix}${digest}`;
    this.tokenMap.set(token, String(value));
    return token;
  }

  _applyRule(value, piiType) {
    if (value === null || value === undefined) return value;
    const str = String(value);
    const rule = this.config.rules?.[piiType];
    if (!rule) return this._autoMaskFreeText(str);

    if (rule.action === "drop") return undefined;

    if (rule.action === "pseudonymize") {
      return this._hmacToken(rule.prefix || "TOKEN_", str);
    }

    if (rule.action === "mask") {
      if (piiType === "rrn" || rule.pattern === "keep_first_6") {
        return str.replace(/^(\d{6})-?\d{7}$/, "$1-*******");
      }
      if (piiType === "phone_kr" || rule.pattern === "keep_last_4") {
        return str.replace(/^(01[016789])-?\d{3,4}-?(\d{4})$/, "$1-****-$2");
      }
      return "***";
    }
    return str;
  }

  _autoMaskFreeText(text) {
    let out = text;
    out = out.replace(KR_PATTERNS.rrn, "$1-*******");
    out = out.replace(KR_PATTERNS.phone_kr, "$1-****-$3");
    out = out.replace(KR_PATTERNS.card, "$1-****-****-$4");
    return out;
  }

  sanitizeRows(rows, columnMeta = {}) {
    const maskedColumns = new Set();
    const sanitizedRows = rows.map((row) => {
      const next = {};
      for (const [col, val] of Object.entries(row)) {
        const piiType = columnMeta[col]?.pii;
        if (piiType) {
          const transformed = this._applyRule(val, piiType);
          maskedColumns.add(col);
          if (transformed !== undefined) {
            next[col] = transformed;
          }
        } else if (typeof val === "string") {
          const auto = this._autoMaskFreeText(val);
          if (auto !== val) maskedColumns.add(col);
          next[col] = auto;
        } else {
          next[col] = val;
        }
      }
      return next;
    });

    return {
      rows: sanitizedRows,
      maskedColumns: [...maskedColumns],
    };
  }

  detokenize(token, clientType) {
    const allowed = this.config.detokenize_allowed_clients || [];
    if (!allowed.includes(clientType)) {
      throw new Error(`클라이언트 '${clientType}'는 가명 토큰 원본 복원 권한이 없습니다.`);
    }
    return this.tokenMap.get(token) ?? null;
  }
}
