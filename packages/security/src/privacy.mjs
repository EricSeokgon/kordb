import crypto from "node:crypto";

// 한국형 PII 자동 탐지 정규식 (v0.3.0 확장: 사업자/법인/여권/운전면허/계좌번호 포함)
const KR_PATTERNS = {
  // 주민등록번호 (생년월일 6자리 + 성별코드 1~8 + 6자리)
  rrn: /\b(\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01]))[-]?([1-8]\d{6})\b/g,
  // 휴대폰 번호
  phone_kr: /\b(01[016789])-?(\d{3,4})-?(\d{4})\b/g,
  // 신용/체크카드 16자리
  card: /\b(\d{4})-?(\d{4})-?(\d{4})-?(\d{4})\b/g,
  // 한국 사업자등록번호 (3-2-5)
  biz_no: /\b(\d{3})-(\d{2})-(\d{5})\b/g,
  // 한국 운전면허번호 (지역코드 2자리 또는 한글 2자 + 2-6-2)
  driver_license_kr: /(?:^|(?<=[\s,:(]))(\d{2}|서울|부산|대구|인천|광주|대전|울산|경기|강원|충북|충남|전북|전남|경북|경남|제주)-(\d{2})-(\d{6})-(\d{2})(?=$|[\s,.)])/g,
  // 한국 여권번호 (M/S/R/G/D + 숫자8자리 또는 M + 숫자3 + 영문1 + 숫자4)
  passport_kr: /\b([MSRGD])(\d{8}|\d{3}[A-Z]\d{4})\b/g,
  // 한국 은행 계좌번호 (하이픈 구분 3~4단, 총 10~14자리 숫자; 휴대폰·카드·사업자번호 제외)
  bank_account_kr: /\b(?!01[016789]-)(\d{3,4})-(\d{2,4})-(\d{4,7})(?:-(\d{1,3}))?\b/g,
  // 이메일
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

  _maskByType(str, piiType, rule = {}) {
    if (piiType === "rrn" || piiType === "corp_no" || rule.pattern === "keep_first_6") {
      return str.replace(/^(\d{6})-?\d{7}$/, "$1-*******");
    }
    if (piiType === "phone_kr" || rule.pattern === "keep_last_4") {
      return str.replace(/^(01[016789])-?\d{3,4}-?(\d{4})$/, "$1-****-$2");
    }
    if (piiType === "card") {
      return str.replace(/^(\d{4})-?\d{4}-?\d{4}-?(\d{4})$/, "$1-****-****-$2");
    }
    if (piiType === "biz_no") {
      return str.replace(/^(\d{3})-?\d{2}-?\d{5}$/, "$1-**-*****");
    }
    if (piiType === "passport_kr") {
      return str.replace(/^([MSRGD])(\d{8}|\d{3}[A-Z]\d{4})$/, "$1********");
    }
    if (piiType === "driver_license_kr") {
      return str.replace(/^(\d{2}|[가-힣]{2})-?\d{2}-?\d{6}-?\d{2}$/, "$1-**-******-**");
    }
    if (piiType === "bank_account_kr") {
      return str.replace(/^(\d{3,4})-?(\d{2,4})-?(\d{4,7})(?:-?(\d{1,3}))?$/, (_, g1, g2, g3, g4) => {
        const tail = g4 ? `-${"*".repeat(g4.length)}` : "";
        return `${g1}-${"*".repeat(g2.length)}-${"*".repeat(g3.length)}${tail}`;
      });
    }
    return "***";
  }

  _applyRule(value, piiType) {
    if (value === null || value === undefined) return value;
    const str = String(value);
    const rule = this.config.rules?.[piiType];
    if (!rule) {
      const typedMasked = this._maskByType(str, piiType);
      return typedMasked !== "***" ? typedMasked : this._autoMaskFreeText(str);
    }

    if (rule.action === "drop") return undefined;

    if (rule.action === "pseudonymize") {
      return this._hmacToken(rule.prefix || "TOKEN_", str);
    }

    if (rule.action === "mask") {
      return this._maskByType(str, piiType, rule);
    }
    return str;
  }

  _autoMaskFreeText(text) {
    let out = text;
    // 순서 중요: 더 긴 패턴(카드 16자리, 운전면허, 주민번호)을 계좌/사업자번호보다 먼저 처리
    out = out.replace(KR_PATTERNS.card, "$1-****-****-$4");
    out = out.replace(KR_PATTERNS.driver_license_kr, "$1-**-******-**");
    out = out.replace(KR_PATTERNS.rrn, "$1-*******");
    out = out.replace(KR_PATTERNS.phone_kr, "$1-****-$3");
    out = out.replace(KR_PATTERNS.biz_no, "$1-**-*****");
    out = out.replace(KR_PATTERNS.passport_kr, "$1********");
    out = out.replace(KR_PATTERNS.bank_account_kr, (match, g1, g2, g3, g4) => {
      const digits = `${g1}${g2}${g3}${g4 || ""}`;
      if (digits.length < 10 || digits.length > 14) return match;
      const tail = g4 ? `-${"*".repeat(g4.length)}` : "";
      return `${g1}-${"*".repeat(g2.length)}-${"*".repeat(g3.length)}${tail}`;
    });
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
