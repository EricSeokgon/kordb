import { PrivacyFilter, wrapAsUntrustedData } from "../../security/src/index.mjs";

const PII_DETECTORS = [
  { type: "rrn", re: /\b\d{6}-?[1-8]\d{6}\b/ },
  { type: "phone_kr", re: /\b01[016789]-?\d{3,4}-?\d{4}\b/ },
  { type: "card", re: /\b\d{4}[-\s]?\d{4}[-\s]?\d{4}[-\s]?\d{4}\b/ },
  { type: "biz_reg_no", re: /\b\d{3}-\d{2}-\d{5}\b/ },
  { type: "corp_reg_no", re: /\b\d{6}-\d{7}\b/ },
  { type: "passport", re: /\b[MSRGD]\d{8}\b/ },
  { type: "driver_license", re: /\b\d{2}-\d{2}-\d{6}-\d{2}\b/ },
  { type: "email", re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/ },
  { type: "bank_account", re: /\b\d{3,4}-\d{2,6}-\d{4,7}\b/ },
];

/**
 * 한국형 PII 마스킹 및 간접 프롬프트 인젝션 탐지 사전 시뮬레이터
 * - 원본 PII를 감사 로그나 파일에 남기지 않고 메모리 내에서만 즉시 마스킹 결과를 확인합니다.
 */
export function runPiiTestCommand(args = [], { policy }) {
  const text = args.join(" ").trim();
  if (!text) {
    throw new Error('사용법: kordb pii-test "<검사할 샘플 텍스트>"');
  }

  const detectedTypes = PII_DETECTORS.filter((d) => d.re.test(text)).map((d) => d.type);
  const privacy = new PrivacyFilter(policy?.privacy || {});
  const sanitized = privacy.sanitizeRows([{ sample_text: text }], {});
  const wrapped = wrapAsUntrustedData(sanitized);
  const maskedText = wrapped.rows[0].sample_text;

  return {
    changed: maskedText !== text,
    detected_pii_types: detectedTypes,
    masked_text: maskedText,
    injection_warnings: wrapped.injection_warnings,
  };
}
