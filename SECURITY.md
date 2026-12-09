# Security Policy

## 보안 원칙
`kordb`는 제로트러스트(Zero-Trust) 보안 모델을 기본으로 합니다.
- 자격증명은 평문 설정 파일에 저장하지 않고 암호화 볼트 또는 OS 키체인에 격리합니다.
- 모든 AI 쿼리는 SQL AST 방화벽, RBAC, 한국형 PII 마스킹·가명처리 필터를 강제 통과합니다.
- 쓰기/DDL 쿼리는 Dry-run Diff 생성 후 사람의 명시적 승인(Human-in-the-Loop) 없이 커밋되지 않습니다.

## 취약점 제보
보안 취약점을 발견하신 경우 공개 GitHub Issue에 올리지 마시고, GitHub Security Advisories(Private vulnerability reporting) 또는 보안 담당 이메일(`[security@example.com]`)로 제보해 주세요.
