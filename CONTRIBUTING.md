# Contributing to kordb

`kordb` 오픈소스 프로젝트에 기여해 주셔서 감사합니다!

## 개발 환경 실행

```bash
# 단위 테스트 실행 (외부 의존성 없이 Node.js 18+ 기본 실행)
npm test

# 멀티 DB 가상화 + PII 가명처리 + AST 방화벽 데모 실행
npm run demo

# stdio MCP 서버 실행
npm run mcp
```

## PR 가이드라인
1. 보안 게이트(`packages/security`) 변경 시 반드시 우회 시도 테스트 케이스를 `tests/kordb.test.mjs`에 추가하세요.
2. 한국형 PII 규칙 추가 시 오탐(False Positive)과 미탐(False Negative) 케이스를 함께 검증하세요.
