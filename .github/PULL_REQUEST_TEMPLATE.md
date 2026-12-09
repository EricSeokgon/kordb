## 변경 요약
<!-- 이 PR이 해결하는 문제와 핵심 변경 사항을 간결하게 적어 주세요. -->

## 관련 이슈
Closes #

## 변경 유형
- [ ] 기능 추가 (Feature)
- [ ] 버그 수정 (Bug Fix)
- [ ] 보안 · PII 필터 강화 (Security / Privacy)
- [ ] 문서 · CI 개선 (Docs / Chore)

## 제로트러스트 보안 체크리스트
- [ ] 설정 파일·테스트 코드에 실제 비밀번호, API 키, 운영 개인정보가 포함되지 않았습니다.
- [ ] `packages/security` 변경 시 우회 시도 및 오탐/미탐 테스트 케이스를 `tests/kordb.test.mjs`에 추가했습니다.
- [ ] 쓰기/DDL 경로는 사람의 명시적 승인(Human-in-the-Loop) 없이 자동 실행되지 않습니다.
- [ ] `npm test` 및 `npm run demo` 실행 결과를 로컬에서 확인했습니다.

## 테스트 결과
```text
# `npm test` 실행 결과를 붙여 넣어 주세요.
```
