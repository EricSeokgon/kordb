# Changelog

## v1.0.0 (2026-12-09)
- **에어갭 로컬 Ollama NL2SQL**: `127.0.0.1` 루프백 전용 Ollama NL2SQL 엔진(`kordb ask`, `POST /api/nl2sql`)과 AST·RBAC·비용 가드레일 3중 사전 검증 추가
- **완성형 문서 및 통합 릴리스**: 한국어/영문 README(`README.md`, `README-EN.md`) 및 `CHANGELOG.md` 정비, 전체 32개 자동화 테스트 통과

## v0.6.0 (2026-12-09)
- **Tauri v2 네이티브 데스크톱 앱(`apps/desktop`)**: `127.0.0.1` 전용 제로트러스트 CSP, 최소 권한 Capability(`core:default`), 로컬 `kordb ui` 사이드카 자동 부팅 및 종료 정리 구현

## v0.5.0 (2026-12-09)
- **제로트러스트 SSH 터널링**: `127.0.0.1` 루프백 포트 포워딩 전용 `SshTunnelManager` 및 카탈로그 평문 SSH 비밀키 차단 추가
- **엔터프라이즈 DB 커넥터**: Oracle, MSSQL, Tibero(티베로) 읽기 전용 마운트 구문 및 DuckDB 어댑터 통합

## v0.4.0 (2026-12-09)
- **SQL AST 방화벽 고도화**: 렉시컬 토크나이저 기반으로 CTE 내부 DML 우회, `WHERE` 금지 컬럼 사이드채널, `UNION` 미허용 테이블 접근 차단
- **비용 가드레일**: 정적 복잡도(`CROSS JOIN`, 쉼표 조인, 서브쿼리 중첩) 및 PostgreSQL/DuckDB `EXPLAIN` 대용량 스캔 차단

## v0.3.0 (2026-12-09)
- **MCP ↔ `kordb ui` 실시간 승인 브리지**: `.kordb/tickets.json` 영속 저장소, SSE(`/api/events`) 실시간 푸시, `kordb_ticket_status` MCP 도구 추가
- **한국형 PII 마스킹 확장**: 사업자등록번호, 법인등록번호, 여권번호, 운전면허번호, 은행 계좌번호 자동 탐지·마스킹 추가

## v0.2.0 (2026-12-09)
- `kordb ui` 로컬 워크벤치 서버(`127.0.0.1`, 256-bit CSRF 토큰), Docker 크로스 DB 예제, GitHub Actions CI/CD 및 npm 배포 파이프라인 추가
