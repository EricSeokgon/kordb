# Changelog

## v2.0.0 (2026-12-10)
- **엔터프라이즈 환경별 보안 정책 프로필 (`strict_prod` · `staging_analyst` · `dev_sandbox`)**: `--profile` 또는 `KORDB_PROFILE`로 환경별 최소 권한을 단조 강화 적용하는 `PolicyProfileManager` 및 `kordb profiles` CLI 추가
- **PII 안전 쿼리 캐시 (`SafeQueryCache`)**: 역할(role) 단위로 격리된 TTL 캐시에 마스킹·래핑 완료 결과만 저장하고, Human-in-the-Loop 쓰기 승인 커밋 시 즉시 무효화하여 반복 AI 분석 속도 향상
- **제로트러스트 로컬 성능 벤치마크 (`kordb benchmark`)**: SQL AST 방화벽, 한국형 10종 PII 마스킹, 안전 쿼리 캐시 지연 시간(ms)을 자체 측정하는 CLI 추가 (56개 자동화 테스트 통과)

## v1.9.1 (2026-12-10)
- **Docker E2E DuckDB 네이티브 바인딩 설치 보강**: `docker-e2e.yml`에서 `--include=optional @duckdb/node-api@latest`로 리눅스 네이티브 바인딩을 명시적으로 설치·검증하고, `DuckDbFederationAdapter`에서 로드 실패 원인을 함께 출력하도록 개선

## v1.9.0 (2026-12-10)
- **PostgreSQL Docker 초기화 오류 수정**: PostgreSQL 예약 접두어(`pg_`) 충돌로 `initdb`가 실패하던 계정명을 `pg_ro` → `kordb_pg_ro`로 수정해 GitHub Actions Docker 크로스 DB 라이브 E2E 정상화
- **공식 MCP Registry 등록 & 오픈소스 런칭 키트 (`docs/LAUNCH_GUIDE.md`)**: 공식 MCP Registry 퍼블리시 체크리스트, 30초 데모 녹화 시나리오, GeekNews·Show HN·Reddit용 한/영 런칭 포스트 템플릿 추가

## v1.8.1 (2026-12-10)
- **Docker 크로스 DB E2E 안정화**: `docker-e2e.yml`에 `docker compose up -d --wait --wait-timeout 120` 및 실패 시 컨테이너 로그 자동 덤프를 추가하고, PostgreSQL 헬스체크를 TCP 기준(`-h 127.0.0.1`)·포트 대기 시간을 60초로 보강

## v1.8.0 (2026-12-10)
- **Docker 크로스 DB 실전 검증기 (`examples/federated-docker/verify-live.mjs`)**: PostgreSQL(5433) + MySQL(3307) + CSV 3중 연합 쿼리, `SecretVault` 연동, 한국형 PII 마스킹 및 간접 프롬프트 인젝션 탐지를 원클릭 검증하는 `npm run test:docker-dry` · `npm run test:docker-live` 추가
- **GitHub Actions Docker 실전 E2E 워크플로우 (`.github/workflows/docker-e2e.yml`)**: Ubuntu CI에서 실제 PostgreSQL 16 + MySQL 8.4 컨테이너를 기동해 DuckDB 크로스 DB 연합 쿼리와 PII 보호를 자동 검증 (53개 자동화 테스트 통과)

## v1.7.0 (2026-12-10)
- **`kordb ui` 감사 로그 통계 대시보드 & 실시간 필터**: `GET /api/audit/stats`·`GET /api/audit/search` API와 워크벤치 우측 허용/차단/PII 마스킹 KPI 카드 및 상태 필터 드롭다운 추가
- **`kordb ui` 한국형 PII 마스킹 시뮬레이터**: `POST /api/pii-test` API 및 브라우저 내 실시간 PII 마스킹·간접 프롬프트 인젝션 테스트 패널 추가
- **`kordb ui` SQL 사전 검증 버튼 (`POST /api/explain`)**: 실제 쿼리 실행 전 AST 방화벽·RBAC·비용 가드레일 통과 여부와 위험도를 원클릭 시뮬레이션 (51개 자동화 테스트 통과)

## v1.6.0 (2026-12-10)
- **감사 로그 실시간 분석 CLI (`kordb audit tail|search|stats`)**: 해시 체인 무결성 검증(`verify`)에 더해 최근 로그 조회(`tail`), 상태·액터·역할별 필터 검색(`search`), 차단 사유·마스킹 컬럼 통계 집계(`stats`) 추가
- **한국형 PII 마스킹 사전 시뮬레이터 (`kordb pii-test`)**: 운영 DB 연결 전 샘플 텍스트로 10종 한국형 PII 마스킹 및 간접 프롬프트 인젝션 탐지 결과를 메모리 내에서 즉시 검증
- **MCP `prompts` 프로토콜 완성 (`prompts/list` · `prompts/get`)**: `tools`·`resources`에 이어 제로트러스트 분석·쓰기 제안·보안 점검 프롬프트 템플릿 3종을 제공해 MCP 3대 표준 스펙 완성 (50개 자동화 테스트 통과)

## v1.5.0 (2026-12-10)
- **AI 폭주 방지 속도 제한 & 서킷 브레이커 (`QueryRateLimiter`)**: 액터별 분당 쿼리 수 제한(`RATE_LIMIT_EXCEEDED`)과 연속 보안 정책 위반 시 임시 차단 서킷 브레이커(`CIRCUIT_BREAKER_OPEN`)를 `KorDbEngine`·`SecurityAlerter`에 통합
- **MCP `resources` 프로토콜 & `kordb_explain_cost` 도구 추가**: `resources/list`·`resources/read`(`kordb://catalog/<view>`)로 금지 컬럼이 제외된 스키마 컨텍스트를 직접 제공하고, 데이터 조회 없이 AST·RBAC·비용 가드레일을 사전 검증하는 `kordb_explain_cost` MCP 도구 및 `kordb explain "<SQL>"` CLI 추가
- **릴리스 자동 동기화 확장**: `npm run release:sync`가 MCP `serverInfo.version`까지 포함해 모든 매니페스트와 `README.md` 최신 릴리스 노트를 일괄 갱신 (46개 자동화 테스트 통과)

## v1.4.0 (2026-12-10)
- **런타임 YAML 자동 로더 (`resolveRuntimeConfigs`)**: CLI 시작 시 작업 디렉토리(`kordb.catalog.yaml`·`kordb.policy.yaml` 또는 `KORDB_CATALOG`·`KORDB_POLICY`)를 자동 로드하고 평문 자격증명·SSH 비밀키를 원천 차단
- **대화형 제로트러스트 SQL 셸 (`kordb shell`) & 스키마 조회 (`kordb describe`)**: `.catalog`, `.describe`, `.role`, `.tickets`, `.audit` 및 PII 마스킹·AST 방화벽이 적용된 로컬 SQL REPL 추가
- **`SecurityAlerter` 엔진 실시간 연동**: `KorDbEngine`에서 고위험 SQL 차단 및 `PROPOSE_WRITE` 쓰기 제안 시 오프라인 모드를 존중하는 비동기 웹훅 알림 자동 발송 (42개 자동화 테스트 통과)

## v1.3.0 (2026-12-10)
- **보안 정책 회귀 진단 (`kordb policy-check`)**: 다중 문장·DDL·CTE DML 우회·`WHERE` PII 사이드채널·`CROSS JOIN`·파일 I/O 차단 여부를 자동 검증하는 CI/CD 게이트 CLI 추가
- **오프라인 존중 보안 알림기 (`SecurityAlerter`)**: `KORDB_OFFLINE=1`에서는 외부 전송을 원천 차단하고, 온라인 모드에서만 PII 마스킹 후 Slack/Teams/SIEM 웹훅으로 고위험 이벤트 전송
- **문서 최신화**: `README.md`·`README-EN.md`·`CHANGELOG.md`를 v1.3.0(38개 자동화 테스트) 기준으로 동기화

## v1.2.0 (2026-12-09)
- **ISMS-P 컴플라이언스 리포트 (`kordb compliance`)**: 감사 로그 해시 체인 검증·차단 이력·PII 마스킹·쓰기 승인 통계를 Markdown 리포트로 자동 생성
- **배포 자동화 확장**: Tauri v2 크로스 플랫폼 데스크톱 빌드 워크플로우(`desktop-release.yml`) 및 공식 MCP Registry 퍼블리시 워크플로우(`mcp-registry.yml`) 추가

## v1.1.0 (2026-12-09)
- **환경·보안 일괄 진단 (`kordb doctor`)**: Node 런타임·제로트러스트 설정·감사 로그 해시 체인·드라이버·SSH·Ollama 상태 점검 CLI 추가
- **안전한 데이터 내보내기 (`kordb export`)**: PII 마스킹 및 CSV 수식 인젝션(`=`, `+`, `-`, `@`) 방어가 적용된 CSV/JSON 내보내기 추가
- **OIDC 호환 배포 파이프라인**: Node 22 기반 `publish.yml` 및 npm Trusted Publishing(OIDC) 호환성 반영

## v1.0.0 (2026-12-09)
- **에어갭 로컬 Ollama NL2SQL**: `127.0.0.1` 루프백 전용 Ollama NL2SQL 엔진(`kordb ask`, `POST /api/nl2sql`)과 AST·RBAC·비용 가드레일 3중 사전 검증 추가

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
