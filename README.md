# kordb

**제로트러스트 보안과 멀티 DB 가상화를 기본 탑재한 AI-Native 오픈소스 DB 워크벤치 & MCP 엔진**

<p>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/v/@ericseokgon/kordb?label=npm&color=3186ff" alt="npm"></a>
  <a href="https://www.npmjs.com/package/@ericseokgon/kordb"><img src="https://img.shields.io/npm/dm/@ericseokgon/kordb?label=downloads&color=22c55e" alt="downloads"></a>
  <a href="https://github.com/EricSeokgon/kordb/releases"><img src="https://img.shields.io/github/v/release/EricSeokgon/kordb?label=release&color=0ea5e9" alt="release"></a>
  <a href="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml"><img src="https://github.com/EricSeokgon/kordb/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/EricSeokgon/kordb/stargazers"><img src="https://img.shields.io/github/stars/EricSeokgon/kordb?style=flat&color=3186ff" alt="stars"></a>
  <a href="https://github.com/EricSeokgon/kordb/blob/main/LICENSE"><img src="https://img.shields.io/github/license/EricSeokgon/kordb?label=license&color=4caf50" alt="license"></a>
</p>

[English](./README-EN.md) · [Docker 크로스 DB 예제](./examples/federated-docker/README.md) · [Tauri 데스크톱 앱](./apps/desktop/README.md) · [변경 이력](./CHANGELOG.md) · [런칭 & MCP 등록 가이드](./docs/LAUNCH_GUIDE.md) · [보안 정책](./SECURITY.md)

AI 에이전트(Claude Code, Cursor, Claude Desktop, 로컬 Ollama 등)가 사내 데이터베이스를 **안전하게 읽고, 사람의 실시간 승인을 거쳐 쓸 수 있게** 합니다. PostgreSQL, MySQL, SQLite, Oracle, MSSQL, Tibero 및 로컬 Parquet·CSV 파일을 **DuckDB 기반 단일 가상 카탈로그**로 묶어 한 번의 SQL로 통합 조회하며, 외부로 나가는 모든 데이터는 로컬에서 **한국형 PII 마스킹·HMAC 가명처리**를 거칩니다.

<!-- VERSION_STATUS_START -->
> **상태:** v2.0.0 정식 릴리스 (MIT License · Zero-Dependency Core · 56개 자동화 보안/통합 테스트 통과)
<!-- VERSION_STATUS_END -->

## 최신 릴리스

<!-- LATEST_RELEASE_START -->
### v2.0.0 (2026-12-10)
- **엔터프라이즈 환경별 보안 정책 프로필 (`strict_prod` · `staging_analyst` · `dev_sandbox`)**: `--profile` 또는 `KORDB_PROFILE`로 환경별 최소 권한을 단조 강화 적용하는 `PolicyProfileManager` 및 `kordb profiles` CLI 추가
- **PII 안전 쿼리 캐시 (`SafeQueryCache`)**: 역할(role) 단위로 격리된 TTL 캐시에 마스킹·래핑 완료 결과만 저장하고, Human-in-the-Loop 쓰기 승인 커밋 시 즉시 무효화하여 반복 AI 분석 속도 향상
- **제로트러스트 로컬 성능 벤치마크 (`kordb benchmark`)**: SQL AST 방화벽, 한국형 10종 PII 마스킹, 안전 쿼리 캐시 지연 시간(ms)을 자체 측정하는 CLI 추가 (56개 자동화 테스트 통과)
<!-- LATEST_RELEASE_END -->

전체 변경 이력은 [CHANGELOG.md](./CHANGELOG.md)에서 확인할 수 있습니다.

## 핵심 기능

| 영역 | 주요 기능 |
| :--- | :--- |
| **제로트러스트 자격증명** | `AES-256-GCM` 로컬 암호화 볼트(`vault://`), YAML 내 평문 비밀번호·SSH 키 원천 차단, 런타임 YAML 자동 로드(`resolveRuntimeConfigs`) |
| **SQL AST 방화벽 & 비용 가드** | 다중 문장(`;`), DDL/DML, CTE 내부 DML 우회, `WHERE` 금지 컬럼 사이드채널, `CROSS JOIN`, `EXPLAIN` 대용량 스캔 차단 |
| **한국형 PII 보호 (10종)** | 주민등록번호, 휴대폰, 신용카드, 사업자등록번호, 법인등록번호, 여권번호, 운전면허번호, 은행 계좌번호 마스킹 + 세션 HMAC 일관 가명처리 |
| **멀티 DB 데이터 가상화** | DuckDB 인프로세스 연합 쿼리 (PostgreSQL · MySQL · SQLite · Parquet/CSV · Oracle · MSSQL · Tibero + 제로트러스트 SSH 터널링) |
| **실시간 Human-in-the-Loop** | MCP `kordb_propose_write` → `.kordb/tickets.json` + SSE(`/api/events`)로 `kordb ui`에 실시간 승인 카드 푸시, SHA-256 해시 체인 감사 로그 |
| **운영 진단 & 대화형 셸** | `kordb shell` 대화형 SQL REPL, `kordb describe` 스키마 조회, `doctor`·`policy-check`·`export`·`compliance`·실시간 `SecurityAlerter` |
| **에어갭 로컬 AI & 데스크톱** | `127.0.0.1` 전용 로컬 Ollama NL2SQL(`kordb ask`, `/api/nl2sql`) 및 Tauri v2 네이티브 데스크톱 앱(`apps/desktop`) |

## 빠른 시작

```bash
# 1. 제로 설정 즉시 데모 체험 (멀티 DB 가상 뷰 + PII 가명처리 + 인젝션 탐지 + 감사 로그)
npx -y @ericseokgon/kordb demo

# 2. 현재 폴더에 kordb.catalog.yaml / kordb.policy.yaml 초기화 (CLI 실행 시 자동 로드)
npx -y @ericseokgon/kordb init

# 3. 대화형 제로트러스트 SQL 셸 및 가상 뷰 스키마 확인
npx -y @ericseokgon/kordb describe sales.customer_orders_v
npx -y @ericseokgon/kordb shell

# 4. Claude Desktop · Claude Code · Cursor에 kordb MCP 원클릭 등록
npx -y @ericseokgon/kordb setup

# 5. 로컬 제로트러스트 웹 워크벤치 실행 (127.0.0.1 + 256-bit CSRF 토큰 + 실시간 SSE 승인함)
npx -y @ericseokgon/kordb ui

# 6. 환경 진단 및 제로트러스트 보안 정책 회귀 검증
npx -y @ericseokgon/kordb doctor
npx -y @ericseokgon/kordb policy-check

# 7. 로컬 Ollama(127.0.0.1:11434)로 자연어 → 검증된 SQL 생성
npx -y @ericseokgon/kordb ask "최근 고객별 주문 금액 보여줘" --execute
```

## CLI 명령어 요약

- `kordb init [--force]` — 제로트러스트 기본 `kordb.catalog.yaml`, `kordb.policy.yaml`, `.gitignore` 생성
- `kordb shell [--role ai_analyst]` — `.catalog`, `.describe`, `.role`, `.tickets`, `.audit` 및 PII 마스킹 SQL 실행을 지원하는 대화형 REPL
- `kordb explain "<SQL>" [--role ai_analyst]` — 데이터 조회 없이 SQL AST 방화벽·RBAC·비용 가드레일 통과 여부 사전 시뮬레이션(Dry-run)
- `kordb describe <view> [--role ai_analyst]` — 역할 기준 금지 컬럼(`deny_columns`)이 자동 제외된 가상 뷰 스키마 조회
- `kordb doctor [--ollama]` — Node 런타임·카탈로그 보안·감사 로그 해시 체인·드라이버·SSH·Ollama 상태 일괄 진단
- `kordb policy-check [--role ai_analyst]` — 다중 문장·DDL·CTE DML·`WHERE` PII 사이드채널·`CROSS JOIN`·파일 I/O 차단 회귀 검증
- `kordb secret <set|list|check|rm>` — 셸 히스토리에 평문을 남기지 않는 숨김 입력 기반 암호화 볼트 관리
- `kordb setup [--project] [--dry-run] [--remove]` — AI 에이전트 MCP 설정 자동 등록(기존 서버 보존 + `.kordb.bak` 백업)
- `kordb ui [--port 4310]` — `127.0.0.1` 전용 실시간 SQL 워크벤치 + MCP 승인함 + 감사 대시보드·PII 시뮬레이터·Explain 사전 검증 UI 실행
- `kordb mcp` — Claude Code / Cursor / Claude Desktop용 stdio MCP 서버 실행 (`kordb_list_catalog`, `kordb_describe_view`, `kordb_explain_cost`, `kordb_query`, `kordb_propose_write`, `kordb_ticket_status` + `kordb://catalog/<view>` MCP Resources + `prompts/list`·`prompts/get`)
- `kordb ask "<질문>" [--execute] [--model qwen2.5-coder:7b]` — 오프라인 로컬 Ollama NL2SQL + AST/RBAC/비용 3중 검증
- `kordb export "<SQL>" --format csv|json --out <파일>` — PII 마스킹 및 CSV 수식 인젝션 방어가 적용된 안전 데이터 내보내기
- `kordb compliance [--out report.md]` — ISMS-P / 개인정보보호법 감사 제출용 Markdown 컴플라이언스 리포트 생성
- `kordb profiles` — 엔터프라이즈 환경별 보안 정책 프로필(`strict_prod`, `staging_analyst`, `dev_sandbox`) 조회 (`--profile` 옵션 지원)
- `kordb benchmark [--iterations 200]` — AST 방화벽·한국형 PII 마스킹·안전 쿼리 캐시 지연 시간 벤치마크
- `kordb pii-test "<텍스트>"` — 한국형 10종 PII 마스킹 및 간접 프롬프트 인젝션 탐지 사전 시뮬레이션
- `kordb audit <verify|tail|search|stats>` — `.kordb/audit.jsonl` SHA-256 해시 체인 검증, 최근 로그 조회, 상태·액터 검색 및 차단 통계 집계

## 릴리스 자동 동기화

새 버전을 배포할 때는 `CHANGELOG.md`에 릴리스 노트를 추가한 뒤 아래 명령으로 버전과 README를 한 번에 동기화할 수 있습니다(`npm version` 및 GitHub Actions `publish.yml`에서도 자동 검증됩니다).

```bash
npm run release:sync
npm run release:check
```

## 라이선스

MIT License © EricSeokgon