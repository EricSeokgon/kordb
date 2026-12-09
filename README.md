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

[English](./README-EN.md) · [Docker 크로스 DB 예제](./examples/federated-docker/README.md) · [보안 정책](./SECURITY.md) · [기여 가이드](./CONTRIBUTING.md)

AI 에이전트(Claude Code, Cursor, Codex 등)가 사내 데이터베이스를 안전하게 읽고, 사람의 승인을 거쳐 쓸 수 있게 합니다. PostgreSQL, MySQL, SQLite, Oracle 및 로컬 Parquet·CSV·Excel 파일을 **DuckDB 기반 단일 가상 카탈로그**로 묶어 한 번의 SQL로 통합 조회하고, AI로 나가는 모든 데이터는 로컬에서 **한국형 PII 마스킹·가명처리**를 거칩니다.

> **상태:** 초기 기획 및 Phase 1 MVP 개발 중 (MIT License)

## 왜 `kordb`인가요?

사내 DB에 AI를 연결하려 할 때 실무에서 부딪히는 문제는 크게 두 가지입니다.

1. **AI 해킹과 데이터 유출 우려**: DB 자격증명이 설정 파일에 평문으로 남거나, 고객 메모·게시글에 숨은 간접 프롬프트 인젝션(Indirect Prompt Injection)으로 AI가 의도치 않은 `DROP`/`DELETE`를 실행하거나, 주민등록번호·전화번호 같은 개인정보가 외부 LLM으로 그대로 전송될 위험이 있습니다.

2. **이기종 DB 파편화**: 고객 정보는 ERP(MySQL/Oracle), 주문 이력은 서비스 DB(PostgreSQL), 목표 실적은 로컬 엑셀에 흩어져 있어 AI에게 맥락을 넘기려면 사람이 매번 데이터를 추출해 합쳐야 합니다.

`kordb`는 사람용 DB 워크벤치(GUI)와 **AI용 MCP/CLI 엔진**을 하나의 제로트러스트 보안 게이트 위에 올려 이 두 문제를 동시에 해결합니다.

## 주요 기능

### 제로트러스트 보안 & AI 해킹 방어

* **자격증명 격리**: DB 비밀번호와 SSH 키는 평문 파일 대신 OS 키체인(Keychain / Credential Manager / Secret Service)과 `AES-256-GCM` 볼트에 저장합니다. AI에는 논리적 별칭(`pg_service`)만 노출합니다.

* **SQL AST 방화벽**: 쿼리 실행 전 구문 트리(AST)를 분석해 다중 문장(`; DROP ...`), `WHERE` 절 없는 `UPDATE/DELETE`, 권한 변경(`GRANT`, `ALTER USER`), 파일 시스템 접근(`INTO OUTFILE`, `COPY FROM PROGRAM`)을 원천 차단합니다.

* **간접 프롬프트 인젝션 방어**: 조회 결과를 비신뢰 데이터 경계(Untrusted Data Envelope)로 격리해 DB 레코드 안의 악성 지시문이 AI 동작을 탈취하지 못하게 막습니다.

* **Human-in-the-Loop 쓰기 승인**: 쓰기 권한이 허용된 환경에서도 AI가 제안한 변경 쿼리는 `BEGIN ... ROLLBACK` 기반 **Dry-run 시뮬레이션과 변경 전/후 Diff**를 먼저 생성하며, 사람이 GUI/CLI에서 직접 승인해야만 커밋됩니다.

* **변조 방지 감사 로그**: 모든 쿼리, 실행 주체, 마스킹된 컬럼, 영향 행 수를 로컬 SQLite 해시 체인 로그로 기록합니다.

### 한국형 PII 마스킹 & 일관된 가명처리

* **실시간 로컬 비식별화**: 쿼리 결과가 AI 클라이언트나 외부 LLM으로 나가기 직전 로컬에서 민감정보를 자동 차단합니다.

* **한국형 패턴 기본 내장**: 주민등록번호(`900101-*******`), 휴대폰(`010-****-5678`), 계좌·카드번호, 이메일, 성명·주소를 탐지합니다.

* **세션 HMAC 가명처리(Deterministic Pseudonymization)**: 단순 `***` 처리와 달리 `홍길동 → PERSON_7a9f2c`처럼 동일 값은 같은 가명 토큰으로 치환해 `JOIN`과 집계 분석 품질을 유지합니다. 원본 복원(Detokenize)은 권한이 있는 로컬 GUI 화면에서만 허용됩니다.

### 멀티 DB 가상화 & 통합 카탈로그

* **DuckDB 내장 연합 쿼리**: 별도 클러스터 설치 없이 인프로세스 DuckDB 엔진으로 PostgreSQL, MySQL, SQLite, Parquet, CSV, Excel을 단일 가상 카탈로그에 마운트합니다.

* **크로스 DB 조인**: 물리적으로 서로 다른 DB와 로컬 파일을 ETL 없이 단일 SQL로 통합 조회합니다.

* **통합 거버넌스 & 시맨틱 레이어**: `kordb.catalog.yaml`에서 가상 뷰(Virtual View), 한글 비즈니스 용어 설명, 컬럼별 PII 태그를 중앙 관리합니다.

### 폐쇄망 및 로컬 LLM 지원

* `KORDB_OFFLINE=1` 설정 시 외부 네트워크 호출을 전면 차단하며, **Ollama** 등 로컬 LLM과 연동해 내부망에서도 안전하게 사용할 수 있습니다.

## 빠른 시작

### 1. 설치 및 초기화

Node.js 20 이상 (macOS / Linux / Windows) 환경에서 실행합니다.

```
npm install -g kordb

# 프로젝트 디렉터리에 기본 카탈로그·보안 정책 템플릿 생성
kordb init

# DB 자격증명을 OS 키체인에 암호화 등록 (평문 저장 없음)
kordb secret set pg_service_ro
kordb secret set mysql_legacy_ro

```

### 2. AI 에이전트에 MCP 서버 등록

```
# 설치된 Claude Desktop, Claude Code, Cursor, Codex를 자동 탐지해 MCP 등록
npx -y kordb setup

```

### 3. CLI로 멀티 DB 통합 조회

```
# 이기종 DB + 로컬 파일 크로스 조인 (기본 Read-Only + PII 가명처리 적용)
kordb query "
  SELECT customer_name, phone, SUM(amount) AS total_amount
  FROM sales.customer_orders_v
  WHERE created_at >= '2026-11-01'
  GROUP BY 1, 2
  ORDER BY total_amount DESC
"

# 감사 로그 무결성 검증
kordb audit verify

```

## 설정 예시

### `kordb.catalog.yaml` (멀티 DB 가상화 카탈로그)

```
version: "1.0"
engine:
  type: duckdb
  memory_limit: "2GB"
  offline_mode: true

sources:
  pg_service:
    type: postgres
    host: db.internal.corp
    port: 5432
    database: service_prod
    credential_ref: "keychain://kordb/pg_service_ro"
    ssl_mode: verify-full
    read_only: true

  mysql_legacy:
    type: mysql
    host: legacy.internal.corp
    database: erp_core
    credential_ref: "keychain://kordb/mysql_legacy_ro"
    read_only: true

  targets_2026:
    type: file
    path: "./data/2026_targets.parquet"

virtual_views:
  sales.customer_orders_v:
    description: "ERP 고객 정보, 서비스 주문 이력, 연간 매출 목표를 통합한 가상 뷰"
    sql: |
      SELECT
        c.customer_id,
        c.customer_name,
        c.phone,
        o.order_id,
        o.amount,
        o.created_at,
        t.target_amount
      FROM mysql_legacy.customers c
      JOIN pg_service.orders o ON c.customer_id = o.customer_id
      LEFT JOIN targets_2026 t ON c.dept_code = t.dept_code
    columns:
      customer_name: { comment: "고객 실명", pii: "person_name" }
      phone: { comment: "고객 연락처", pii: "phone_kr" }
      amount: { comment: "결제 금액(KRW)" }

```

### `kordb.policy.yaml` (제로트러스트 권한 · PII 정책)

```
version: "1.0"
default_role: ai_analyst

audit:
  enabled: true
  storage: "./.kordb/audit.sqlite"
  hash_chain: true

roles:
  ai_analyst:
    mode: read_only
    max_rows: 200
    timeout_ms: 8000
    allow_views:
      - "sales.*"
    deny_columns:
      - "*.password_hash"
      - "*.rrn"
    ast_firewall:
      block_multi_statement: true
      block_ddl: true
      block_dml: true
      block_system_catalogs: true
      block_file_io: true

  dev_writer:
    mode: read_write
    max_rows: 500
    require_where_clause: true
    require_dry_run: true
    require_human_approval: true

privacy:
  detokenize_allowed_clients: ["local_gui"]
  session_hmac_rotation: "1h"
  rules:
    rrn:         { action: "mask", pattern: "keep_first_6" }
    phone_kr:    { action: "mask", pattern: "keep_last_4" }
    person_name: { action: "pseudonymize", prefix: "PERSON_" }
    email:       { action: "pseudonymize", prefix: "EMAIL_" }
    account_kr:  { action: "drop" }

```

## MCP 도구 명세

컨텍스트 토큰 낭비를 줄이고 최소 권한 원칙을 지키기 위해 4개 핵심 도구만 제공합니다.

| 도구명 | 설명 | 적용 보안 통제 | 
| ----- | ----- | ----- | 
| `kordb_list_catalog` | 접근 가능한 가상 뷰·테이블 목록과 한글 설명 조회 | `allow_views` 필터링, 원천 접속 정보 숨김 | 
| `kordb_describe_view` | 가상 뷰의 컬럼·타입·코멘트·PII 태그 조회 | `deny_columns` 자동 제외 | 
| `kordb_query` | DuckDB 가상화 엔진 기반 통합 `SELECT` 실행 | AST 방화벽 · 행/시간 제한 · PII 가명처리 · 비신뢰 경계 래핑 | 
| `kordb_propose_write` | 쓰기/DDL 쿼리의 Dry-run·Diff 승인 티켓 생성 | 즉시 실행 금지, 사람 승인 후 커밋 | 

## 아키텍처 개요

```
packages/
├── core/         # 설정 로더, OS 키체인·AES-256-GCM 볼트, 해시 체인 감사 로그
├── security/     # SQL AST 방화벽, RBAC 정책 엔진, 한국형 PII 마스킹·가명처리
├── federation/   # DuckDB 인프로세스 가상화 엔진, 멀티 DB 어댑터, 가상 뷰 로더
├── mcp/          # MCP 서버, 에이전트 도구 4종, `kordb setup` 자동 등록기
└── cli/          # CLI 진입점 (`init`, `secret`, `query`, `audit`, `setup`)
apps/
└── desktop/      # (Phase 2) 제로트러스트 DB 워크벤치 GUI (DBeaver 대체)

```

## 로드맵

| 단계 | 마일스톤 | 주요 내용 | 
| ----- | ----- | ----- | 
| **Phase 1** | 보안·가상화 코어 & MCP | DuckDB 멀티 DB 마운트(PG·MySQL·SQLite·Parquet/CSV), AST 방화벽, 한국형 PII 마스킹·가명처리, `kordb setup` MCP 서버 | 
| **Phase 2** | 제로트러스트 데스크톱 GUI | 통합 카탈로그 브라우저, 크로스 DB SQL 에디터, AI 쓰기 Diff 승인 카드, 마스킹/원본 토글 뷰어 | 
| **Phase 3** | 국내 실무·엔터프라이즈 확장 | Oracle·MSSQL·Tibero 어댑터, 팀 공유용 정책·시맨틱 카탈로그, 감사 로그 대시보드, 폐쇄망 원클릭 번들(Ollama 포함) | 

## 보안 정책 및 기여

* 취약점 제보는 공개 이슈 대신 저장소의 Security Policy(`https://github.com/EricSeokgon/kordb/security`)를 통해 보고해 주세요.

* Pull Request와 이슈 제안을 환영합니다. 자세한 기여 방법은 `./CONTRIBUTING.md`를 참고하세요.

## 라이선스

[MIT License](./LICENSE) — `EricSeokgon`
