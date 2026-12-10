# kordb 공식 MCP Registry 등록 & 오픈소스 런칭 가이드

`kordb`는 Zero-Dependency Core, 53개+ 자동화 보안·통합 테스트, npm Provenance 배포, Docker 크로스 DB E2E까지 검증된 상태입니다. 아래 체크리스트대로 공식 MCP Registry 등록과 커뮤니티 공개를 진행하세요.

---

## 1. 공식 MCP Registry 등록 (`server.json`)

저장소 루트의 `server.json`과 `.github/workflows/mcp-registry.yml`이 이미 공식 MCP Registry 스키마에 맞춰 준비되어 있습니다.

1. GitHub 저장소 **Actions → Publish to Official MCP Registry** 워크플로우로 이동합니다.
2. **Run workflow**를 클릭해 `v1.9.0` 이상의 태그에서 실행하거나, 로컬에서 직접 검증합니다:
   ```bash
   npx -y @ericseokgon/kordb --version
   npm run release:check
   ```
3. 등록 완료 후 `https://registry.modelcontextprotocol.io`에서 `io.github.EricSeokgon/kordb` 검색 결과를 확인합니다.

---

## 2. 30초 데모 GIF / 스크린샷 촬영 시나리오

1. `npx -y @ericseokgon/kordb ui` 실행 후 `http://127.0.0.1:4310` 열기
2. **통합 조회** 클릭 → MySQL·PostgreSQL·Parquet 가상 뷰 통합 결과 + 한국형 PII 마스킹/HMAC 가명처리 확인
3. **금지 컬럼(rrn)** 또는 **인젝션 테스트** 클릭 → SQL AST 방화벽 즉시 차단 + 감사 로그 대시보드 `BLOCKED` 카운트 상승 확인
4. **쓰기 Diff 제안** 클릭 → 우측 실시간 승인함 카드 표시 → **승인** 클릭 → SHA-256 해시 체인 무결성 검증 완료

---

## 3. 커뮤니티 런칭 포스트 템플릿

### GeekNews / 국내 개발자 커뮤니티 (한국어)

**제목:** `kordb – AI 에이전트를 사내 DB에 안전하게 연결하는 제로트러스트 멀티 DB 워크벤치 & MCP 엔진`

AI 에이전트(Claude Code, Cursor, Claude Desktop, 로컬 Ollama)에 사내 DB를 연결하려 할 때 가장 큰 장벽은 **자격증명 평문 노출, 프롬프트 인젝션으로 인한 DDL/DML 실행, 주민번호·연락처 같은 한국형 PII 유출**입니다.

`kordb`는 이 문제를 해결하기 위해 만든 MIT 오픈소스 제로트러스트 DB 워크벤치 & MCP 엔진입니다.

- **제로트러스트 자격증명**: `AES-256-GCM` 로컬 암호화 볼트(`vault://`), YAML 평문 비밀번호·SSH 키 원천 차단
- **SQL AST 방화벽 + 비용 가드 + 서킷 브레이커**: CTE 내부 DML 우회, `WHERE` 금지 컬럼 사이드채널, `CROSS JOIN`, AI 폭주 속도 제한 차단
- **한국형 PII 10종 보호**: 주민등록번호·휴대폰·사업자/법인등록번호·여권·운전면허·계좌 마스킹 + 세션 HMAC 가명처리
- **멀티 DB 가상화**: DuckDB 인프로세스 엔진으로 PostgreSQL·MySQL·SQLite·Oracle·MSSQL·Tibero·Parquet/CSV 통합 조인
- **실시간 Human-in-the-Loop**: MCP 쓰기 제안(`kordb_propose_write`) → SSE 브리지 → `kordb ui` 승인함 + SHA-256 해시 체인 감사 로그

`npx -y @ericseokgon/kordb demo`로 별도 DB 설치 없이 5초 만에 체험해 보실 수 있습니다.

- GitHub: https://github.com/EricSeokgon/kordb
- npm: https://www.npmjs.com/package/@ericseokgon/kordb

### Show HN / Reddit (`r/ClaudeAI`, `r/LocalLLaMA`) (English)

**Title:** `Show HN: kordb – Zero-Trust Multi-DB Virtualization & MCP Engine with Real-Time Write Approval`

Connecting Claude Code, Cursor, or local Ollama directly to production databases carries real risks: plaintext credentials in config files, indirect prompt injections triggering destructive SQL, and PII leaking to external LLMs.

I built **kordb** (MIT, zero-dependency core, Node.js + DuckDB + Tauri v2) as a local-first zero-trust gate between AI agents and enterprise databases:

- **SQL AST Firewall, Cost Guard & Circuit Breaker**: blocks stacked queries, CTE-hidden DML, `WHERE`-clause side-channel access to denied columns, `CROSS JOIN`s, and runaway agent loops.
- **Deterministic HMAC Pseudonymization & 10-Type PII Masking**: keeps `JOIN`/`GROUP BY` analytics intact without sending raw PII to external models.
- **Real-Time MCP ↔ Local UI Approval Bridge**: write proposals (`kordb_propose_write`) stream via SSE to `127.0.0.1` `kordb ui` for human diff approval and tamper-evident SHA-256 audit logging.
- **Full MCP Spec (`tools`, `resources`, `prompts`) + Air-Gapped Ollama NL2SQL**.

Try the zero-config federated demo in 5 seconds: `npx -y @ericseokgon/kordb demo`

- GitHub: https://github.com/EricSeokgon/kordb
- npm: https://www.npmjs.com/package/@ericseokgon/kordb
