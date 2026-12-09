# kordb 실전 크로스 DB 연합 테스트 환경 (Docker)

PostgreSQL(주문) + MySQL(고객) + 로컬 CSV(부서 목표)를 한 번에 띄워 `kordb`의 DuckDB 크로스 DB 조인과 한국형 PII 가명처리를 직접 검증할 수 있는 테스트 베드입니다.

## 실행 방법

1. **샘플 DB 컨테이너 기동**
   ```bash
   cd examples/federated-docker
   docker compose up -d
   ```

2. **DuckDB 드라이버 설치 및 볼트 자격증명 등록 (평문 저장 없음)**
   ```bash
   cd ../..
   npm install @duckdb/node-api
   node packages/cli/bin/kordb.mjs secret set demo_pg_ro --user pg_ro
   node packages/cli/bin/kordb.mjs secret set demo_mysql_ro --user my_ro
   ```
   *(기본 비밀번호: PG `kordb_demo_pg_pw`, MySQL `kordb_demo_my_pw`)*

3. **컨테이너 정리**
   ```bash
   cd examples/federated-docker
   docker compose down -v
   ```
