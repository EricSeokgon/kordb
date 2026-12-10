# kordb 실전 크로스 DB 연합 테스트 환경 (Docker)

PostgreSQL(주문) + MySQL(고객) + 로컬 CSV(부서 목표)를 한 번에 띄워 `kordb`의 DuckDB 크로스 DB 조인과 한국형 PII 가명처리를 직접 검증할 수 있는 테스트 베드입니다.

## 원클릭 라이브 검증 (Windows `cmd` / Linux / macOS)

1. **드라이런 사전 점검 (Docker 없이도 카탈로그 보안·마운트 구문·RBAC 확인)**
   ```bash
   npm run test:docker-dry
   ```

2. **샘플 DB 컨테이너 기동 및 실전 3중 조인 라이브 검증**
   ```bash
   cd examples/federated-docker
   docker compose up -d
   cd ../..
   npm install --no-save @duckdb/node-api
   npm run test:docker-live
   ```

3. **로컬 암호화 볼트 등록 후 `kordb ui`에서 직접 체험 (평문 저장 없음)**
   ```bash
   node packages/cli/bin/kordb.mjs secret set demo_pg_ro --user kordb_pg_ro
   node packages/cli/bin/kordb.mjs secret set demo_mysql_ro --user my_ro
   ```
   *(기본 비밀번호: PG `kordb_demo_pg_pw`, MySQL `kordb_demo_my_pw`)*

4. **컨테이너 정리**
   ```bash
   cd examples/federated-docker
   docker compose down -v
   ```
