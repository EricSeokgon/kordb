# kordb Desktop (Tauri v2)

`kordb ui` 로컬 제로트러스트 워크벤치 엔진(`127.0.0.1`)을 네이티브 데스크톱 앱(`.exe` / `.msi` / `.dmg` / `.AppImage`)으로 실행하는 Tauri v2 셸입니다.

## 보안 설계
- **Loopback 전용 통신**: 로컬 `kordb ui` 사이드카를 `127.0.0.1`에만 바인딩하고 `KORDB_OFFLINE=1`을 기본 적용합니다.
- **최소 권한 Capability**: `src-tauri/capabilities/default.json`에 `core:default`만 허용하며 불필요한 OS 셸/파일시스템 권한을 열지 않습니다.
- **종료 시 자동 정리**: 앱 종료(`RunEvent::Exit`) 시 실행한 로컬 `kordb ui` 자식 프로세스를 즉시 종료합니다.

## 사전 요구사항
- Node.js 18+
- Rust Toolchain (`rustup`)
- Windows: Microsoft Edge WebView2 + Visual Studio C++ Build Tools

## 실행 및 빌드

```bash
cd apps/desktop
npm install
npm run tauri:dev    # 개발 모드 (로컬 kordb ui 자동 부팅)
npm run tauri:build  # 배포용 네이티브 인스톨러 빌드
```
