#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::net::TcpStream;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::Duration;
use tauri::{Manager, RunEvent};

struct SidecarState(Mutex<Option<Child>>);

fn wait_for_loopback(port: u16, attempts: usize) -> bool {
    let addr = format!("127.0.0.1:{}", port);
    for _ in 0..attempts {
        if TcpStream::connect(&addr).is_ok() {
            return true;
        }
        thread::sleep(Duration::from_millis(120));
    }
    false
}

fn spawn_kordb_ui(port: u16) -> Option<Child> {
    let cli_path = std::env::var("KORDB_CLI_PATH")
        .unwrap_or_else(|_| "../../packages/cli/bin/kordb.mjs".to_string());

    Command::new("node")
        .arg(cli_path)
        .arg("ui")
        .arg("--port")
        .arg(port.to_string())
        .env("KORDB_OFFLINE", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

fn main() {
    let port: u16 = std::env::var("KORDB_UI_PORT")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(4310);

    let sidecar = if wait_for_loopback(port, 2) {
        None
    } else {
        let child = spawn_kordb_ui(port);
        let _ = wait_for_loopback(port, 30);
        child
    };

    let app = tauri::Builder::default()
        .manage(SidecarState(Mutex::new(sidecar)))
        .setup(move |app| {
            if let Some(window) = app.get_webview_window("main") {
                let target = format!("http://127.0.0.1:{}", port);
                if let Ok(url) = target.parse() {
                    let _ = window.navigate(url);
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build kordb desktop application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            if let Some(state) = app_handle.try_state::<SidecarState>() {
                if let Ok(mut guard) = state.0.lock() {
                    if let Some(mut child) = guard.take() {
                        let _ = child.kill();
                    }
                }
            }
        }
    });
}
