#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};
use tauri::Manager;

struct ServerHandle {
    child: Mutex<Option<Child>>,
}

impl ServerHandle {
    fn new(child: Option<Child>) -> Self {
        Self {
            child: Mutex::new(child),
        }
    }

    fn stop(&self) {
        if let Some(mut child) = self
            .child
            .lock()
            .expect("server handle lock poisoned")
            .take()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// Ensure the Node process is always killed — even on crash or SIGKILL-induced Drop.
impl Drop for ServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn is_server_ready() -> bool {
    let mut stream = match TcpStream::connect("127.0.0.1:4444") {
        Ok(stream) => stream,
        Err(_) => return false,
    };

    let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(300)));

    if stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:4444\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }

    let mut response = String::new();
    if stream.read_to_string(&mut response).is_err() {
        return false;
    }

    response.starts_with("HTTP/1.1 200") || response.starts_with("HTTP/1.0 200")
}

fn wait_for_server(timeout: Duration) -> bool {
    let started = Instant::now();
    while started.elapsed() < timeout {
        if is_server_ready() {
            return true;
        }
        thread::sleep(Duration::from_millis(250));
    }
    false
}

fn candidate_node_paths() -> Vec<PathBuf> {
    let mut candidates = Vec::new();
    let node_name = node_binary_name();

    if let Ok(path) = env::var("PATH") {
        for segment in env::split_paths(&path) {
            candidates.push(segment.join(node_name));
        }
    }

    #[cfg(target_os = "windows")]
    {
        if let Ok(program_files) = env::var("ProgramFiles") {
            candidates.push(PathBuf::from(&program_files).join("nodejs").join(node_name));
        }
        if let Ok(program_files_x86) = env::var("ProgramFiles(x86)") {
            candidates.push(
                PathBuf::from(&program_files_x86)
                    .join("nodejs")
                    .join(node_name),
            );
        }
        if let Ok(local_app_data) = env::var("LocalAppData") {
            candidates.push(
                PathBuf::from(&local_app_data)
                    .join("Programs")
                    .join("nodejs")
                    .join(node_name),
            );
        }
    }

    #[cfg(not(target_os = "windows"))]
    {
        candidates.push(PathBuf::from("/usr/local/node/bin/node"));
        candidates.push(PathBuf::from("/opt/homebrew/bin/node"));
        candidates.push(PathBuf::from("/usr/local/bin/node"));
    }

    candidates
}

fn node_binary_name() -> &'static str {
    if cfg!(target_os = "windows") {
        "node.exe"
    } else {
        "node"
    }
}

fn find_node_binary() -> Result<PathBuf, String> {
    // Check explicit paths first.
    for candidate in candidate_node_paths() {
        if candidate.exists() {
            return Ok(candidate);
        }
    }

    // Last resort: verify "node" resolves via PATH by actually running it.
    let reachable = Command::new(node_binary_name())
        .arg("--version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);

    if reachable {
        return Ok(PathBuf::from(node_binary_name()));
    }

    Err("Node.js not found. Install Node.js from https://nodejs.org or make sure it is on your PATH.".into())
}

fn dev_resource_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources")
}

fn runtime_resource_dir(app: &tauri::App) -> PathBuf {
    app.path()
        .resource_dir()
        .unwrap_or_else(|_| dev_resource_dir())
}

fn find_server_dir(app: &tauri::App) -> Result<PathBuf, String> {
    let dev_dir = dev_resource_dir().join("dhurandhar-backend");
    if dev_dir.exists() {
        return Ok(dev_dir);
    }

    let bundled_dir = runtime_resource_dir(app).join("dhurandhar-backend");
    if bundled_dir.exists() {
        return Ok(bundled_dir);
    }

    Err(format!(
        "Bundled backend not found. Expected {:?} or {:?}",
        dev_dir, bundled_dir
    ))
}

fn spawn_backend(app: &tauri::App) -> Result<Option<Child>, String> {
    if is_server_ready() {
        return Ok(None);
    }

    let server_dir = find_server_dir(app)?;

    // Prefer the bundled Node binary shipped inside the app resources.
    let bundled_node = server_dir.join("bin").join(node_binary_name());
    let node_binary = if bundled_node.exists() {
        bundled_node
    } else {
        find_node_binary()?
    };
    let server_script = server_dir.join("server.js");

    if !server_script.exists() {
        return Err(format!("Backend entrypoint missing at {:?}", server_script));
    }

    let child = Command::new(node_binary)
        .arg(&server_script)
        .current_dir(&server_dir)
        .stdout(Stdio::null())
        // In debug builds, let the Node server's stderr show in the terminal.
        .stderr(if cfg!(debug_assertions) {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .map_err(|error| format!("Failed to start backend server: {error}"))?;

    if !wait_for_server(Duration::from_secs(10)) {
        return Err("Backend server did not become ready on http://127.0.0.1:4444".into());
    }

    Ok(Some(child))
}

/// Show a native error alert and exit.  Never returns.
fn show_error_and_quit(title: &str, message: &str) -> ! {
    eprintln!("[Dhurandhar] {title}: {message}");

    #[cfg(target_os = "macos")]
    {
        let script = format!(
            "display alert \"{t}\" message \"{m}\" as critical",
            t = title.replace('"', "'"),
            m = message.replace('"', "'"),
        );
        let _ = Command::new("osascript").arg("-e").arg(&script).status();
    }

    #[cfg(target_os = "windows")]
    {
        let ps_cmd = format!(
            "[void][System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms'); \
             [System.Windows.Forms.MessageBox]::Show('{m}','{t}','OK','Error')",
            m = message.replace('\'', "`'"),
            t = title.replace('\'', "`'"),
        );
        let _ = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps_cmd])
            .status();
    }

    std::process::exit(1)
}

/// Open a native folder picker dialog and return the selected absolute path.
/// Uses osascript on macOS, powershell on Windows.
#[tauri::command]
fn open_folder_dialog() -> Result<Option<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let output = std::process::Command::new("osascript")
            .arg("-e")
            .arg("POSIX path of (choose folder with prompt \"Select Project Folder\")")
            .output()
            .map_err(|e| e.to_string())?;

        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            // Remove trailing slash that osascript adds
            let path = path.trim_end_matches('/').to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        return Ok(None); // user cancelled
    }

    #[cfg(target_os = "windows")]
    {
        let ps = r#"
Add-Type -AssemblyName System.Windows.Forms
$d = New-Object System.Windows.Forms.FolderBrowserDialog
$d.Description = 'Select Project Folder'
$d.ShowNewFolderButton = $false
if ($d.ShowDialog() -eq 'OK') { $d.SelectedPath } else { '' }
"#;
        let output = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps])
            .output()
            .map_err(|e| e.to_string())?;

        if output.status.success() {
            let path = String::from_utf8_lossy(&output.stdout).trim().to_string();
            return Ok(if path.is_empty() { None } else { Some(path) });
        }
        return Ok(None);
    }

    #[allow(unreachable_code)]
    Ok(None)
}

/// Open a native folder picker dialog and return one or more selected absolute paths.
#[tauri::command]
fn open_folders_dialog() -> Result<Vec<String>, String> {
    #[cfg(target_os = "macos")]
    {
        let script = r#"
set selectedFolders to choose folder with prompt "Select Project Folders" with multiple selections allowed
set output to ""
repeat with f in selectedFolders
    set output to output & POSIX path of f & linefeed
end repeat
return output
"#;
        let output = std::process::Command::new("osascript")
            .arg("-e")
            .arg(script)
            .output()
            .map_err(|e| e.to_string())?;

        if output.status.success() {
            let paths = String::from_utf8_lossy(&output.stdout)
                .lines()
                .map(|p| p.trim().trim_end_matches('/').to_string())
                .filter(|p| !p.is_empty())
                .collect::<Vec<String>>();
            return Ok(paths);
        }
        return Ok(Vec::new());
    }

    #[cfg(target_os = "windows")]
    {
        return Ok(open_folder_dialog()?.into_iter().collect());
    }

    #[allow(unreachable_code)]
    Ok(Vec::new())
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            open_folder_dialog,
            open_folders_dialog
        ])
        .setup(|app| {
            match spawn_backend(app) {
                Ok(child) => {
                    app.manage(Arc::new(ServerHandle::new(child)));
                }
                Err(e) => {
                    show_error_and_quit("Startup Error", &e);
                }
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::CloseRequested { .. } = event {
                let state = window.app_handle().state::<Arc<ServerHandle>>();
                state.stop();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
