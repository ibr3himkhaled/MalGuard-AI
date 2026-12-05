//! MalGuard desktop host.
//!
//! Owns exactly one thing: the packaged FastAPI backend's lifecycle. It
//! resolves the user-data directory, starts `MalGuardBackend.exe` on a fresh
//! loopback port, waits for a real readiness response, then points the window
//! at it. On exit it asks the backend to drain, waits, and only then kills the
//! process tree.
//!
//! The window loads the SPA *from the backend* so cookies, CSRF and relative
//! API paths stay same-origin. There is no IPC bridge and no remote navigation
//! surface: the webview has no Tauri commands to call.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindowBuilder};

const APP_NAME: &str = "MalGuard";
const BACKEND_EXE: &str = "MalGuardBackend.exe";
const BIG_MODEL: &str = "random_forest_v1.0.joblib";
const READY_TIMEOUT: Duration = Duration::from_secs(180);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(45);

struct DesktopState {
    child: Mutex<Option<Child>>,
    base_url: String,
    token: String,
    #[cfg(windows)]
    job: isize,
}

#[cfg(windows)]
mod winjob {
    use std::ffi::c_void;
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
        SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE,
    };

    /// A job whose handle closing terminates every process still in it. This is
    /// what prevents orphaned Python/Java workers when the desktop process exits
    /// or crashes: workers inherit the backend's job membership.
    pub fn create() -> isize {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job as isize == 0 {
                return 0;
            }
            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                return 0;
            }
            job as isize
        }
    }

    pub fn assign(job: isize, pid: u32) -> bool {
        if job == 0 {
            return false;
        }
        unsafe {
            let process = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if process as isize == 0 {
                return false;
            }
            let ok = AssignProcessToJobObject(job as _, process);
            CloseHandle(process);
            ok != 0
        }
    }

    pub fn close(job: isize) {
        if job != 0 {
            unsafe {
                CloseHandle(job as _);
            }
        }
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

fn log_line(app_dir: &Path, message: &str) {
    let dir = app_dir.join("logs");
    let _ = fs::create_dir_all(&dir);
    if let Ok(mut file) = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("desktop.log"))
    {
        let _ = writeln!(file, "{} {}", now_ms(), message);
    }
}

fn random_hex(bytes: usize) -> String {
    use rand::RngCore;
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn local_app_data() -> PathBuf {
    match std::env::var_os("LOCALAPPDATA") {
        Some(root) => PathBuf::from(root).join(APP_NAME),
        None => std::env::temp_dir().join(APP_NAME),
    }
}

fn install_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Repository root when running the shell from `cargo run` / `tauri dev`.
/// Release builds must not embed or trust the build machine's source path.
#[cfg(debug_assertions)]
fn dev_root() -> Option<PathBuf> {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest.parent().map(Path::to_path_buf)
}

#[cfg(not(debug_assertions))]
fn dev_root() -> Option<PathBuf> {
    None
}

/// NSIS's datablock holds the whole payload in 31-bit offsets, so the raw
/// payload must stay under ~2 GB. The production forest is shipped gzipped and
/// expanded once, before the first launch, so the bytes on disk stay identical.
fn unpack_big_model(models: &Path) -> std::io::Result<()> {
    let archive = models.join(format!("{BIG_MODEL}.gz"));
    if !archive.is_file() {
        return Ok(());
    }
    let target = models.join(BIG_MODEL);
    let temp = models.join(format!("{BIG_MODEL}.unpacking"));
    let mut decoder = flate2::read::GzDecoder::new(std::io::BufReader::new(fs::File::open(
        &archive,
    )?));
    let mut output = fs::File::create(&temp)?;
    std::io::copy(&mut decoder, &mut output)?;
    output.sync_all()?;
    drop(output);

    if target.exists() {
        fs::remove_file(&target)?;
    }
    fs::rename(&temp, &target)?;
    fs::remove_file(&archive)?;
    Ok(())
}

fn ensure_dirs(data_dir: &Path) -> std::io::Result<()> {
    for dir in [
        "database",
        "storage/uploads",
        "storage/retained-samples",
        "storage/quarantine",
        "models",
        "logs",
        "reports",
        "temp",
        "config",
    ] {
        fs::create_dir_all(data_dir.join(dir))?;
    }
    Ok(())
}

fn read_or_create_secret(config_dir: &Path) -> std::io::Result<String> {
    let path = config_dir.join("secret.key");
    if let Ok(existing) = fs::read_to_string(&path) {
        let trimmed = existing.trim().to_string();
        if trimmed.len() >= 32 {
            return Ok(trimmed);
        }
    }
    let secret = random_hex(48);
    fs::write(&path, &secret)?;
    Ok(secret)
}

fn pick_port() -> std::io::Result<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

fn resolve_backend(root: &Path, install: &Path) -> Option<(PathBuf, bool)> {
    if let Some(exe) = std::env::var_os("MALGUARD_BACKEND_EXE") {
        return Some((PathBuf::from(exe), false));
    }
    for candidate in [
        install.join("backend").join(BACKEND_EXE),
        install.join(BACKEND_EXE),
    ] {
        if candidate.is_file() {
            return Some((candidate, false));
        }
    }
    // Development fallback: run the same entry point from the source tree.
    let entry = root.join("packaging").join("backend_entry.py");
    let python = root.join(".venv").join("Scripts").join("python.exe");
    if entry.is_file() && python.is_file() {
        return Some((python, true));
    }
    None
}

fn tcp_request(port: u16, request: &str, timeout: Duration) -> Option<String> {
    let mut stream = TcpStream::connect_timeout(
        &format!("127.0.0.1:{port}").parse().ok()?,
        timeout,
    )
    .ok()?;
    stream.set_read_timeout(Some(timeout)).ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    stream.write_all(request.as_bytes()).ok()?;
    let mut response = String::new();
    stream.read_to_string(&mut response).ok()?;
    Some(response)
}

fn health_ok(port: u16) -> bool {
    let request = format!(
        "GET /api/v1/health/live HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
    );
    tcp_request(port, &request, Duration::from_secs(3))
        .map(|r| r.starts_with("HTTP/1.1 200") || r.starts_with("HTTP/1.0 200"))
        .unwrap_or(false)
}

fn request_shutdown(port: u16, token: &str) {
    let request = format!(
        "POST /__desktop/shutdown HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-MalGuard-Desktop-Token: {token}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    );
    let _ = tcp_request(port, &request, Duration::from_secs(5));
}

fn tail(path: &Path, lines: usize) -> String {
    match fs::read_to_string(path) {
        Ok(text) => {
            let all: Vec<&str> = text.lines().collect();
            all[all.len().saturating_sub(lines)..].join("\n")
        }
        Err(_) => String::new(),
    }
}

fn start_backend(app: tauri::AppHandle) {
    let state = app.state::<DesktopState>();
    let port: u16 = state
        .base_url
        .rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or(0);

    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if health_ok(port) {
            let window = match app.get_webview_window("main") {
                Some(w) => w,
                None => return,
            };
            let target = format!("{}", state.base_url);
            let _ = window.eval(&format!(
                "window.location.replace('{}');",
                target.replace('\'', "")
            ));
            log_line(&local_app_data(), &format!("backend ready at {target}"));
            return;
        }

        // If the child already exited there is no point waiting out the timeout.
        let exited = {
            let mut guard = state.child.lock().unwrap();
            match guard.as_mut() {
                Some(child) => matches!(child.try_wait(), Ok(Some(_))),
                None => true,
            }
        };
        if exited {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    let data = local_app_data();
    let detail = tail(&data.join("logs").join("backend.err.log"), 40);
    log_line(&data, &format!("backend failed to become ready: {detail}"));
    if let Some(window) = app.get_webview_window("main") {
        let message = if detail.is_empty() {
            "The local backend did not become ready in time.".to_string()
        } else {
            detail
        };
        let escaped = message
            .replace('\\', "\\\\")
            .replace('\'', "\\'")
            .replace('\n', "\\n");
        let _ = window.eval(&format!(
            "window.__malguardShowError && window.__malguardShowError('{}');",
            escaped
        ));
    }
}

fn shutdown(app: &tauri::AppHandle) {
    let state = app.state::<DesktopState>();
    let port: u16 = state
        .base_url
        .rsplit(':')
        .next()
        .and_then(|p| p.trim_end_matches('/').parse().ok())
        .unwrap_or(0);
    request_shutdown(port, &state.token);

    let child = state.child.lock().unwrap().take();
    if let Some(mut child) = child {
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(250));
                }
                _ => break,
            }
        }
        if matches!(child.try_wait(), Ok(None)) {
            log_line(&local_app_data(), "backend did not drain; terminating tree");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                let _ = Command::new("taskkill")
                    .args(["/PID", &child.id().to_string(), "/T", "/F"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .status();
            }
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    #[cfg(windows)]
    winjob::close(state.job);
    log_line(&local_app_data(), "desktop host exited");
}

pub fn run() {
    tauri::Builder::default()
        .setup(|app| {
            let data_dir = local_app_data();
            let install = install_dir();
            let root = dev_root().unwrap_or_else(|| install.clone());
            fs::create_dir_all(&data_dir)?;
            ensure_dirs(&data_dir)?;

            let secret = read_or_create_secret(&data_dir.join("config"))?;
            let token = random_hex(32);
            let port = pick_port()?;
            let base_url = format!("http://127.0.0.1:{port}");

            let models = if install.join("models").is_dir() {
                install.join("models")
            } else if root.join("models").is_dir() {
                root.join("models")
            } else {
                data_dir.join("models")
            };
            if let Err(error) = unpack_big_model(&models) {
                log_line(&data_dir, &format!("could not unpack {BIG_MODEL}: {error}"));
                return Err(format!("could not unpack bundled model: {error}").into());
            }
            let datasets = if install.join("datasets").is_dir() {
                install.join("datasets")
            } else if root.join("datasets").is_dir() {
                root.join("datasets")
            } else {
                data_dir.join("dataset")
            };
            fs::create_dir_all(&datasets)?;

            let (program, from_source) = resolve_backend(&root, &install).ok_or_else(|| {
                format!(
                    "{} was not found next to the application. Reinstall MalGuard.",
                    BACKEND_EXE
                )
            })?;

            let log_dir = data_dir.join("logs");
            let stdout = OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_dir.join("backend.out.log"))?;
            let stderr = OpenOptions::new()
                .create(true)
                .append(true)
                .open(log_dir.join("backend.err.log"))?;

            let mut command = Command::new(&program);
            if from_source {
                command.arg(root.join("packaging").join("backend_entry.py"));
            }
            let backend_dir = program
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_else(|| install.clone());
            command
                .arg("--host")
                .arg("127.0.0.1")
                .arg("--port")
                .arg(port.to_string())
                .current_dir(if from_source { root.clone() } else { backend_dir })
                .env("MALGUARD_ENV", "development")
                .env("MALGUARD_DEBUG", "false")
                .env("MALGUARD_HOST", "127.0.0.1")
                .env("MALGUARD_PORT", port.to_string())
                .env("MALGUARD_SECRET_KEY", &secret)
                .env("MALGUARD_DESKTOP_TOKEN", &token)
                .env("MALGUARD_DATABASE_URL", "")
                .env("MALGUARD_DATA_DIR", data_dir.join("database"))
                .env("MALGUARD_UPLOAD_DIR", data_dir.join("storage").join("uploads"))
                .env(
                    "MALGUARD_QUARANTINE_DIR",
                    data_dir.join("storage").join("quarantine"),
                )
                .env(
                    "MALGUARD_RETENTION_DIR",
                    data_dir.join("storage").join("retained-samples"),
                )
                .env("MALGUARD_MODEL_DIR", &models)
                .env("MALGUARD_DATASET_DIR", &datasets)
                .env("MALGUARD_REPORT_DIR", data_dir.join("reports"))
                .env("MALGUARD_LOG_FILE", data_dir.join("logs").join("backend.log"))
                .env("MALGUARD_WORKER_CWD", data_dir.join("temp"))
                .env("MALGUARD_LOG_LEVEL", "INFO")
                .env("MALGUARD_COOKIE_SECURE", "false")
                .env(
                    "MALGUARD_CORS_ALLOWED_ORIGINS",
                    format!("http://127.0.0.1:{port}"),
                )
                .env("MALGUARD_ENABLE_OPENAPI", "false")
                .env("MALGUARD_ENABLE_FIRST_RUN_SETUP", "true")
                .env("MALGUARD_MAX_CONCURRENT_ANALYSES", "2")
                .stdin(Stdio::null())
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr));

            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                const CREATE_NO_WINDOW: u32 = 0x0800_0000;
                const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
                command.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP);
            }

            let child = command.spawn().map_err(|e| {
                format!("could not start {}: {e}", program.display())
            })?;
            let pid = child.id();

            #[cfg(windows)]
            let job = {
                let job = winjob::create();
                if job != 0 && !winjob::assign(job, pid) {
                    log_line(&data_dir, "warning: could not assign backend to job object");
                }
                job
            };

            app.manage(DesktopState {
                child: Mutex::new(Some(child)),
                base_url: base_url.clone(),
                token,
                #[cfg(windows)]
                job,
            });

            log_line(
                &data_dir,
                &format!("started backend pid={pid} {base_url} (source={from_source})"),
            );

            let _window = WebviewWindowBuilder::new(
                app,
                "main",
                WebviewUrl::App("index.html".into()),
            )
            .title("MalGuard")
            .inner_size(1440.0, 900.0)
            .min_inner_size(1100.0, 700.0)
            .build()?;

            let handle = app.handle().clone();
            std::thread::spawn(move || start_backend(handle));
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("failed to build MalGuard desktop")
        .run(|app_handle, event| {
            if let RunEvent::Exit = event {
                shutdown(app_handle);
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_big_model_and_removes_archive() {
        use std::io::Write;

        let dir = std::env::temp_dir().join(format!("malguard-model-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let archive = dir.join(format!("{BIG_MODEL}.gz"));
        let mut encoder = flate2::write::GzEncoder::new(
            fs::File::create(&archive).unwrap(),
            flate2::Compression::default(),
        );
        encoder.write_all(b"abcdef").unwrap();
        encoder.finish().unwrap();

        unpack_big_model(&dir).unwrap();

        assert_eq!(fs::read(dir.join(BIG_MODEL)).unwrap(), b"abcdef");
        assert!(!archive.exists());
        fs::remove_dir_all(&dir).unwrap();
    }
}
