//! Windows 11 proxy core process manager (`sing-box.exe` + `xray.exe`) with Job Objects and RAM-only logging.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::Value;
use twine_core::builder::ExecutionPlan;
use twine_core::runtime::{CoreRunner, CoreState};
use twine_core::telemetry::{LogRingBuffer, LogSource};

use crate::error::WinError;
use crate::job::WinJobObject;

/// Win32 process creation flag preventing console windows from flashing on screen.
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Maximum single log line length buffered in RAM from core `stdout`/`stderr`.
const MAX_LOG_LINE_BYTES: usize = 8 * 1024;

static COMPILE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Compiles a `sing-box` headless rule-set JSON source (`version: 3`) into a binary `.srs` file
/// via `sing-box.exe rule-set compile -o <tmp.srs> stdin` and atomically renames it to `output_path`.
pub fn compile_ruleset_srs(
    cores_dir: &Path,
    source_json: &Value,
    output_path: &Path,
) -> Result<(), WinError> {
    let exe_path = cores_dir.join("sing-box.exe");
    if !exe_path.is_file() {
        return Err(WinError::MissingBinary { path: exe_path });
    }
    let parent = output_path.parent().ok_or_else(|| {
        WinError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "rule-set output path has no parent directory",
        ))
    })?;
    fs::create_dir_all(parent)?;

    let seq = COMPILE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let stem = output_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("ruleset");
    let tmp_path = parent.join(format!("{stem}.{}.{seq}.tmp.srs", std::process::id()));
    let payload = serde_json::to_vec(source_json)?;

    let mut child = Command::new(&exe_path)
        .args(["rule-set", "compile", "-o"])
        .arg(&tmp_path)
        .arg("stdin")
        .current_dir(cores_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let writer_handle = child.stdin.take().map(|mut stdin| {
        thread::spawn(move || {
            let _ = stdin.write_all(&payload);
            let _ = stdin.flush();
        })
    });

    let output = child.wait_with_output()?;
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    if !output.status.success() {
        let _ = fs::remove_file(&tmp_path);
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        let details = if stderr.is_empty() { stdout } else { stderr };
        return Err(WinError::Io(std::io::Error::other(format!(
            "sing-box rule-set compile failed: {details}"
        ))));
    }

    let head = fs::read(&tmp_path)?;
    if head.len() < 4 || &head[..3] != b"SRS" {
        let _ = fs::remove_file(&tmp_path);
        return Err(WinError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "compiled .srs file has invalid magic header",
        )));
    }
    if let Err(err) = fs::rename(&tmp_path, output_path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(WinError::Io(err));
    }
    Ok(())
}

/// Reserves an available ephemeral TCP port on `127.0.0.1`.
pub fn reserve_free_port() -> Result<u16, WinError> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let port = listener.local_addr()?.port();
    drop(listener);
    Ok(port)
}

/// Reserves `count` distinct ephemeral TCP ports on `127.0.0.1`, returning the held
/// [`TcpListener`] guards so no other process can steal a port before dropping them right before spawn.
pub fn reserve_free_port_guards(count: usize) -> Result<Vec<(u16, TcpListener)>, WinError> {
    let mut guards = Vec::with_capacity(count);
    for _ in 0..count {
        let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        guards.push((port, listener));
    }
    Ok(guards)
}

/// Core binary kind for in-memory config validation (`sing-box check` / `xray run -test`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoreKind {
    /// Validate via `sing-box.exe check -c stdin`.
    SingBox,
    /// Validate via `xray.exe run -test -config stdin:`.
    Xray,
}

/// Validates a JSON config string directly via `stdin` using the real core binary (zero disk writes).
pub fn validate_core_config(
    cores_dir: &std::path::Path,
    kind: CoreKind,
    json_payload: &str,
) -> Result<String, WinError> {
    let (exe_name, args): (&str, &[&str]) = match kind {
        CoreKind::SingBox => ("sing-box.exe", &["check", "-c", "stdin"]),
        CoreKind::Xray => ("xray.exe", &["run", "-test", "-config", "stdin:"]),
    };
    let exe_path = cores_dir.join(exe_name);
    if !exe_path.is_file() {
        return Err(WinError::MissingBinary { path: exe_path });
    }

    let mut child = Command::new(&exe_path)
        .args(args)
        .current_dir(cores_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    // Write stdin on a dedicated thread while draining stdout/stderr concurrently
    // so large configs can never deadlock on anonymous pipe buffers.
    let writer_handle = child.stdin.take().map(|mut stdin| {
        let bytes = json_payload.to_owned().into_bytes();
        thread::spawn(move || {
            let _ = stdin.write_all(&bytes);
            let _ = stdin.flush();
        })
    });

    let output = child.wait_with_output()?;
    if let Some(h) = writer_handle {
        let _ = h.join();
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    if output.status.success() {
        Ok(if stdout.is_empty() {
            format!("{exe_name}: Configuration OK (exit 0)")
        } else {
            stdout
        })
    } else {
        let details = if stderr.is_empty() { stdout } else { stderr };
        Err(WinError::Io(std::io::Error::other(format!(
            "{exe_name} validation failed: {details}"
        ))))
    }
}

type LogNotifyCallback = Arc<dyn Fn() + Send + Sync>;

struct RunnerInner {
    state: CoreState,
    job: Option<WinJobObject>,
    singbox: Option<Child>,
    xray: Option<Child>,
}

/// Manages `sing-box.exe` and `xray.exe` child processes on Windows 11.
///
/// - Zero console window flashes (`CREATE_NO_WINDOW`)
/// - Guaranteed termination on exit/crash via [`WinJobObject`]
/// - Configs delivered over `stdin` directly from RAM (zero runtime config writes on SSD)
/// - `stdout`/`stderr` streamed strictly into [`LogRingBuffer`] in RAM
pub struct WinCoreRunner {
    cores_dir: PathBuf,
    xray_asset_dir: Option<PathBuf>,
    logs: Arc<Mutex<LogRingBuffer>>,
    on_log: Option<LogNotifyCallback>,
    inner: Mutex<RunnerInner>,
}

impl WinCoreRunner {
    /// Creates a new [`WinCoreRunner`] using binaries in `cores_dir` and streaming logs into `logs`.
    #[must_use]
    pub fn new(
        cores_dir: PathBuf,
        logs: Arc<Mutex<LogRingBuffer>>,
        on_log: Option<LogNotifyCallback>,
    ) -> Self {
        Self {
            cores_dir,
            xray_asset_dir: None,
            logs,
            on_log,
            inner: Mutex::new(RunnerInner {
                state: CoreState::Stopped,
                job: None,
                singbox: None,
                xray: None,
            }),
        }
    }

    /// Configures an override directory passed via `XRAY_LOCATION_ASSET` when both
    /// `geosite.dat` and `geoip.dat` exist there (enabling full downloaded databases in pure Xray mode).
    #[must_use]
    pub fn with_xray_asset_dir(mut self, dir: PathBuf) -> Self {
        self.xray_asset_dir = Some(dir);
        self
    }

    /// Returns the resolved path to `xray.exe` (useful for exact `process_path` TUN anti-loop).
    #[must_use]
    pub fn xray_exe_path(&self) -> PathBuf {
        self.cores_dir.join("xray.exe")
    }

    /// Returns the resolved path to `sing-box.exe`.
    #[must_use]
    pub fn singbox_exe_path(&self) -> PathBuf {
        self.cores_dir.join("sing-box.exe")
    }

    fn push_log(&self, source: LogSource, msg: impl Into<String>) {
        if let Ok(mut buf) = self.logs.lock() {
            buf.push(source, msg);
        }
        if let Some(cb) = &self.on_log {
            cb();
        }
    }

    fn spawn_core(
        &self,
        exe_path: PathBuf,
        args: &[&str],
        config: &Value,
        source: LogSource,
        job: &WinJobObject,
    ) -> Result<Child, WinError> {
        if !exe_path.is_file() {
            return Err(WinError::MissingBinary { path: exe_path });
        }

        let payload = serde_json::to_vec(config)?;
        let mut cmd = Command::new(&exe_path);
        cmd.args(args)
            .current_dir(&self.cores_dir)
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if source == LogSource::Xray
            && let Some(asset_dir) = &self.xray_asset_dir
            && asset_dir.join("geosite.dat").is_file()
            && asset_dir.join("geoip.dat").is_file()
        {
            cmd.env("XRAY_LOCATION_ASSET", asset_dir);
        }
        let mut child = cmd.spawn()?;

        if let Err(err) = job.assign_child(&child) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err);
        }

        // Start stdout/stderr readers BEFORE writing stdin so a verbose core cannot deadlock
        // on full pipe buffers when receiving a large JSON configuration.
        if let Some(stdout) = child.stdout.take() {
            spawn_pipe_reader(stdout, source, Arc::clone(&self.logs), self.on_log.clone());
        }
        if let Some(stderr) = child.stderr.take() {
            spawn_pipe_reader(stderr, source, Arc::clone(&self.logs), self.on_log.clone());
        }

        if let Some(mut stdin) = child.stdin.take() {
            let _ = thread::Builder::new()
                .name("twine-core-stdin".to_owned())
                .spawn(move || {
                    let _ = stdin.write_all(&payload);
                    let _ = stdin.flush();
                    // Dropping `stdin` closes the pipe so the core sees EOF immediately.
                });
        }

        Ok(child)
    }

    fn stop_locked(inner: &mut RunnerInner) {
        inner.state = CoreState::Stopping;
        if let Some(mut sb) = inner.singbox.take() {
            let _ = sb.kill();
            let _ = sb.wait();
        }
        if let Some(mut xr) = inner.xray.take() {
            let _ = xr.kill();
            let _ = xr.wait();
        }
        // Dropping the Job Object guarantees any remaining descendant processes are terminated.
        inner.job = None;
        inner.state = CoreState::Stopped;
    }
}

impl CoreRunner for WinCoreRunner {
    type Error = WinError;

    fn start(&self, plan: &ExecutionPlan) -> Result<(), Self::Error> {
        let mut inner = self.inner.lock().expect("WinCoreRunner mutex poisoned");
        Self::stop_locked(&mut inner);
        inner.state = CoreState::Starting;

        let job = WinJobObject::new_kill_on_close()?;

        let start_result: Result<(), WinError> = (|| {
            match plan {
                ExecutionPlan::SingBoxOnly {
                    singbox_config,
                    clash_api,
                } => {
                    self.push_log(LogSource::App, "Starting sing-box (standalone)...");
                    let mut sb = self.spawn_core(
                        self.singbox_exe_path(),
                        &["run", "-c", "stdin"],
                        singbox_config,
                        LogSource::SingBox,
                        &job,
                    )?;
                    wait_for_port("sing-box", &mut sb, clash_api.port, Duration::from_secs(5))?;
                    inner.singbox = Some(sb);
                }
                ExecutionPlan::Tandem {
                    singbox_config,
                    xray_config,
                    tandem_socks,
                    clash_api,
                } => {
                    self.push_log(
                        LogSource::App,
                        format!(
                            "Starting tandem: xray (127.0.0.1:{}) -> sing-box...",
                            tandem_socks.port
                        ),
                    );
                    let mut xr = self.spawn_core(
                        self.xray_exe_path(),
                        &["run", "-config", "stdin:"],
                        xray_config,
                        LogSource::Xray,
                        &job,
                    )?;
                    wait_for_port("xray", &mut xr, tandem_socks.port, Duration::from_secs(5))?;
                    inner.xray = Some(xr);

                    let mut sb = self.spawn_core(
                        self.singbox_exe_path(),
                        &["run", "-c", "stdin"],
                        singbox_config,
                        LogSource::SingBox,
                        &job,
                    )?;
                    wait_for_port("sing-box", &mut sb, clash_api.port, Duration::from_secs(5))?;
                    inner.singbox = Some(sb);
                }
                ExecutionPlan::XrayOnly { xray_config } => {
                    self.push_log(LogSource::App, "Starting Xray-core (standalone)...");
                    let probe_port = xray_config["inbounds"][0]["port"]
                        .as_u64()
                        .and_then(|p| u16::try_from(p).ok())
                        .unwrap_or(2080);
                    let mut xr = self.spawn_core(
                        self.xray_exe_path(),
                        &["run", "-config", "stdin:"],
                        xray_config,
                        LogSource::Xray,
                        &job,
                    )?;
                    wait_for_port("xray", &mut xr, probe_port, Duration::from_secs(5))?;
                    inner.xray = Some(xr);
                }
            }
            Ok(())
        })();

        if let Err(err) = start_result {
            inner.job = Some(job);
            Self::stop_locked(&mut inner);
            return Err(err);
        }

        inner.job = Some(job);
        inner.state = CoreState::Running;
        self.push_log(LogSource::App, "Core runtime is ready.");
        Ok(())
    }

    fn stop(&self) -> Result<(), Self::Error> {
        let mut inner = self.inner.lock().expect("WinCoreRunner mutex poisoned");
        Self::stop_locked(&mut inner);
        self.push_log(LogSource::App, "Core runtime stopped.");
        Ok(())
    }

    fn state(&self) -> CoreState {
        let mut inner = self.inner.lock().expect("WinCoreRunner mutex poisoned");
        if inner.state == CoreState::Running {
            let singbox_dead = inner
                .singbox
                .as_mut()
                .is_some_and(|child| matches!(child.try_wait(), Ok(Some(_)) | Err(_)));
            let xray_dead = inner
                .xray
                .as_mut()
                .is_some_and(|child| matches!(child.try_wait(), Ok(Some(_)) | Err(_)));
            if singbox_dead || xray_dead {
                // If either half of a solo or tandem runtime crashed, tear down the remaining child cleanly.
                Self::stop_locked(&mut inner);
                self.push_log(
                    LogSource::App,
                    "Detected unexpected core process exit — runtime transitioned to Stopped.",
                );
            }
        }
        inner.state
    }
}

impl Drop for WinCoreRunner {
    fn drop(&mut self) {
        if let Ok(mut inner) = self.inner.lock() {
            Self::stop_locked(&mut inner);
        }
    }
}

fn spawn_pipe_reader<R: Read + Send + 'static>(
    reader: R,
    source: LogSource,
    logs: Arc<Mutex<LogRingBuffer>>,
    on_log: Option<LogNotifyCallback>,
) {
    thread::spawn(move || {
        let mut buf_reader = BufReader::new(reader);
        let mut buf = Vec::with_capacity(256);
        loop {
            buf.clear();
            let mut discarded_tail = false;
            let read_res = buf_reader.read_until(b'\n', &mut buf);
            match read_res {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    if buf.len() > MAX_LOG_LINE_BYTES {
                        buf.truncate(MAX_LOG_LINE_BYTES);
                        discarded_tail = true;
                    }
                    let line = String::from_utf8_lossy(&buf);
                    if let Ok(mut ring) = logs.lock() {
                        if discarded_tail {
                            ring.push(source, format!("{line}... [truncated]"));
                        } else {
                            ring.push(source, line.as_ref());
                        }
                    }
                    if let Some(cb) = &on_log {
                        cb();
                    }
                }
            }
        }
    });
}

fn wait_for_port(
    core: &'static str,
    child: &mut Child,
    port: u16,
    timeout: Duration,
) -> Result<(), WinError> {
    let deadline = Instant::now() + timeout;
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);

    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(WinError::CoreExitedEarly {
                core,
                exit_code: status.code(),
            });
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(80)).is_ok() {
            return Ok(());
        }
        thread::sleep(Duration::from_millis(40));
    }

    Err(WinError::ReadinessTimeout { core, port })
}
