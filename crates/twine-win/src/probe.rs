//! Batched ephemeral URL-delay probing, native ICMP ping, and capped speed tests
//! through real `sing-box.exe` and `xray.exe` (0 SSD writes).

use std::ffi::c_void;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, ToSocketAddrs};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::{Semaphore, watch};
use tokio::task::JoinSet;
use twine_core::builder::{SingBoxConfigBuilder, XrayConfigBuilder};
use twine_core::model::{Node, SpeedTestProvider};
use twine_core::probe::{
    DEFAULT_URL_TEST_TARGET, SpeedResult, measure_ookla_speed_via_socks5,
    measure_speed_pair_via_socks5, measure_speed_via_socks5, probe_http_via_socks5_ex,
};
use uuid::Uuid;
use windows::Win32::NetworkManagement::IpHelper::{
    ICMP_ECHO_REPLY, IcmpCloseHandle, IcmpCreateFile, IcmpSendEcho,
};

use crate::error::WinError;
use crate::job::WinJobObject;
use crate::process::{CoreKind, reserve_free_port_guards};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const DEFAULT_BATCH_SIZE: usize = 15;

/// Runs real HTTP URL-delay tests using default `GET` + `keepalive` settings.
pub async fn probe_url_delay_batched(
    cores_dir: &Path,
    nodes: &[Node],
    timeout: Duration,
) -> Vec<(Uuid, Option<u32>)> {
    probe_url_delay_batched_ex(
        cores_dir,
        nodes,
        DEFAULT_URL_TEST_TARGET,
        false,
        true,
        timeout,
        10,
    )
    .await
}

/// Runs Happ-style batched HTTP `GET`/`HEAD` URL-delay tests (`keepalive`/`double`, best of 2 requests).
pub async fn probe_url_delay_batched_ex(
    cores_dir: &Path,
    nodes: &[Node],
    test_url: &str,
    method_head: bool,
    keepalive: bool,
    timeout: Duration,
    concurrency: usize,
) -> Vec<(Uuid, Option<u32>)> {
    probe_url_delay_batched_with_progress(
        cores_dir,
        nodes,
        test_url,
        method_head,
        keepalive,
        timeout,
        concurrency,
        |_, _, _| {},
    )
    .await
}

/// Same as [`probe_url_delay_batched_ex`], invoking `on_progress(done, total, (id, ms))` live as
/// each server finishes.
#[allow(clippy::too_many_arguments)]
pub async fn probe_url_delay_batched_with_progress<F>(
    cores_dir: &Path,
    nodes: &[Node],
    test_url: &str,
    method_head: bool,
    keepalive: bool,
    timeout: Duration,
    concurrency: usize,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let batch_size = concurrency.clamp(1, DEFAULT_BATCH_SIZE);
    let (xray_nodes, singbox_nodes): (Vec<&Node>, Vec<&Node>) =
        nodes.iter().partition(|n| n.requires_xray());

    let mut results = Vec::with_capacity(total);
    let mut done = 0_usize;
    for (kind, group) in [
        (CoreKind::SingBox, singbox_nodes),
        (CoreKind::Xray, xray_nodes),
    ] {
        for chunk in group.chunks(batch_size) {
            let mut batch_res = run_single_batch(
                cores_dir,
                kind,
                chunk,
                test_url,
                method_head,
                keepalive,
                timeout,
                |item| {
                    done += 1;
                    on_progress(done, total, item);
                },
            )
            .await;
            results.append(&mut batch_res);
        }
    }
    results
}

/// Measures download throughput (Mbps) sequentially through ephemeral local core proxies
/// (plus optional latency probe when `with_ping` is `true`).
pub async fn probe_speed_batched(
    cores_dir: &Path,
    nodes: &[Node],
    download_url: &str,
    max_bytes: usize,
    timeout: Duration,
    with_ping: bool,
    ping_url: &str,
) -> Vec<(Uuid, Option<f32>, Option<u32>)> {
    probe_speed_batched_with_progress(
        cores_dir,
        nodes,
        download_url,
        max_bytes,
        timeout,
        with_ping,
        ping_url,
        |_, _, _| {},
    )
    .await
}

/// Same as [`probe_speed_batched`], streaming `(done, total, (id, mbps, ping_ms))` after each server.
#[allow(clippy::too_many_arguments)]
pub async fn probe_speed_batched_with_progress<F>(
    cores_dir: &Path,
    nodes: &[Node],
    download_url: &str,
    max_bytes: usize,
    timeout: Duration,
    with_ping: bool,
    ping_url: &str,
    mut on_progress: F,
) -> Vec<(Uuid, Option<f32>, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<f32>, Option<u32>)),
{
    let total = nodes.len();
    let (xray_nodes, singbox_nodes): (Vec<&Node>, Vec<&Node>) =
        nodes.iter().partition(|n| n.requires_xray());

    let mut results = Vec::with_capacity(total);
    let mut done = 0_usize;
    for (kind, group) in [
        (CoreKind::SingBox, singbox_nodes),
        (CoreKind::Xray, xray_nodes),
    ] {
        for chunk in group.chunks(6) {
            let mut part = run_speed_batch(
                cores_dir,
                kind,
                chunk,
                download_url,
                max_bytes,
                timeout,
                with_ping,
                ping_url,
                |item| {
                    done += 1;
                    on_progress(done, total, item);
                },
            )
            .await;
            results.append(&mut part);
        }
    }
    results
}

/// Runs a cancellable speed test (download + upload where supported, including Ookla)
/// through ephemeral local core proxies and streams results live.
#[allow(clippy::too_many_arguments)]
pub async fn probe_speed_provider_batched_with_cancel<F>(
    cores_dir: &Path,
    nodes: &[Node],
    provider: SpeedTestProvider,
    timeout: Duration,
    with_ping: bool,
    ping_url: &str,
    cancel: watch::Receiver<bool>,
    mut on_progress: F,
) -> Vec<(Uuid, SpeedResult, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, SpeedResult, Option<u32>)),
{
    let total = nodes.len();
    let (xray_nodes, singbox_nodes): (Vec<&Node>, Vec<&Node>) =
        nodes.iter().partition(|n| n.requires_xray());

    let mut results = Vec::with_capacity(total);
    let mut done = 0_usize;
    for (kind, group) in [
        (CoreKind::SingBox, singbox_nodes),
        (CoreKind::Xray, xray_nodes),
    ] {
        for chunk in group.chunks(6) {
            if *cancel.borrow() {
                return results;
            }
            let mut part = run_speed_provider_batch(
                cores_dir,
                kind,
                chunk,
                provider,
                timeout,
                with_ping,
                ping_url,
                cancel.clone(),
                |item| {
                    done += 1;
                    on_progress(done, total, item);
                },
            )
            .await;
            results.append(&mut part);
        }
    }
    results
}

#[allow(clippy::too_many_arguments)]
async fn run_speed_provider_batch<F>(
    cores_dir: &Path,
    kind: CoreKind,
    nodes: &[&Node],
    provider: SpeedTestProvider,
    timeout: Duration,
    with_ping: bool,
    ping_url: &str,
    mut cancel: watch::Receiver<bool>,
    mut on_item: F,
) -> Vec<(Uuid, SpeedResult, Option<u32>)>
where
    F: FnMut((Uuid, SpeedResult, Option<u32>)),
{
    let Ok(guards) = crate::process::reserve_free_port_guards(nodes.len()) else {
        let failed: Vec<(Uuid, SpeedResult, Option<u32>)> = nodes
            .iter()
            .map(|n| (n.id, SpeedResult::default(), None))
            .collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };
    let (ports, listeners): (Vec<u16>, Vec<_>) = guards.into_iter().unzip();
    let assigned: Vec<(u16, &Node)> = ports.into_iter().zip(nodes.iter().copied()).collect();
    if assigned.is_empty() || *cancel.borrow() {
        return Vec::new();
    }

    let config_res = match kind {
        CoreKind::SingBox => SingBoxConfigBuilder::build_url_test_batch(&assigned),
        CoreKind::Xray => XrayConfigBuilder::build_url_test_batch(&assigned),
    };
    let Ok(config) = config_res else {
        let failed: Vec<(Uuid, SpeedResult, Option<u32>)> = nodes
            .iter()
            .map(|n| (n.id, SpeedResult::default(), None))
            .collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    let first_port = assigned[0].0;
    // Release the reserved loopback listeners immediately before spawning the core.
    drop(listeners);
    let cores_dir_owned = cores_dir.to_path_buf();
    let spawn_res = tokio::task::spawn_blocking(move || {
        spawn_ephemeral_core(&cores_dir_owned, kind, &config, first_port)
    })
    .await;

    let Ok(Ok(core_guard)) = spawn_res else {
        let failed: Vec<(Uuid, SpeedResult, Option<u32>)> = nodes
            .iter()
            .map(|n| (n.id, SpeedResult::default(), None))
            .collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    let (dl_url, max_dl, ul_url, ul_bytes) = provider.endpoints();
    let mut out = Vec::with_capacity(assigned.len());
    for (port, node) in assigned {
        if *cancel.borrow() {
            break;
        }
        let ping_ms = if with_ping {
            tokio::select! {
                _ = cancel.changed() => {
                    if *cancel.borrow() { break; }
                    None
                }
                ms = probe_http_via_socks5_ex(port, ping_url, false, true, Duration::from_secs(3)) => ms,
            }
        } else {
            None
        };
        if *cancel.borrow() {
            break;
        }
        let speed = tokio::select! {
            _ = cancel.changed() => {
                if *cancel.borrow() { break; }
                SpeedResult::default()
            }
            res = async {
                if provider == SpeedTestProvider::Ookla {
                    measure_ookla_speed_via_socks5(port, max_dl, ul_bytes, timeout).await
                } else {
                    measure_speed_pair_via_socks5(port, dl_url, max_dl, ul_url, ul_bytes, timeout).await
                }
            } => res,
        };
        let item = (node.id, speed, ping_ms);
        out.push(item);
        on_item(item);
    }

    drop(core_guard);
    out
}

/// Runs a cancellable batched HTTP `GET`/`HEAD` URL-delay probe.
#[allow(clippy::too_many_arguments)]
pub async fn probe_url_delay_batched_with_cancel<F>(
    cores_dir: &Path,
    nodes: &[Node],
    test_url: &str,
    method_head: bool,
    keepalive: bool,
    timeout: Duration,
    concurrency: usize,
    cancel: watch::Receiver<bool>,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let batch_size = concurrency.clamp(1, DEFAULT_BATCH_SIZE);
    let (xray_nodes, singbox_nodes): (Vec<&Node>, Vec<&Node>) =
        nodes.iter().partition(|n| n.requires_xray());

    let mut results = Vec::with_capacity(total);
    let mut done = 0_usize;
    for (kind, group) in [
        (CoreKind::SingBox, singbox_nodes),
        (CoreKind::Xray, xray_nodes),
    ] {
        for chunk in group.chunks(batch_size) {
            if *cancel.borrow() {
                return results;
            }
            let mut batch_res = tokio::select! {
                () = wait_cancelled(cancel.clone()) => break,
                res = run_single_batch(
                    cores_dir,
                    kind,
                    chunk,
                    test_url,
                    method_head,
                    keepalive,
                    timeout,
                    |item| {
                        done += 1;
                        on_progress(done, total, item);
                    },
                ) => res,
            };
            results.append(&mut batch_res);
        }
    }
    results
}

/// Runs a cancellable native Windows ICMP echo ping batch.
pub async fn probe_icmp_batch_with_cancel<F>(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
    mut cancel: watch::Receiver<bool>,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 64)));
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(2000).max(200);
    let mut set = JoinSet::new();

    for node in nodes {
        let id = node.id;
        let host = node.server.clone();
        let port = node.port;
        let permit_sem = Arc::clone(&sem);
        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (id, None);
            };
            let ms = tokio::task::spawn_blocking(move || icmp_ping_host(&host, port, timeout_ms))
                .await
                .ok()
                .flatten();
            (id, ms)
        });
    }

    let mut out = Vec::with_capacity(total);
    loop {
        if *cancel.borrow() {
            set.abort_all();
            break;
        }
        tokio::select! {
            _ = cancel.changed() => {
                if *cancel.borrow() {
                    set.abort_all();
                    break;
                }
            }
            maybe_res = set.join_next() => {
                let Some(res) = maybe_res else { break; };
                if let Ok(item) = res {
                    out.push(item);
                    on_progress(out.len(), total, item);
                }
            }
        }
    }
    out
}

async fn wait_cancelled(mut cancel: watch::Receiver<bool>) {
    while !*cancel.borrow() {
        if cancel.changed().await.is_err() {
            break;
        }
    }
}

/// Runs native Windows ICMP echo pings (IPv4) bounded by `max_concurrency`.
pub async fn probe_icmp_batch(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
) -> Vec<(Uuid, Option<u32>)> {
    probe_icmp_batch_with_progress(nodes, timeout, max_concurrency, |_, _, _| {}).await
}

/// Same as [`probe_icmp_batch`], invoking `on_progress(done, total, (id, ms))` after each server.
pub async fn probe_icmp_batch_with_progress<F>(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let sem = Arc::new(Semaphore::new(max_concurrency.clamp(1, 64)));
    let timeout_ms = u32::try_from(timeout.as_millis()).unwrap_or(2000).max(200);
    let mut set = JoinSet::new();

    for node in nodes {
        let id = node.id;
        let host = node.server.clone();
        let port = node.port;
        let permit_sem = Arc::clone(&sem);
        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (id, None);
            };
            let ms = tokio::task::spawn_blocking(move || icmp_ping_host(&host, port, timeout_ms))
                .await
                .ok()
                .flatten();
            (id, ms)
        });
    }

    let mut out = Vec::with_capacity(total);
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            out.push(item);
            on_progress(out.len(), total, item);
        }
    }
    out
}

fn icmp_ping_host(host: &str, port: u16, timeout_ms: u32) -> Option<u32> {
    let ipv4: Ipv4Addr = if let Ok(ip) = host.parse::<Ipv4Addr>() {
        ip
    } else {
        (host, port).to_socket_addrs().ok()?.find_map(|sa| {
            if let IpAddr::V4(v4) = sa.ip() {
                Some(v4)
            } else {
                None
            }
        })?
    };

    // Network byte order u32 expected by `IcmpSendEcho`.
    let dest = u32::from_ne_bytes(ipv4.octets());
    let send_data = b"twine";
    let reply_size = size_of::<ICMP_ECHO_REPLY>() + send_data.len() + 16;
    let mut reply_buf = vec![0u8; reply_size];

    // SAFETY: Standard Win32 ICMP API (`IcmpCreateFile` -> `IcmpSendEcho` -> `IcmpCloseHandle`).
    unsafe {
        let handle = IcmpCreateFile().ok()?;
        let count = IcmpSendEcho(
            handle,
            dest,
            send_data.as_ptr().cast::<c_void>(),
            u16::try_from(send_data.len()).unwrap_or(0),
            None,
            reply_buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(reply_buf.len()).unwrap_or(0),
            timeout_ms,
        );
        let rtt = if count > 0 {
            let mut reply = ICMP_ECHO_REPLY::default();
            // SAFETY: `reply_buf` is at least `size_of::<ICMP_ECHO_REPLY>()` bytes; copying avoids alignment UB.
            std::ptr::copy_nonoverlapping(
                reply_buf.as_ptr(),
                (&raw mut reply).cast::<u8>(),
                size_of::<ICMP_ECHO_REPLY>(),
            );
            (reply.Status == 0).then_some(reply.RoundTripTime)
        } else {
            None
        };
        let _ = IcmpCloseHandle(handle);
        rtt
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_single_batch<F>(
    cores_dir: &Path,
    kind: CoreKind,
    nodes: &[&Node],
    test_url: &str,
    method_head: bool,
    keepalive: bool,
    timeout: Duration,
    mut on_item: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut((Uuid, Option<u32>)),
{
    let Ok(guards) = crate::process::reserve_free_port_guards(nodes.len()) else {
        let failed: Vec<(Uuid, Option<u32>)> = nodes.iter().map(|n| (n.id, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };
    let (ports, listeners): (Vec<u16>, Vec<_>) = guards.into_iter().unzip();
    let assigned: Vec<(u16, &Node)> = ports.into_iter().zip(nodes.iter().copied()).collect();
    if assigned.is_empty() {
        return Vec::new();
    }

    let config_res = match kind {
        CoreKind::SingBox => SingBoxConfigBuilder::build_url_test_batch(&assigned),
        CoreKind::Xray => XrayConfigBuilder::build_url_test_batch(&assigned),
    };
    let Ok(config) = config_res else {
        let failed: Vec<(Uuid, Option<u32>)> = nodes.iter().map(|n| (n.id, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    let first_port = assigned[0].0;
    // Release the reserved loopback listeners immediately before spawning the core.
    drop(listeners);
    let cores_dir_owned = cores_dir.to_path_buf();
    let spawn_res = tokio::task::spawn_blocking(move || {
        spawn_ephemeral_core(&cores_dir_owned, kind, &config, first_port)
    })
    .await;

    let Ok(Ok(core_guard)) = spawn_res else {
        let failed: Vec<(Uuid, Option<u32>)> = nodes.iter().map(|n| (n.id, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    let mut set = JoinSet::new();
    let url_owned = test_url.to_owned();
    for (port, node) in assigned {
        let id = node.id;
        let url_cl = url_owned.clone();
        set.spawn(async move {
            let ms = probe_http_via_socks5_ex(port, &url_cl, method_head, keepalive, timeout).await;
            (id, ms)
        });
    }

    let mut out = Vec::with_capacity(nodes.len());
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            out.push(item);
            on_item(item);
        }
    }

    drop(core_guard);
    out
}

#[allow(clippy::too_many_arguments)]
async fn run_speed_batch<F>(
    cores_dir: &Path,
    kind: CoreKind,
    nodes: &[&Node],
    download_url: &str,
    max_bytes: usize,
    timeout: Duration,
    with_ping: bool,
    ping_url: &str,
    mut on_item: F,
) -> Vec<(Uuid, Option<f32>, Option<u32>)>
where
    F: FnMut((Uuid, Option<f32>, Option<u32>)),
{
    let Ok(guards) = reserve_free_port_guards(nodes.len()) else {
        let failed: Vec<(Uuid, Option<f32>, Option<u32>)> =
            nodes.iter().map(|n| (n.id, None, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };
    let (ports, listeners): (Vec<u16>, Vec<_>) = guards.into_iter().unzip();
    let assigned: Vec<(u16, &Node)> = ports.into_iter().zip(nodes.iter().copied()).collect();
    if assigned.is_empty() {
        return Vec::new();
    }

    let config_res = match kind {
        CoreKind::SingBox => SingBoxConfigBuilder::build_url_test_batch(&assigned),
        CoreKind::Xray => XrayConfigBuilder::build_url_test_batch(&assigned),
    };
    let Ok(config) = config_res else {
        let failed: Vec<(Uuid, Option<f32>, Option<u32>)> =
            nodes.iter().map(|n| (n.id, None, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    let first_port = assigned[0].0;
    // Release the reserved loopback listeners immediately before spawning the core.
    drop(listeners);
    let cores_dir_owned = cores_dir.to_path_buf();
    let spawn_res = tokio::task::spawn_blocking(move || {
        spawn_ephemeral_core(&cores_dir_owned, kind, &config, first_port)
    })
    .await;

    let Ok(Ok(core_guard)) = spawn_res else {
        let failed: Vec<(Uuid, Option<f32>, Option<u32>)> =
            nodes.iter().map(|n| (n.id, None, None)).collect();
        for &item in &failed {
            on_item(item);
        }
        return failed;
    };

    // Measure sequentially so nodes do not compete for the user's downlink bandwidth.
    let mut out = Vec::with_capacity(assigned.len());
    for (port, node) in assigned {
        let ping_ms = if with_ping {
            probe_http_via_socks5_ex(port, ping_url, false, true, Duration::from_secs(3)).await
        } else {
            None
        };
        let mbps = measure_speed_via_socks5(port, download_url, max_bytes, timeout).await;
        let item = (node.id, mbps, ping_ms);
        out.push(item);
        on_item(item);
    }

    drop(core_guard);
    out
}

struct EphemeralCoreGuard {
    _job: WinJobObject,
    child: Child,
}

impl Drop for EphemeralCoreGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_ephemeral_core(
    cores_dir: &Path,
    kind: CoreKind,
    config: &Value,
    readiness_port: u16,
) -> Result<EphemeralCoreGuard, WinError> {
    let (exe_name, args): (&str, &[&str]) = match kind {
        CoreKind::SingBox => ("sing-box.exe", &["run", "-c", "stdin"]),
        CoreKind::Xray => ("xray.exe", &["run", "-config", "stdin:"]),
    };
    let exe_path = cores_dir.join(exe_name);
    if !exe_path.is_file() {
        return Err(WinError::MissingBinary { path: exe_path });
    }

    let payload = serde_json::to_vec(config)?;
    let job = WinJobObject::new_kill_on_close()?;
    let mut child = Command::new(&exe_path)
        .args(args)
        .current_dir(cores_dir)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    if let Err(err) = job.assign_child(&child) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(err);
    }

    if let Some(mut stdin) = child.stdin.take() {
        let _ = std::thread::Builder::new()
            .name("twine-probe-stdin".to_owned())
            .spawn(move || {
                let _ = stdin.write_all(&payload);
                let _ = stdin.flush();
            });
    }

    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), readiness_port);
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait()? {
            return Err(WinError::CoreExitedEarly {
                core: exe_name_static(kind),
                exit_code: status.code(),
            });
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(60)).is_ok() {
            return Ok(EphemeralCoreGuard { _job: job, child });
        }
        std::thread::sleep(Duration::from_millis(30));
    }

    let _ = child.kill();
    let _ = child.wait();
    Err(WinError::ReadinessTimeout {
        core: exe_name_static(kind),
        port: readiness_port,
    })
}

const fn exe_name_static(kind: CoreKind) -> &'static str {
    match kind {
        CoreKind::SingBox => "sing-box",
        CoreKind::Xray => "xray",
    }
}
