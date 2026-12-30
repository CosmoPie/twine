//! HTTP URL-delay probing and throughput speed measurement through a loopback SOCKS5 proxy port.

use std::time::{Duration, Instant};

/// Default lightweight HTTP 204 endpoint used for proxy URL-delay checks.
pub const DEFAULT_URL_TEST_TARGET: &str = "https://www.gstatic.com/generate_204";

/// Performs a single HTTP GET request to `test_url` via `socks5h://127.0.0.1:<socks_port>`
/// and returns end-to-end latency in milliseconds on HTTP 2xx/3xx response.
pub async fn probe_http_via_socks5(
    socks_port: u16,
    test_url: &str,
    timeout: Duration,
) -> Option<u32> {
    probe_http_via_socks5_ex(socks_port, test_url, false, true, timeout).await
}

/// Happ-style HTTP delay probe through `socks5h://127.0.0.1:<socks_port>`.
///
/// Runs 2 requests and returns the **best** latency in milliseconds:
/// - `method_head = true` uses HTTP `HEAD`, otherwise `GET`.
/// - `keepalive = true` reuses the pooled TLS session (measures warm RTT).
/// - `keepalive = false` (`double`) sends `Connection: close` (second request benefits from DNS cache).
pub async fn probe_http_via_socks5_ex(
    socks_port: u16,
    test_url: &str,
    method_head: bool,
    keepalive: bool,
    timeout: Duration,
) -> Option<u32> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .ok()?;

    let deadline = Instant::now() + timeout;
    let mut best: Option<u32> = None;
    for _ in 0..2 {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining < Duration::from_millis(50) {
            break;
        }
        let mut req = if method_head {
            client.head(test_url)
        } else {
            client.get(test_url)
        };
        if !keepalive {
            req = req.header("Connection", "close");
        }

        let start = Instant::now();
        if let Ok(Ok(resp)) = tokio::time::timeout(remaining, req.send()).await {
            let status = resp.status().as_u16();
            if (200..400).contains(&status) {
                let ms = u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX);
                best = Some(best.map_or(ms, |prev| prev.min(ms)));
            }
        }
    }
    best
}

/// Combined download/upload throughput measurement in Mbps.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct SpeedResult {
    /// Download speed in Mbps, if measured.
    pub download_mbps: Option<f32>,
    /// Upload speed in Mbps, if measured.
    pub upload_mbps: Option<f32>,
}

/// Measures download throughput (Mbps) through `socks5h://127.0.0.1:<socks_port>`.
///
/// Streams response bytes strictly into a counter in RAM (zero disk writes) until
/// `max_bytes` are received or `timeout` elapses.
#[allow(clippy::cast_precision_loss)]
pub async fn measure_speed_via_socks5(
    socks_port: u16,
    download_url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Option<f32> {
    let proxy = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")).ok()?;
    let client = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .build()
        .ok()?;
    measure_download_with_client(&client, download_url, max_bytes, timeout).await
}

/// Measures both download and upload throughput (Mbps) through `socks5h://127.0.0.1:<socks_port>`.
pub async fn measure_speed_pair_via_socks5(
    socks_port: u16,
    download_url: &str,
    max_download_bytes: usize,
    upload_url: Option<&str>,
    upload_bytes: usize,
    timeout: Duration,
) -> SpeedResult {
    let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")) else {
        return SpeedResult::default();
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .build()
    else {
        return SpeedResult::default();
    };

    let deadline = Instant::now() + timeout;
    let dl_budget = if upload_url.is_some() && upload_bytes > 0 {
        timeout.mul_f32(0.6)
    } else {
        timeout
    };
    let download_mbps =
        measure_download_with_client(&client, download_url, max_download_bytes, dl_budget).await;
    let upload_mbps = if let Some(url) = upload_url
        && upload_bytes > 0
    {
        let ul_budget = deadline.saturating_duration_since(Instant::now());
        if ul_budget >= Duration::from_secs(1) {
            measure_upload_with_client(&client, url, upload_bytes, ul_budget).await
        } else {
            None
        }
    } else {
        None
    };

    SpeedResult {
        download_mbps,
        upload_mbps,
    }
}

/// Measures download and upload throughput using Speedtest by Ookla through the loopback proxy.
///
/// Discovers the nearest HTTPS-capable Ookla server through the proxy and runs both
/// `/download` and `/upload` strictly in RAM (zero disk writes, zero external CLI).
pub async fn measure_ookla_speed_via_socks5(
    socks_port: u16,
    max_download_bytes: usize,
    upload_bytes: usize,
    timeout: Duration,
) -> SpeedResult {
    let Ok(proxy) = reqwest::Proxy::all(format!("socks5h://127.0.0.1:{socks_port}")) else {
        return SpeedResult::default();
    };
    let Ok(client) = reqwest::Client::builder()
        .proxy(proxy)
        .timeout(timeout)
        .user_agent("Twine/0.2.0")
        .build()
    else {
        return SpeedResult::default();
    };

    let deadline = Instant::now() + timeout;
    let discovery_timeout = timeout.min(Duration::from_secs(5));
    let Some(host) = tokio::time::timeout(discovery_timeout, discover_ookla_host(&client))
        .await
        .ok()
        .flatten()
    else {
        return SpeedResult::default();
    };

    let dl_url = format!("https://{host}/download?size=10000000");
    let ul_url = format!("https://{host}/upload");
    let remaining = deadline.saturating_duration_since(Instant::now());
    let dl_budget = remaining.mul_f32(0.6);
    let download_mbps =
        measure_download_with_client(&client, &dl_url, max_download_bytes, dl_budget).await;
    let ul_budget = deadline.saturating_duration_since(Instant::now());
    let upload_mbps = if ul_budget >= Duration::from_secs(1) {
        measure_upload_with_client(&client, &ul_url, upload_bytes, ul_budget).await
    } else {
        None
    };

    SpeedResult {
        download_mbps,
        upload_mbps,
    }
}

async fn discover_ookla_host(client: &reqwest::Client) -> Option<String> {
    const MAX_DISCOVERY_BYTES: usize = 256 * 1024;
    let resp = client
        .get("https://www.speedtest.net/api/js/servers?engine=js&https_functional=true&limit=1")
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let raw_bytes = crate::parser::fetcher::read_response_bytes_bounded(resp, MAX_DISCOVERY_BYTES)
        .await
        .ok()?;
    let body: serde_json::Value = serde_json::from_slice(&raw_bytes).ok()?;
    let raw_host = body.as_array()?.first()?.get("host")?.as_str()?.trim();
    let host = raw_host
        .strip_prefix("https://")
        .or_else(|| raw_host.strip_prefix("http://"))
        .unwrap_or(raw_host)
        .trim_end_matches('/')
        .to_owned();
    if host.is_empty()
        || host.contains(['/', '?', '#', '@', '\\'])
        || host.chars().any(char::is_whitespace)
    {
        return None;
    }
    // Validate as a public HTTPS authority (blocks loopback/private/metadata SSRF).
    crate::parser::fetcher::validate_remote_url_static(&format!("https://{host}/"), true).ok()?;
    Some(host)
}

#[allow(clippy::cast_precision_loss)]
async fn measure_download_with_client(
    client: &reqwest::Client,
    download_url: &str,
    max_bytes: usize,
    timeout: Duration,
) -> Option<f32> {
    let mut resp = client.get(download_url).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }

    let start = Instant::now();
    let mut total_bytes = 0_usize;

    while let Ok(Ok(Some(chunk))) =
        tokio::time::timeout(timeout.saturating_sub(start.elapsed()), resp.chunk()).await
    {
        total_bytes = total_bytes.saturating_add(chunk.len());
        if total_bytes >= max_bytes || start.elapsed() >= timeout {
            break;
        }
    }

    let elapsed = start.elapsed().as_secs_f64();
    if total_bytes < 16_384 || elapsed <= 0.01 {
        return None;
    }
    let mbps = (total_bytes as f64 * 8.0) / elapsed / 1_000_000.0;
    #[allow(clippy::cast_possible_truncation)]
    Some(mbps as f32)
}

#[allow(clippy::cast_precision_loss)]
async fn measure_upload_with_client(
    client: &reqwest::Client,
    upload_url: &str,
    upload_bytes: usize,
    timeout: Duration,
) -> Option<f32> {
    let payload = vec![0x5Au8; upload_bytes.min(8_000_000)];
    let size = payload.len();
    let start = Instant::now();
    let resp = tokio::time::timeout(
        timeout,
        client
            .post(upload_url)
            .header("Content-Type", "application/octet-stream")
            .body(payload)
            .send(),
    )
    .await
    .ok()?
    .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let elapsed = start.elapsed().as_secs_f64();
    if size < 16_384 || elapsed <= 0.01 {
        return None;
    }
    let mbps = (size as f64 * 8.0) / elapsed / 1_000_000.0;
    #[allow(clippy::cast_possible_truncation)]
    Some(mbps as f32)
}
