//! Loopback `sing-box` Clash API client (REST health/connection control + WebSocket `/traffic` & `/connections` streams into RAM).

use std::path::Path;
use std::time::Duration;

use futures_util::StreamExt;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::watch;
use tokio_tungstenite::connect_async;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::http::HeaderValue;

use crate::builder::ClashApiEndpoint;

use super::TrafficSample;

/// Errors returned by [`ClashApiClient`].
#[derive(Debug, Error)]
pub enum ClashApiError {
    /// HTTP REST request failed.
    #[error("Clash API HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    /// WebSocket stream failed.
    #[error("Clash API WebSocket error: {0}")]
    WebSocket(#[from] tokio_tungstenite::tungstenite::Error),

    /// Unexpected payload returned by Clash API.
    #[error("Clash API JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

/// A single active connection observed via `sing-box`'s Clash API `/connections`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveConnection {
    /// Unique connection ID (used for `DELETE /connections/{id}`).
    pub id: String,
    /// Target domain or IP address.
    pub host: String,
    /// Target destination port.
    pub port: String,
    /// Transport protocol (`tcp` / `udp`).
    pub network: String,
    /// Matched process executable name (if available).
    pub process: String,
    /// Matched routing rule description (e.g. `domain_suffix(youtube.com)` or `final`).
    pub rule: String,
    /// Selected outbound chain summary (e.g. `xray-tandem` / `proxy` / `direct`).
    pub outbound: String,
    /// Uploaded bytes on this connection.
    pub upload_bytes: u64,
    /// Downloaded bytes on this connection.
    pub download_bytes: u64,
}

/// Snapshot pushed periodically by the Clash API `/connections` WebSocket.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConnectionsSnapshot {
    /// Cumulative upload bytes reported by the core.
    pub upload_total: u64,
    /// Cumulative download bytes reported by the core.
    pub download_total: u64,
    /// Currently active connections.
    pub connections: Vec<ActiveConnection>,
}

#[derive(Debug, Deserialize)]
struct VersionResponse {
    version: String,
}

#[derive(Debug, Deserialize)]
struct WireTrafficSample {
    up: u64,
    down: u64,
}

#[derive(Debug, Deserialize)]
struct WireConnectionsPayload {
    #[serde(rename = "uploadTotal", default)]
    upload_total: u64,
    #[serde(rename = "downloadTotal", default)]
    download_total: u64,
    #[serde(default)]
    connections: Option<Vec<WireConnection>>,
}

#[derive(Debug, Deserialize)]
struct WireConnection {
    id: String,
    #[serde(default)]
    upload: u64,
    #[serde(default)]
    download: u64,
    #[serde(default)]
    chains: Vec<String>,
    #[serde(default)]
    rule: String,
    #[serde(rename = "rulePayload", default)]
    rule_payload: String,
    #[serde(default)]
    metadata: WireConnectionMeta,
}

#[derive(Debug, Default, Deserialize)]
struct WireConnectionMeta {
    #[serde(default)]
    network: String,
    #[serde(default)]
    host: String,
    #[serde(rename = "destinationIP", default)]
    destination_ip: String,
    #[serde(rename = "destinationPort", default)]
    destination_port: String,
    #[serde(rename = "processPath", default)]
    process_path: String,
    #[serde(default)]
    process: String,
}

/// Client for communicating with `sing-box`'s loopback Clash API (`127.0.0.1`).
#[derive(Debug, Clone)]
pub struct ClashApiClient {
    endpoint: ClashApiEndpoint,
    http: reqwest::Client,
}

impl ClashApiClient {
    /// Creates a new [`ClashApiClient`] bound to the loopback Clash API endpoint.
    #[must_use]
    pub fn new(endpoint: ClashApiEndpoint) -> Self {
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap_or_else(|_| reqwest::Client::new());
        Self { endpoint, http }
    }

    /// Returns a reference to the configured loopback Clash API endpoint.
    #[must_use]
    pub const fn endpoint(&self) -> &ClashApiEndpoint {
        &self.endpoint
    }

    /// Queries `GET /version` to verify that `sing-box` is up and serving the Clash API.
    pub async fn get_version(&self) -> Result<String, ClashApiError> {
        let url = format!("http://{}/version", self.endpoint.controller_addr());
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.endpoint.secret)
            .send()
            .await?
            .error_for_status()?
            .json::<VersionResponse>()
            .await?;
        Ok(resp.version)
    }

    /// Closes a single active connection by ID (`DELETE /connections/{id}`).
    pub async fn close_connection(&self, id: &str) -> Result<(), ClashApiError> {
        let encoded_id = utf8_percent_encode(id, NON_ALPHANUMERIC);
        let url = format!(
            "http://{}/connections/{encoded_id}",
            self.endpoint.controller_addr()
        );
        self.http
            .delete(url)
            .bearer_auth(&self.endpoint.secret)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Closes all currently active connections (`DELETE /connections`).
    pub async fn close_all_connections(&self) -> Result<(), ClashApiError> {
        let url = format!("http://{}/connections", self.endpoint.controller_addr());
        self.http
            .delete(url)
            .bearer_auth(&self.endpoint.secret)
            .send()
            .await?
            .error_for_status()?;
        Ok(())
    }

    /// Queries the currently selected outbound tag and latest delay for a `urltest` / `selector` group.
    pub async fn get_proxy_now(
        &self,
        tag: &str,
    ) -> Result<(Option<String>, Option<u32>), ClashApiError> {
        #[derive(Deserialize)]
        struct DelayEntry {
            #[serde(default)]
            delay: u32,
        }
        #[derive(Deserialize)]
        struct ProxyInfo {
            #[serde(default)]
            now: Option<String>,
            #[serde(default)]
            history: Vec<DelayEntry>,
        }
        let encoded_tag = utf8_percent_encode(tag, NON_ALPHANUMERIC);
        let url = format!(
            "http://{}/proxies/{encoded_tag}",
            self.endpoint.controller_addr()
        );
        let info = self
            .http
            .get(url)
            .bearer_auth(&self.endpoint.secret)
            .send()
            .await?
            .error_for_status()?
            .json::<ProxyInfo>()
            .await?;
        let delay = info.history.last().map(|e| e.delay).filter(|&d| d > 0);
        Ok((info.now, delay))
    }

    /// Triggers a live delay re-check on a proxy or `urltest` group (`GET /proxies/{tag}/delay`).
    pub async fn retest_proxy_delay(&self, tag: &str) -> Result<u32, ClashApiError> {
        #[derive(Deserialize)]
        struct DelayResp {
            #[serde(default)]
            delay: u32,
        }
        let encoded_tag = utf8_percent_encode(tag, NON_ALPHANUMERIC);
        let url = format!(
            "http://{}/proxies/{encoded_tag}/delay?timeout=5000&url=https://www.gstatic.com/generate_204",
            self.endpoint.controller_addr()
        );
        let resp = self
            .http
            .get(url)
            .bearer_auth(&self.endpoint.secret)
            .send()
            .await?
            .error_for_status()?
            .json::<DelayResp>()
            .await?;
        Ok(resp.delay)
    }

    /// Streams live `/traffic` samples via WebSocket until `shutdown` signals `true` or the socket closes.
    pub async fn stream_traffic<F>(
        &self,
        mut shutdown: watch::Receiver<bool>,
        mut on_sample: F,
    ) -> Result<(), ClashApiError>
    where
        F: FnMut(TrafficSample) + Send,
    {
        let ws_url = format!("ws://{}/traffic", self.endpoint.controller_addr());
        let mut req = ws_url.into_client_request()?;
        if let Ok(auth) = HeaderValue::from_str(&format!("Bearer {}", self.endpoint.secret)) {
            req.headers_mut().insert("Authorization", auth);
        }
        let (mut ws_stream, _) = connect_async(req).await?;

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_msg = ws_stream.next() => {
                    let Some(msg_result) = maybe_msg else {
                        break;
                    };
                    match msg_result? {
                        Message::Text(text) => {
                            if let Ok(parsed) = serde_json::from_str::<WireTrafficSample>(&text) {
                                on_sample(TrafficSample {
                                    up_bytes_per_sec: parsed.up,
                                    down_bytes_per_sec: parsed.down,
                                });
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }

    /// Streams live `/connections` snapshots via WebSocket strictly in RAM until `shutdown` fires.
    pub async fn stream_connections<F>(
        &self,
        mut shutdown: watch::Receiver<bool>,
        mut on_snapshot: F,
    ) -> Result<(), ClashApiError>
    where
        F: FnMut(ConnectionsSnapshot) + Send,
    {
        let ws_url = format!("ws://{}/connections", self.endpoint.controller_addr());
        let mut req = ws_url.into_client_request()?;
        if let Ok(auth) = HeaderValue::from_str(&format!("Bearer {}", self.endpoint.secret)) {
            req.headers_mut().insert("Authorization", auth);
        }
        let (mut ws_stream, _) = connect_async(req).await?;

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                maybe_msg = ws_stream.next() => {
                    let Some(msg_result) = maybe_msg else {
                        break;
                    };
                    match msg_result? {
                        Message::Text(text) => {
                            if let Ok(wire) = serde_json::from_str::<WireConnectionsPayload>(&text) {
                                on_snapshot(convert_connections(wire));
                            }
                        }
                        Message::Close(_) => break,
                        _ => {}
                    }
                }
            }
        }

        Ok(())
    }
}

fn convert_connections(wire: WireConnectionsPayload) -> ConnectionsSnapshot {
    let connections = wire
        .connections
        .unwrap_or_default()
        .into_iter()
        .map(|c| {
            let host = if c.metadata.host.is_empty() {
                c.metadata.destination_ip
            } else {
                c.metadata.host
            };
            let process = if !c.metadata.process.is_empty() {
                c.metadata.process
            } else if !c.metadata.process_path.is_empty() {
                Path::new(&c.metadata.process_path).file_name().map_or_else(
                    || c.metadata.process_path.clone(),
                    |n| n.to_string_lossy().into_owned(),
                )
            } else {
                String::new()
            };
            let rule = if c.rule_payload.is_empty() {
                if c.rule.is_empty() {
                    "final".to_owned()
                } else {
                    c.rule
                }
            } else {
                format!("{}({})", c.rule, c.rule_payload)
            };
            let outbound = c
                .chains
                .into_iter()
                .next()
                .unwrap_or_else(|| "direct".to_owned());
            ActiveConnection {
                id: c.id,
                host,
                port: c.metadata.destination_port,
                network: c.metadata.network.to_ascii_uppercase(),
                process,
                rule,
                outbound,
                upload_bytes: c.upload,
                download_bytes: c.download,
            }
        })
        .collect();

    ConnectionsSnapshot {
        upload_total: wire.upload_total,
        download_total: wire.download_total,
        connections,
    }
}
