//! Asynchronous bounded-concurrency TCP RTT prober.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use uuid::Uuid;

use crate::model::Node;

/// Measures TCP handshake latency (in milliseconds) for all `nodes` concurrently,
/// bounded by `max_concurrency` so the event loop and OS socket table stay responsive.
pub async fn probe_tcp_batch(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
) -> Vec<(Uuid, Option<u32>)> {
    probe_tcp_batch_with_progress(nodes, timeout, max_concurrency, |_, _, _| {}).await
}

/// Formats a host and port as a valid socket address string, bracketing bare IPv6 literals.
fn format_socket_addr(host: &str, port: u16) -> String {
    let trimmed = host.trim();
    if trimmed.contains(':') && !trimmed.starts_with('[') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Same as [`probe_tcp_batch`], invoking `on_progress(completed, total, (id, ms))` after each node.
pub async fn probe_tcp_batch_with_progress<F>(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let mut set = JoinSet::new();

    for node in nodes {
        let id = node.id;
        let addr = format_socket_addr(&node.server, node.port);
        let permit_sem = Arc::clone(&sem);

        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (id, None);
            };
            let start = Instant::now();
            let latency = match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
                Ok(Ok(_stream)) => {
                    Some(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX))
                }
                _ => None,
            };
            (id, latency)
        });
    }

    let mut results = Vec::with_capacity(total);
    while let Some(res) = set.join_next().await {
        if let Ok(item) = res {
            results.push(item);
            on_progress(results.len(), total, item);
        }
    }
    results
}

/// Same as [`probe_tcp_batch_with_progress`], stopping early when `cancel` becomes `true`.
pub async fn probe_tcp_batch_with_cancel<F>(
    nodes: &[Node],
    timeout: Duration,
    max_concurrency: usize,
    mut cancel: tokio::sync::watch::Receiver<bool>,
    mut on_progress: F,
) -> Vec<(Uuid, Option<u32>)>
where
    F: FnMut(usize, usize, (Uuid, Option<u32>)),
{
    let total = nodes.len();
    let sem = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let mut set = JoinSet::new();

    for node in nodes {
        let id = node.id;
        let addr = format_socket_addr(&node.server, node.port);
        let permit_sem = Arc::clone(&sem);

        set.spawn(async move {
            let Ok(_permit) = permit_sem.acquire_owned().await else {
                return (id, None);
            };
            let start = Instant::now();
            let latency = match tokio::time::timeout(timeout, TcpStream::connect(&addr)).await {
                Ok(Ok(_stream)) => {
                    Some(u32::try_from(start.elapsed().as_millis()).unwrap_or(u32::MAX))
                }
                _ => None,
            };
            (id, latency)
        });
    }

    let mut results = Vec::with_capacity(total);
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
                    results.push(item);
                    on_progress(results.len(), total, item);
                }
            }
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_socket_addr_brackets_bare_ipv6() {
        assert_eq!(format_socket_addr("1.2.3.4", 443), "1.2.3.4:443");
        assert_eq!(format_socket_addr("example.com", 8443), "example.com:8443");
        assert_eq!(format_socket_addr("2001:db8::1", 443), "[2001:db8::1]:443");
        assert_eq!(
            format_socket_addr("[2001:db8::1]", 443),
            "[2001:db8::1]:443"
        );
    }
}
