//! In-memory telemetry and log buffers (strictly RAM-only, zero SSD writes).

pub mod clash_api;
pub mod ring_buffer;

pub use clash_api::{ActiveConnection, ClashApiClient, ClashApiError, ConnectionsSnapshot};
pub use ring_buffer::{LogEntry, LogRingBuffer, LogSource, TrafficHistory, TrafficSample};
