//! Bounded RAM-only ring buffers for core logs and live traffic telemetry.

use std::collections::VecDeque;

/// Origin of a captured log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogSource {
    /// Emitted by `twine` itself.
    App,
    /// Emitted by `sing-box` stdout/stderr.
    SingBox,
    /// Emitted by `xray` stdout/stderr.
    Xray,
}

/// A single log line stored in RAM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// Monotonic sequence number for incremental UI updates.
    pub seq: u64,
    /// Producer of the log line.
    pub source: LogSource,
    /// Raw text line (trimmed of trailing newline).
    pub message: String,
}

/// Bounded in-memory ring buffer for core `stdout`/`stderr` logs.
///
/// Enforces both a maximum line count and a maximum total UTF-8 byte budget so
/// long-running sessions never grow unboundedly and never write logs to SSD.
#[derive(Debug)]
pub struct LogRingBuffer {
    entries: VecDeque<LogEntry>,
    max_lines: usize,
    max_bytes: usize,
    current_bytes: usize,
    next_seq: u64,
}

impl LogRingBuffer {
    /// Default capacity: 2 000 lines, 1 MiB text budget.
    pub const DEFAULT_MAX_LINES: usize = 2_000;
    /// Default byte budget: 1 MiB.
    pub const DEFAULT_MAX_BYTES: usize = 1024 * 1024;

    /// Creates a new [`LogRingBuffer`] with default limits (`2 000` lines, `1 MiB`).
    #[must_use]
    pub fn new() -> Self {
        Self::with_limits(Self::DEFAULT_MAX_LINES, Self::DEFAULT_MAX_BYTES)
    }

    /// Creates a new [`LogRingBuffer`] with explicit line and byte limits.
    #[must_use]
    pub fn with_limits(max_lines: usize, max_bytes: usize) -> Self {
        Self {
            entries: VecDeque::with_capacity(max_lines.min(256)),
            max_lines: max_lines.max(1),
            max_bytes: max_bytes.max(64),
            current_bytes: 0,
            next_seq: 1,
        }
    }

    /// Pushes a log line into the ring buffer, evicting oldest entries when limits are exceeded.
    pub fn push(&mut self, source: LogSource, raw_message: impl Into<String>) {
        let mut message = raw_message.into();
        while message.ends_with('\n') || message.ends_with('\r') {
            message.pop();
        }
        if message.len() > self.max_bytes {
            // Truncate cleanly on a UTF-8 char boundary.
            let mut end = self.max_bytes;
            while end > 0 && !message.is_char_boundary(end) {
                end -= 1;
            }
            message.truncate(end);
            message.shrink_to_fit();
        }

        let entry_len = message.len();
        while self.entries.len() >= self.max_lines
            || self.current_bytes.saturating_add(entry_len) > self.max_bytes
        {
            if let Some(evicted) = self.entries.pop_front() {
                self.current_bytes = self.current_bytes.saturating_sub(evicted.message.len());
            } else {
                break;
            }
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.current_bytes = self.current_bytes.saturating_add(entry_len);
        self.entries.push_back(LogEntry {
            seq,
            source,
            message,
        });
    }

    /// Returns the number of stored log entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if no entries are stored.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Returns the current total UTF-8 message bytes stored in RAM.
    #[must_use]
    pub const fn bytes_used(&self) -> usize {
        self.current_bytes
    }

    /// Iterates over stored entries from oldest to newest.
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &LogEntry> + ExactSizeIterator {
        self.entries.iter()
    }

    /// Clears all entries from RAM.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.current_bytes = 0;
    }
}

impl Default for LogRingBuffer {
    fn default() -> Self {
        Self::new()
    }
}

/// A single upload/download throughput sample from Clash API `/traffic`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TrafficSample {
    /// Upload rate in bytes per second.
    pub up_bytes_per_sec: u64,
    /// Download rate in bytes per second.
    pub down_bytes_per_sec: u64,
}

/// Bounded in-memory history of live throughput samples for dashboard charts.
#[derive(Debug)]
pub struct TrafficHistory {
    samples: VecDeque<TrafficSample>,
    capacity: usize,
    total_up_bytes: u64,
    total_down_bytes: u64,
}

impl TrafficHistory {
    /// Default rolling window: 120 samples (2 minutes at 1 Hz).
    pub const DEFAULT_CAPACITY: usize = 120;

    /// Creates a new [`TrafficHistory`] with the given sample capacity.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        let cap = capacity.max(1);
        Self {
            samples: VecDeque::with_capacity(cap),
            capacity: cap,
            total_up_bytes: 0,
            total_down_bytes: 0,
        }
    }

    /// Appends a throughput sample and updates cumulative session counters.
    pub fn push(&mut self, sample: TrafficSample) {
        if self.samples.len() >= self.capacity {
            self.samples.pop_front();
        }
        self.total_up_bytes = self.total_up_bytes.saturating_add(sample.up_bytes_per_sec);
        self.total_down_bytes = self
            .total_down_bytes
            .saturating_add(sample.down_bytes_per_sec);
        self.samples.push_back(sample);
    }

    /// Returns the number of stored samples.
    #[must_use]
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    /// Returns `true` if no samples have been recorded yet.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Returns cumulative uploaded bytes recorded in this session.
    #[must_use]
    pub const fn total_up_bytes(&self) -> u64 {
        self.total_up_bytes
    }

    /// Returns cumulative downloaded bytes recorded in this session.
    #[must_use]
    pub const fn total_down_bytes(&self) -> u64 {
        self.total_down_bytes
    }

    /// Iterates over samples from oldest to newest.
    pub fn iter(&self) -> impl Iterator<Item = &TrafficSample> {
        self.samples.iter()
    }

    /// Resets samples and session totals (e.g. on disconnect).
    pub fn reset(&mut self) {
        self.samples.clear();
        self.total_up_bytes = 0;
        self.total_down_bytes = 0;
    }
}

impl Default for TrafficHistory {
    fn default() -> Self {
        Self::with_capacity(Self::DEFAULT_CAPACITY)
    }
}
