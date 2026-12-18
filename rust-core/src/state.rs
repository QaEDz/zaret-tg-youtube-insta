use parking_lot::Mutex;
use serde::Serialize;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LOG_LINES: usize = 500;

pub struct RouterStats {
    pub connections_total: AtomicU64,
    pub connections_active: AtomicU64,
    pub routed_direct: AtomicU64,
    pub routed_dpi_bypass: AtomicU64,
    pub routed_upstream: AtomicU64,
    pub routed_blocked: AtomicU64,
    pub connections_failed: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

impl Default for RouterStats {
    fn default() -> Self {
        Self {
            connections_total: AtomicU64::new(0),
            connections_active: AtomicU64::new(0),
            routed_direct: AtomicU64::new(0),
            routed_dpi_bypass: AtomicU64::new(0),
            routed_upstream: AtomicU64::new(0),
            routed_blocked: AtomicU64::new(0),
            connections_failed: AtomicU64::new(0),
            bytes_up: AtomicU64::new(0),
            bytes_down: AtomicU64::new(0),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct StatsSnapshot {
    pub connections_total: u64,
    pub connections_active: u64,
    pub routed_direct: u64,
    pub routed_dpi_bypass: u64,
    pub routed_upstream: u64,
    pub routed_blocked: u64,
    pub connections_failed: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
}

impl RouterStats {
    pub fn snapshot(&self) -> StatsSnapshot {
        StatsSnapshot {
            connections_total: self.connections_total.load(Ordering::Relaxed),
            connections_active: self.connections_active.load(Ordering::Relaxed),
            routed_direct: self.routed_direct.load(Ordering::Relaxed),
            routed_dpi_bypass: self.routed_dpi_bypass.load(Ordering::Relaxed),
            routed_upstream: self.routed_upstream.load(Ordering::Relaxed),
            routed_blocked: self.routed_blocked.load(Ordering::Relaxed),
            connections_failed: self.connections_failed.load(Ordering::Relaxed),
            bytes_up: self.bytes_up.load(Ordering::Relaxed),
            bytes_down: self.bytes_down.load(Ordering::Relaxed),
        }
    }

    pub fn reset(&self) {
        self.connections_total.store(0, Ordering::Relaxed);
        self.connections_active.store(0, Ordering::Relaxed);
        self.routed_direct.store(0, Ordering::Relaxed);
        self.routed_dpi_bypass.store(0, Ordering::Relaxed);
        self.routed_upstream.store(0, Ordering::Relaxed);
        self.routed_blocked.store(0, Ordering::Relaxed);
        self.connections_failed.store(0, Ordering::Relaxed);
        self.bytes_up.store(0, Ordering::Relaxed);
        self.bytes_down.store(0, Ordering::Relaxed);
    }
}

pub struct LogRing {
    lines: Mutex<VecDeque<String>>,
}

impl Default for LogRing {
    fn default() -> Self {
        Self {
            lines: Mutex::new(VecDeque::with_capacity(MAX_LOG_LINES)),
        }
    }
}

impl LogRing {
    pub fn push(&self, level: &str, msg: &str) {
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let line = format!("[{secs}] [{level}] {msg}");
        let mut guard = self.lines.lock();
        if guard.len() >= MAX_LOG_LINES {
            guard.pop_front();
        }
        guard.push_back(line);
    }

    pub fn drain_all(&self) -> Vec<String> {
        let mut guard = self.lines.lock();
        guard.drain(..).collect()
    }

    pub fn snapshot(&self) -> Vec<String> {
        self.lines.lock().iter().cloned().collect()
    }
}

#[cfg(target_os = "android")]
pub type ProtectFn = extern "C" fn(fd: i32) -> i32;

#[cfg(target_os = "android")]
static PROTECT_CB: Mutex<Option<ProtectFn>> = Mutex::new(None);

#[cfg(target_os = "android")]
pub fn set_protect_callback(cb: Option<ProtectFn>) {
    *PROTECT_CB.lock() = cb;
}

#[cfg(target_os = "android")]
pub fn protect_stream(stream: &tokio::net::TcpStream) {
    use std::os::unix::io::AsRawFd;
    if let Some(cb) = *PROTECT_CB.lock() {
        let _ = cb(stream.as_raw_fd());
    }
}

#[cfg(not(target_os = "android"))]
pub fn protect_stream(_stream: &tokio::net::TcpStream) {}

#[cfg(target_os = "android")]
pub fn protect_udp(socket: &tokio::net::UdpSocket) {
    use std::os::unix::io::AsRawFd;
    if let Some(cb) = *PROTECT_CB.lock() {
        let _ = cb(socket.as_raw_fd());
    }
}

#[cfg(not(target_os = "android"))]
pub fn protect_udp(_socket: &tokio::net::UdpSocket) {}
