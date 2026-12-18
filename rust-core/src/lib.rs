pub mod config;
pub mod dpi;
pub mod router;
pub mod socks_server;
pub mod state;
pub mod tls_sni;
pub mod upstream;

use config::RouterConfig;
use once_cell::sync::OnceCell;
use parking_lot::Mutex;
use socks_server::{run_socks_server, RouterContext};
use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::runtime::Runtime;
use tokio_util::sync::CancellationToken;

struct RunningState {
    ctx: Arc<RouterContext>,
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

static RUNTIME: OnceCell<Runtime> = OnceCell::new();
static STATE: OnceCell<Mutex<Option<RunningState>>> = OnceCell::new();

fn runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("netrouter-rt")
            .enable_all()
            .build()
            .expect("failed to start tokio runtime")
    })
}

fn state_cell() -> &'static Mutex<Option<RunningState>> {
    STATE.get_or_init(|| Mutex::new(None))
}

fn cstr_to_string(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    unsafe { CStr::from_ptr(ptr).to_string_lossy().into_owned() }
}

/// Start the unified SOCKS5 routing engine with a JSON `RouterConfig`.
/// Returns 0 on success, -1 if already running, -2 on invalid JSON, -3 on bind error.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string (or null for default config).
#[no_mangle]
pub unsafe extern "C" fn netrouter_start(config_json: *const c_char) -> c_int {
    let mut guard = state_cell().lock();
    if guard.is_some() {
        return -1;
    }

    let raw = cstr_to_string(config_json);
    let cfg: RouterConfig = if raw.trim().is_empty() {
        RouterConfig::default()
    } else {
        match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(_) => return -2,
        }
    };

    let listen_addr = cfg.listen_addr.clone();
    let rt = runtime();
    let listener = match rt.block_on(TcpListener::bind(&listen_addr)) {
        Ok(l) => l,
        Err(_) => return -3,
    };

    let ctx = Arc::new(RouterContext::new(cfg));
    let cancel = CancellationToken::new();
    let handle = rt.spawn(run_socks_server(
        Arc::clone(&ctx),
        listener,
        cancel.clone(),
    ));

    *guard = Some(RunningState { ctx, cancel, handle });
    0
}

/// Update live configuration without restarting the listener.
/// Returns 0 on success, -1 if not running, -2 on invalid JSON.
///
/// # Safety
/// `config_json` must be a valid NUL-terminated UTF-8 C string.
#[no_mangle]
pub unsafe extern "C" fn netrouter_update_config(config_json: *const c_char) -> c_int {
    let guard = state_cell().lock();
    let Some(state) = guard.as_ref() else {
        return -1;
    };
    let raw = cstr_to_string(config_json);
    let cfg: RouterConfig = match serde_json::from_str(&raw) {
        Ok(c) => c,
        Err(_) => return -2,
    };
    *state.ctx.config.write() = cfg;
    state.ctx.logs.push("INFO", "Configuration updated live");
    0
}

/// Stop the running router engine cleanly.
#[no_mangle]
pub extern "C" fn netrouter_stop() -> c_int {
    let mut guard = state_cell().lock();
    let Some(state) = guard.take() else {
        return 0;
    };
    state.cancel.cancel();
    state.handle.abort();
    0
}

/// Return a heap-allocated JSON string with live statistics.
/// Free it using `netrouter_free_string`.
#[no_mangle]
pub extern "C" fn netrouter_get_stats() -> *mut c_char {
    let guard = state_cell().lock();
    let json = match guard.as_ref() {
        Some(state) => serde_json::to_string(&state.ctx.stats.snapshot()).unwrap_or_else(|_| "{}".into()),
        None => "{}".into(),
    };
    CString::new(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Return a heap-allocated JSON array of recent log lines.
/// Free it using `netrouter_free_string`.
#[no_mangle]
pub extern "C" fn netrouter_get_logs() -> *mut c_char {
    let guard = state_cell().lock();
    let json = match guard.as_ref() {
        Some(state) => serde_json::to_string(&state.ctx.logs.snapshot()).unwrap_or_else(|_| "[]".into()),
        None => "[]".into(),
    };
    CString::new(json).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Free a string previously returned by this library.
///
/// # Safety
/// `ptr` must have been returned by `netrouter_get_stats` or `netrouter_get_logs`.
#[no_mangle]
pub unsafe extern "C" fn netrouter_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

#[cfg(target_os = "android")]
#[no_mangle]
pub extern "C" fn netrouter_set_protect_cb(cb: Option<state::ProtectFn>) {
    state::set_protect_callback(cb);
}
