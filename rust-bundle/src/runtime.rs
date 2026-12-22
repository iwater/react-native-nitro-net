//! Runtime and global state management
//!
//! This module contains the Tokio runtime initialization and global
//! state maps for sockets, servers, and secure contexts.

use std::os::raw::c_int;
use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use lazy_static::lazy_static;
use log::info;
use once_cell::sync::OnceCell;
use tokio::runtime::{Builder, Runtime};

use crate::context::{SecureContext, ServerContext, SocketContext};
use crate::http_parser::HttpParserState;
use crate::types::{CallbackPtr, NetConfig, SendPtr};

// -----------------------------------------------------------------------------
// Runtime
// -----------------------------------------------------------------------------

/// Global Runtime instance with lazy initialization
pub static RUNTIME: OnceCell<Runtime> = OnceCell::new();

/// Get or initialize the Runtime
pub fn get_runtime() -> &'static Runtime {
    RUNTIME.get_or_init(|| init_runtime_with_config(NetConfig::default()))
}

/// Initialize Runtime with custom configuration
pub fn init_runtime_with_config(config: NetConfig) -> Runtime {
    let mut builder = Builder::new_multi_thread();

    if config.worker_threads > 0 {
        builder.worker_threads(config.worker_threads as usize);
        info!(
            "Runtime initialized with {} worker threads",
            config.worker_threads
        );
    } else {
        info!("Runtime initialized with default worker threads");
    }

    builder
        .enable_all()
        .build()
        .expect("Failed to create Tokio runtime")
}

// -----------------------------------------------------------------------------
// Global State Maps
// -----------------------------------------------------------------------------

/// TLS 握手超时（客户端 connect 与服务端 accept 共用）。
///
/// 对端只完成 TCP 连接却不推进 TLS 握手时，握手 future 会一直 pending ——
/// 连接数计数（max_connections）就这么被僵尸连接占满（R-M9）。
/// 先硬编码，后续需要再走 FFI 配置。
pub const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

lazy_static! {
    /// Socket context map - using DashMap for lock-free concurrent access
    pub static ref SOCKET_MAP: DashMap<u32, SocketContext> = DashMap::new();
    
    /// Server context map - using DashMap for lock-free concurrent access
    pub static ref SERVER_MAP: DashMap<u32, ServerContext> = DashMap::new();
    
    /// Secure context map for TLS server configurations
    pub static ref SECURE_CONTEXT_MAP: DashMap<u32, SecureContext> = DashMap::new();

    /// HTTP parser state (parser + pending JSON cache)
    pub static ref HTTP_PARSER_MAP: DashMap<u32, Mutex<HttpParserState>> = DashMap::new();
    
    /// Atomic counter for generating unique IDs
    pub static ref NEXT_ID: AtomicU32 = AtomicU32::new(1);

    /// Global callback for event notifications to C layer
    pub static ref GLOBAL_CALLBACK: Mutex<Option<(CallbackPtr, SendPtr)>> = Mutex::new(None);

    /// Global client session store for resumption
    pub static ref CLIENT_SESSION_STORE: Arc<tokio_rustls::rustls::client::ClientSessionMemoryCache> = Arc::new(tokio_rustls::rustls::client::ClientSessionMemoryCache::new(1024));
    
    /// Global server session store for resumption
    pub static ref SERVER_SESSION_STORE: Arc<tokio_rustls::rustls::server::ServerSessionMemoryCache> = tokio_rustls::rustls::server::ServerSessionMemoryCache::new(1024);

    /// 默认信任库的**证书本体**（与 `DEFAULT_ROOT_STORE` 同源、同一次加载）。
    ///
    /// `#75` 需要它：`rustls::RootCertStore` 里的锚点只有 subject/SPKI
    /// （`pki_types::TrustAnchor` 没有整证书字段），补不出 node 那条「根」。
    /// 使用 `webpki-root-certs`（含完整 DER）叠加系统根库，保证默认信任库
    /// 下的验证链都能补齐根证书。
    pub static ref DEFAULT_ROOT_CERTS: Arc<Vec<rustls::pki_types::CertificateDer<'static>>> = {
        let mut out: Vec<rustls::pki_types::CertificateDer<'static>> = Vec::new();
        for cert in webpki_root_certs::TLS_SERVER_ROOT_CERTS {
            out.push(cert.clone().into_owned());
        }
        for cert in rustls_native_certs::load_native_certs().certs {
            out.push(cert);
        }
        Arc::new(out)
    };

    /// 默认客户端 RootCertStore（webpki 完整 DER 根 + 系统证书），进程内只加载一次
    ///
    /// `rustls_native_certs::load_native_certs()` 在 macOS/iOS 上会查 Keychain、阻塞
    /// worker 数十毫秒；原先每条"无 secure-context"的 TLS 连接都要做一次，还要重建
    /// 整个 store（R-H9）。缓存之后每次连接只是 `Arc::clone`（O(1)）。
    pub static ref DEFAULT_ROOT_STORE: Arc<rustls::RootCertStore> = {
        let mut store = rustls::RootCertStore::empty();
        for cert in DEFAULT_ROOT_CERTS.iter() {
            let _ = store.add(cert.clone());
        }
        Arc::new(store)
    };
}

// -----------------------------------------------------------------------------
// Event Emission
// -----------------------------------------------------------------------------

/// Emit an event to the C callback
///
/// NOTE: 回调指针取出后立即释放锁——既避免回调链同步重入 FFI 时死锁
/// （`std::sync::Mutex` 不可重入），也避免所有 socket 的事件在这把全局锁上串行化。
/// 回调指针只在 `net_init*` 时安装、运行期不变，因此拷贝出来再调用是安全的。
pub fn emit_event(id: u32, event_type: c_int, data: &[u8]) {
    let cb_opt = { *GLOBAL_CALLBACK.lock().unwrap() };
    if cb_opt.is_none() {
        log::warn!("emit_event({}, type={}) with no callback installed", id, event_type);
    }
    if let Some((cb, context_ptr)) = cb_opt {
        let data_ptr = if data.is_empty() {
            std::ptr::null()
        } else {
            data.as_ptr()
        };
        cb(id, event_type, data_ptr, data.len(), context_ptr.0);
    }
}
