//! Runtime and global state management
//!
//! This module contains the Tokio runtime initialization and global
//! state maps for sockets, servers, and secure contexts.

use std::os::raw::c_int;
use std::sync::atomic::{AtomicBool, AtomicU32};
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

    /// Flag to track if a session was used from the store for the current handshake
    pub static ref LAST_SESSION_REUSE_ATTEMPTED: AtomicBool = AtomicBool::new(false);
    
    /// Global callback for event notifications to C layer
    pub static ref GLOBAL_CALLBACK: Mutex<Option<(CallbackPtr, SendPtr)>> = Mutex::new(None);

    /// Global client session store for resumption
    pub static ref CLIENT_SESSION_STORE: Arc<tokio_rustls::rustls::client::ClientSessionMemoryCache> = Arc::new(tokio_rustls::rustls::client::ClientSessionMemoryCache::new(1024));
    
    /// Global server session store for resumption
    pub static ref SERVER_SESSION_STORE: Arc<tokio_rustls::rustls::server::ServerSessionMemoryCache> = tokio_rustls::rustls::server::ServerSessionMemoryCache::new(1024);
}

// -----------------------------------------------------------------------------
// Event Emission
// -----------------------------------------------------------------------------

/// Emit an event to the C callback
pub fn emit_event(id: u32, event_type: c_int, data: &[u8]) {
    let cb_guard = GLOBAL_CALLBACK.lock().unwrap();
    if let Some((cb, context_ptr)) = *cb_guard {
        let data_ptr = if data.is_empty() {
            std::ptr::null()
        } else {
            data.as_ptr()
        };
        cb(id, event_type, data_ptr, data.len(), context_ptr.0);
    }
}
