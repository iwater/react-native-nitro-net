//! Context types for sockets and servers
//!
//! This module contains the context structures that hold state for
//! active socket connections and server instances.

use std::sync::atomic::AtomicU32;
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};
use rustls::{ServerConfig, ClientConfig, RootCertStore};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
// use log::error;

// -----------------------------------------------------------------------------
// Socket Types
// -----------------------------------------------------------------------------

/// Commands that can be sent to a socket's writer task
pub enum SocketCommand {
    Data(Vec<u8>),
    SetNoDelay(bool),
    SetKeepAlive(bool, u64), // enable, delay_ms
    ShutdownWrite,
    ResetAndDestroy,
}

/// Context for an active socket connection
pub struct SocketContext {
    pub tx: Option<mpsc::Sender<SocketCommand>>,
    pub shutdown_tx: Option<mpsc::Sender<()>>,
    /// reader 任务专用的关闭信号。writer 已占用 `shutdown_tx`（mpsc 容量 1，只能有一个
    /// receiver），因此 reader 需要自己这对通道；否则 `net_destroy_socket` 之后 reader
    /// 仍会卡在 `read()` 上、持有 fd 不释放（R-H5）。
    pub shutdown_reader_tx: Option<mpsc::Sender<()>>,
    pub pause_tx: Option<watch::Sender<bool>>,
    pub timeout_tx: Option<watch::Sender<u64>>,
    pub activity_tx: Option<mpsc::Sender<()>>,
    pub local_addr: String,
    pub remote_addr: String,
    pub is_paused: bool,
    pub verification_error: Arc<Mutex<Option<String>>>,
    pub protocol: Arc<Mutex<Option<String>>>,
    pub cipher: Arc<Mutex<Option<String>>>,
    pub alpn: Arc<Mutex<Option<String>>>,
    pub peer_cert: Arc<Mutex<Option<Vec<u8>>>>,
    pub is_session_reused: Arc<Mutex<bool>>,
    pub sni: Arc<Mutex<Option<String>>>,
    pub last_session: Arc<Mutex<Option<Vec<u8>>>>,
    pub keylog_enabled: Arc<std::sync::atomic::AtomicBool>,
    pub ephemeral_key_info: Arc<Mutex<Option<String>>>,
    pub shared_sigalgs: Arc<Mutex<Option<String>>>,
    pub trace_enabled: Arc<std::sync::atomic::AtomicBool>,
    /// Stores the shared TLS stream for export_keying_material calls.
    pub shared_tls_stream: Arc<Mutex<Option<TlsStreamRef>>>,
}

/// Reference to a shared TLS stream for export_keying_material
pub enum TlsStreamRef {
    Client(crate::stream::SharedClientTlsStream<tokio::net::TcpStream>),
    Server(crate::stream::SharedServerTlsStream<tokio::net::TcpStream>),
    #[cfg(unix)]
    ClientUnix(crate::stream::SharedClientTlsStream<tokio::net::UnixStream>),
    #[cfg(unix)]
    ServerUnix(crate::stream::SharedServerTlsStream<tokio::net::UnixStream>),
}

// -----------------------------------------------------------------------------
// Server Types
// -----------------------------------------------------------------------------

/// Context for an active server
pub struct ServerContext {
    pub shutdown_tx: Option<mpsc::Sender<()>>,
    pub local_addr: String,
    pub max_connections: i32,
    pub current_connections: Arc<AtomicU32>,
    pub want_to_stop: bool,
}

// -----------------------------------------------------------------------------
// TLS Server Types
// -----------------------------------------------------------------------------

/// Context for TLS configuration (SecureContext)
///
/// Can be used for both servers and clients.
pub struct SecureContext {
    pub cert_chain: Arc<Mutex<Option<Vec<CertificateDer<'static>>>>>,
    pub private_key: Arc<Mutex<Option<PrivateKeyDer<'static>>>>,
    pub root_store: Arc<Mutex<RootCertStore>>,
    pub resolver: Arc<Mutex<Option<Arc<crate::tls::DynamicCertResolver>>>>,
    pub ocsp_response: Arc<Mutex<Option<Vec<u8>>>>,
    pub ticket_keys: Arc<Mutex<Option<Vec<u8>>>>,
    // Cached configs (generated on first use)
    pub server_config: Arc<Mutex<Option<Arc<ServerConfig>>>>,
    pub client_config: Arc<Mutex<Option<Arc<ClientConfig>>>>,
}

impl SecureContext {
    pub fn new() -> Self {
        Self {
            cert_chain: Arc::new(Mutex::new(None)),
            private_key: Arc::new(Mutex::new(None)),
            root_store: Arc::new(Mutex::new(RootCertStore::empty())),
            resolver: Arc::new(Mutex::new(None)),
            ocsp_response: Arc::new(Mutex::new(None)),
            ticket_keys: Arc::new(Mutex::new(None)),
            server_config: Arc::new(Mutex::new(None)),
            client_config: Arc::new(Mutex::new(None)),
        }
    }

    pub fn get_server_config(&self) -> Option<Arc<ServerConfig>> {
        let mut config_guard = self.server_config.lock().unwrap();
        if let Some(config) = &*config_guard {
            return Some(config.clone());
        }

        // Generate new config - prefer using resolver which holds the CertifiedKey
        let resolver_opt = self.resolver.lock().unwrap().clone();

        let config = if let Some(resolver) = resolver_opt {
            ServerConfig::builder()
                .with_no_client_auth()
                .with_cert_resolver(resolver)
        } else {
            // No resolver set - this means we don't have cert/key configured
            return None;
        };

        // Ticket keys support
        let ticket_keys_guard = self.ticket_keys.lock().unwrap();
        if let Some(keys) = &*ticket_keys_guard {
            if keys.len() >= 32 {
                 // TODO: implement ticket key management for rustls 0.23
            }
        }

        let mut config = config;
        config.session_storage = crate::runtime::SERVER_SESSION_STORE.clone();
        let config_arc = Arc::new(config);
        *config_guard = Some(config_arc.clone());
        Some(config_arc)
    }

    pub fn get_client_config(&self, reject_unauthorized: bool, socket_id: Option<u32>) -> Arc<ClientConfig> {
        let root_store = self.root_store.lock().unwrap().clone();
        
        let verifier = crate::tls::LazyVerifier {
            reject_unauthorized,
            error: Arc::new(Mutex::new(None)),
            root_cert_store: Arc::new(root_store),
        };

        // For client config, we almost never need client certs (mTLS)
        // Just use no_client_auth for now
        let mut config = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();

        if let Some(id) = socket_id {
            config.key_log = Arc::new(crate::tls::NitroKeyLog { socket_id: Some(id) });
        }

        Arc::new(config)
    }

    pub fn invalidate_cache(&self) {
        *self.server_config.lock().unwrap() = None;
        *self.client_config.lock().unwrap() = None;
    }
}
