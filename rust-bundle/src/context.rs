//! Context types for sockets and servers
//!
//! This module contains the context structures that hold state for
//! active socket connections and server instances.

use std::sync::atomic::{AtomicU32, AtomicU64};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, watch};
use rustls::{ServerConfig, ClientConfig, RootCertStore};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
// use log::error;

// -----------------------------------------------------------------------------
// Socket Types
// -----------------------------------------------------------------------------

/// #82：就地 TLS 升级时 writer 任务向 reader 任务"索要读半区"的请求。
///
/// 明文连接的读/写半区分别被两个任务按值持有，升级必须先把它们收回来重组
/// （`NetWriteHalf::reunite`）。用 oneshot 双向交接：reader 交出自己的半区，
/// writer 握手成功后把新的 TLS 读半区送回去。
pub struct UpgradeRequest {
    pub half_tx: tokio::sync::oneshot::Sender<crate::stream::NetReadHalf>,
    pub new_half_rx: tokio::sync::oneshot::Receiver<crate::stream::NetReadHalf>,
}

/// Commands that can be sent to a socket's writer task
pub enum SocketCommand {
    Data(Vec<u8>),
    SetNoDelay(bool),
    SetKeepAlive(bool, u64), // enable, delay_ms
    ShutdownWrite,
    ResetAndDestroy,
    /// #82：在**已连接的明文 socket** 上就地起 TLS 握手。
    ///
    /// 由 writer 任务执行（它持有写半区）：先向 reader 索要读半区、重组整条流、
    /// 握手、把新的读半区交回去，然后把自己换成 TLS 写半区继续跑。
    /// 成功后发 `NET_EVENT_TLS_READY`（**不是** CONNECT：连接早已建立过）。
    StartTls {
        server_name: String,
        config: Arc<ClientConfig>,
        chain: crate::verified_chain::VerifiedChainSink,
    },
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
    /// 早于 `spawn_socket_tasks` 的 `net_set_timeout` 请求。
    ///
    /// `timeout_tx` 要到 socket **连上**、任务装起来之后才存在；没有这个字段的话，
    /// `connect()` 之前调的 `setTimeout` 会**静默丢弃**（上层 JS 的 `socket.timeout`
    /// 记着值，事件却永远不来）。Node 的超时从调用时刻起算，Agent 正是在 connect 之前
    /// 武装 `agent.timeout` 的 —— 建连时用它作 watch 通道的初值（见 socket.rs）。
    pub pending_timeout_ms: AtomicU64,
    pub activity_tx: Option<mpsc::Sender<()>>,
    pub local_addr: String,
    pub remote_addr: String,
    pub is_paused: bool,
    pub verification_error: Arc<Mutex<Option<String>>>,
    pub protocol: Arc<Mutex<Option<String>>>,
    pub cipher: Arc<Mutex<Option<String>>>,
    /// IANA 名（node `getCipher().standardName`）
    pub cipher_standard_name: Arc<Mutex<Option<String>>>,
    pub alpn: Arc<Mutex<Option<String>>>,
    pub peer_cert: Arc<Mutex<Option<Vec<u8>>>>,
    /// 对端**下发**的证书链（leaf 在前）。node 的 `getPeerCertificate(true)` 用的是
    /// **已验证链**（还会用信任库补齐根），这里只有对端给的那截 —— 服务端下发完整链时
    /// 与 node 逐项一致；只发 leaf 时我们会少一级（登记在 #64）。
    pub peer_cert_chain: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    pub is_session_reused: Arc<Mutex<bool>>,
    pub sni: Arc<Mutex<Option<String>>>,
    /// 最近一次**已完成握手**得到的 session（DER）。getSession 读这里。
    pub last_session: Arc<Mutex<Option<Vec<u8>>>>,
    /// setSession 写入、下一次握手前消费的 session（DER）。getSession 不读这里。
    pub pending_session: Arc<Mutex<Option<Vec<u8>>>>,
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
    /// https 代理：TLS#2（源站）套在 TLS#1（代理）上；对外暴露的始终是**内层**
    ClientOverTls(crate::stream::SharedNestedTlsStream),
    Server(crate::stream::SharedServerTlsStream<tokio::net::TcpStream>),
    #[cfg(unix)]
    ClientUnix(crate::stream::SharedClientTlsStream<tokio::net::UnixStream>),
    #[cfg(unix)]
    ServerUnix(crate::stream::SharedServerTlsStream<tokio::net::UnixStream>),
    /// impersonated（btls）：H1 的 EKM getter 与 socket 任务共用同一个 Ssl
    #[cfg(feature = "impersonate")]
    Btls(crate::stream::SharedProfileTls),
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
    /// `root_store` 里那些锚点的**证书本体**（#75 补根要用；锚点结构本身不含 DER）。
    /// 由 `net_secure_context_add_ca` 与 root_store 同步追加。
    pub root_der_anchors: Arc<Mutex<Vec<CertificateDer<'static>>>>,
    pub resolver: Arc<Mutex<Option<Arc<crate::tls::DynamicCertResolver>>>>,
    pub ocsp_response: Arc<Mutex<Option<Vec<u8>>>>,
    pub ticket_keys: Arc<Mutex<Option<Vec<u8>>>>,
    /// `requestCert: true`：服务端握手时向客户端要证书（node 的 `tls.Server` 选项）。
    /// 之前所有服务端配置都以 `with_no_client_auth()` 收尾 ⇒ 服务端**从不**发
    /// CertificateRequest，客户端配了证书也不会送（mTLS 两格 mtls=no 的根因）。
    pub request_client_cert: Arc<Mutex<bool>>,
    /// `rejectUnauthorized` 在**服务端**这侧的含义：客户端证书校验失败要不要拒绝握手。
    /// `false` ⇒ rustls 的 `allow_unauthenticated()`（不给证书也能连，给了才校验）。
    pub reject_unauthorized: Arc<Mutex<bool>>,
    /// #84：服务端回选的 ALPN 协议列表（rustls 的线缆形态：每项一个字节串）。
    /// `None` = 从未设置（与 rustls 默认一致，不做 ALPN）；`Some(vec![])` = 显式给了空列表，
    /// 实测 node 也是「不协商且不报错」，两者行为相同但来源不同。
    pub alpn: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    // Cached configs (generated on first use)
    pub server_config: Arc<Mutex<Option<Arc<ServerConfig>>>>,
    // 注：原先这里还有一个 client_config 缓存字段，但它**从未被写入过**
    // （get_client_config 每次都新建）。而这份 config 依赖每连接的
    // reject_unauthorized / socket_id，真要做缓存必须按这些参数分键才对 ——
    // 留着只会诱导后人写出错误缓存。Task 19 删除。
}

impl SecureContext {
    pub fn new() -> Self {
        Self {
            cert_chain: Arc::new(Mutex::new(None)),
            private_key: Arc::new(Mutex::new(None)),
            root_store: Arc::new(Mutex::new(RootCertStore::empty())),
            root_der_anchors: Arc::new(Mutex::new(Vec::new())),
            resolver: Arc::new(Mutex::new(None)),
            ocsp_response: Arc::new(Mutex::new(None)),
            ticket_keys: Arc::new(Mutex::new(None)),
            alpn: Arc::new(Mutex::new(None)),
            request_client_cert: Arc::new(Mutex::new(false)),
            reject_unauthorized: Arc::new(Mutex::new(true)),
            server_config: Arc::new(Mutex::new(None)),
        }
    }

    pub fn get_server_config(&self) -> Option<Arc<ServerConfig>> {
        let mut config_guard = self.server_config.lock().unwrap();
        if let Some(config) = &*config_guard {
            return Some(config.clone());
        }

        // Generate new config - prefer using resolver which holds the CertifiedKey
        let resolver_opt = self.resolver.lock().unwrap().clone();

        // `requestCert: true` ⇒ 向客户端要证书。`rejectUnauthorized: false` 用
        // `allow_unauthenticated()` 放行「没给证书」的客户端，给了就照常校验；
        // 没有 ca ⇒ 没有可用的信任锚，退回 no_client_auth（与 rustls 的要求一致）。
        let request_client_cert = *self.request_client_cert.lock().unwrap();
        let reject_client = *self.reject_unauthorized.lock().unwrap();
        let client_roots = self.root_store.lock().unwrap().clone();
        let config = if let Some(resolver) = resolver_opt {
            let builder = ServerConfig::builder();
            let builder = if request_client_cert && !client_roots.is_empty() {
                let mut verifier_builder =
                    rustls::server::WebPkiClientVerifier::builder(Arc::new(client_roots));
                if !reject_client {
                    verifier_builder = verifier_builder.allow_unauthenticated();
                }
                match verifier_builder.build() {
                    Ok(verifier) => builder.with_client_cert_verifier(verifier),
                    Err(e) => {
                        eprintln!("server config: client verifier build failed: {:?}; using no_client_auth", e);
                        builder.with_no_client_auth()
                    }
                }
            } else {
                builder.with_no_client_auth()
            };
            builder.with_cert_resolver(resolver)
        } else {
            // No resolver set - this means we don't have cert/key configured
            return None;
        };

        let mut config = config;
        // Ticket keys support (rustls 0.23 `ProducesTickets` backed by ring AES-256-GCM)
        let ticket_keys_guard = self.ticket_keys.lock().unwrap();
        if let Some(keys) = &*ticket_keys_guard {
            if let Some(ticketer) = StaticTicketKeys::from_bytes(keys) {
                config.ticketer = Arc::new(ticketer);
            }
        }

        config.session_storage = crate::runtime::SERVER_SESSION_STORE.clone();
        // #84：node 的 https server 默认对 h1 客户端回答 `http/1.1`，`tls.Server` 按
        // `ALPNProtocols` 回选（**服务端偏好序**）；没有交集时握手失败（alert 120）。
        // rustls 只在列表非空时才做协商，所以空列表与 None 的行为一致（不协商、不报错）。
        if let Some(alpn) = &*self.alpn.lock().unwrap() {
            config.alpn_protocols = alpn.clone();
        }
        let config_arc = Arc::new(config);
        *config_guard = Some(config_arc.clone());
        Some(config_arc)
    }

    /// 构造客户端 TLS 配置。
    ///
    /// `verification_error` 是调用方（socket ctx）的 error 槽，**必须由调用方传入**：
    /// 原先这里新建了一个孤儿 Arc，于是 `net_get_authorization_error()` 永远读不到东西（R-H10）。
    ///
    /// `chain_sink` 同理是**每条连接**的槽（#75）：本函数每次调用都新建 config 与 verifier
    /// （没有缓存），所以 sink 天然按连接隔离，不会把一条连接的链记到另一条上。
    /// 外层（代理跳）传 `None` —— 那层的 TLS 不对外暴露元数据。
    pub fn get_client_config(
        &self,
        reject_unauthorized: bool,
        socket_id: Option<u32>,
        verification_error: Arc<Mutex<Option<String>>>,
        chain_sink: Option<crate::verified_chain::VerifiedChainSink>,
    ) -> Arc<ClientConfig> {
        // Node：`ca` 缺省 = 系统默认 CA，**显式给了才替换**。
        // 空根库通常来自「只配了 cert/key 的 mTLS 上下文」——必须回退系统根，
        // 否则 LazyVerifier 在 reject_unauthorized=true 下直接报
        // "No root certificates available for verification"，连证书链都不验。
        let configured = self.root_store.lock().unwrap().clone();
        let configured_der_anchors = self.root_der_anchors.lock().unwrap().clone();
        let (root_store, root_der_anchors) = if configured.is_empty() {
            (
                crate::runtime::DEFAULT_ROOT_STORE.clone(),
                crate::runtime::DEFAULT_ROOT_CERTS.clone(),
            )
        } else {
            (
                Arc::new(configured),
                Arc::new(configured_der_anchors),
            )
        };

        // builder 会被 with_client_auth_cert 消耗掉、出错时要重建，所以把 verifier 的
        // 构造抽成闭包（注意 error 槽用 clone，不能再造一个孤儿）。
        let make_verifier = || crate::tls::LazyVerifier {
            reject_unauthorized,
            error: verification_error.clone(),
            root_cert_store: root_store.clone(),
            root_der_anchors: root_der_anchors.clone(),
            chain: chain_sink.clone(),
        };

        // mTLS（R-H11）：secure context 里配了 cert/key 就当客户端证书带上。
        // 失败时回退到 no_client_auth 并记 error —— 客户端证书有问题不该让整条连接都建不起来
        // （服务端若要求 mTLS，会在握手阶段明确报错）。
        let cert_chain = self.cert_chain.lock().unwrap().clone();
        // PrivateKeyDer 不是 Clone，rustls 提供了 clone_key() 专用于此（返回 'static）
        let private_key = self
            .private_key
            .lock()
            .unwrap()
            .as_ref()
            .map(|k| k.clone_key());

        let mut config = match (cert_chain, private_key) {
            (Some(chain), Some(key)) if !chain.is_empty() => {
                let builder = ClientConfig::builder()
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(make_verifier()));
                match builder.with_client_auth_cert(chain, key) {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        log::error!(
                            "get_client_config: with_client_auth_cert failed: {:?}; falling back to no client auth",
                            e
                        );
                        ClientConfig::builder()
                            .dangerous()
                            .with_custom_certificate_verifier(Arc::new(make_verifier()))
                            .with_no_client_auth()
                    }
                }
            }
            _ => ClientConfig::builder()
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(make_verifier()))
                .with_no_client_auth(),
        };

        if let Some(id) = socket_id {
            config.key_log = Arc::new(crate::tls::NitroKeyLog { socket_id: Some(id) });
        }

        Arc::new(config)
    }

    pub fn invalidate_cache(&self) {
        *self.server_config.lock().unwrap() = None;
    }
}

/// 把 node 的 ALPN 线缆形态（每项 `1 字节长度 + 内容`，见 node `tls.js::convertProtocols`）
/// 解成 rustls 的协议列表。截断/长度为 0 的项直接停止 —— JS 侧已经按 node 校验过输入，
/// 这里只保证坏输入不会 panic。
pub fn parse_alpn_wire(bytes: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let len = bytes[i] as usize;
        i += 1;
        if len == 0 || i + len > bytes.len() {
            break;
        }
        out.push(bytes[i..i + len].to_vec());
        i += len;
    }
    out
}

/// Static TLS session ticket key implementation for rustls 0.23 using ring AES-256-GCM.
///
/// Wire format: `[key_name: 16][nonce: 12][ciphertext + 16-byte GCM tag]`.
struct StaticTicketKeys {
    key_name: [u8; 16],
    key: ring::aead::LessSafeKey,
    rng: ring::rand::SystemRandom,
}

impl std::fmt::Debug for StaticTicketKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StaticTicketKeys")
            .field("key_name", &hex::encode(self.key_name))
            .finish()
    }
}

impl StaticTicketKeys {
    fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 32 {
            return None;
        }
        let mut key_name = [0u8; 16];
        key_name.copy_from_slice(&bytes[0..16]);
        let key_bytes: [u8; 32] = if bytes.len() >= 48 {
            let mut k = [0u8; 32];
            k.copy_from_slice(&bytes[16..48]);
            k
        } else {
            let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
            let mut k = [0u8; 32];
            k.copy_from_slice(digest.as_ref());
            k
        };
        let unbound = ring::aead::UnboundKey::new(&ring::aead::AES_256_GCM, &key_bytes).ok()?;
        Some(Self {
            key_name,
            key: ring::aead::LessSafeKey::new(unbound),
            rng: ring::rand::SystemRandom::new(),
        })
    }
}

impl rustls::server::ProducesTickets for StaticTicketKeys {
    fn enabled(&self) -> bool {
        true
    }

    fn lifetime(&self) -> u32 {
        300
    }

    fn encrypt(&self, plain: &[u8]) -> Option<Vec<u8>> {
        use ring::rand::SecureRandom;
        let mut nonce_bytes = [0u8; 12];
        self.rng.fill(&mut nonce_bytes).ok()?;
        let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = plain.to_vec();
        self.key
            .seal_in_place_append_tag(nonce, ring::aead::Aad::from(&self.key_name), &mut in_out)
            .ok()?;
        let mut out = Vec::with_capacity(16 + 12 + in_out.len());
        out.extend_from_slice(&self.key_name);
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&in_out);
        Some(out)
    }

    fn decrypt(&self, cipher: &[u8]) -> Option<Vec<u8>> {
        if cipher.len() < 16 + 12 + 16 {
            return None;
        }
        // Check key name without early return timing leak on content
        let mut diff = 0u8;
        for i in 0..16 {
            diff |= cipher[i] ^ self.key_name[i];
        }
        if diff != 0 {
            return None;
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&cipher[16..28]);
        let nonce = ring::aead::Nonce::assume_unique_for_key(nonce_bytes);
        let mut in_out = cipher[28..].to_vec();
        let plain = self
            .key
            .open_in_place(nonce, ring::aead::Aad::from(&self.key_name), &mut in_out)
            .ok()?;
        Some(plain.to_vec())
    }
}

// clippy::new_without_default：有 `pub fn new()` 就该有 `Default`，
// 否则 `Default::default()` 拿不到这个类型。直接委托给 `new()`，两边不会漂移。
impl Default for SecureContext {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod ticket_key_tests {
    use super::StaticTicketKeys;
    use rustls::server::ProducesTickets;

    #[test]
    fn ticket_keys_round_trip_and_reject_tampering() {
        let key_a = [0x11u8; 48];
        let key_b = [0x22u8; 48];
        let a = StaticTicketKeys::from_bytes(&key_a).expect("valid 48-byte key");
        let b = StaticTicketKeys::from_bytes(&key_b).expect("valid 48-byte key");
        assert!(StaticTicketKeys::from_bytes(&[0u8; 16]).is_none());

        let plain = b"session-ticket-payload";
        let ct = a.encrypt(plain).expect("encrypt should succeed");
        assert_eq!(a.decrypt(&ct).as_deref(), Some(plain.as_slice()));
        assert!(b.decrypt(&ct).is_none());

        let mut tampered = ct.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(a.decrypt(&tampered).is_none());
        assert!(a.decrypt(&[0u8; 10]).is_none());

        // 32-byte key path also works via SHA-256 derivation
        let short = StaticTicketKeys::from_bytes(&[0x33u8; 32]).expect("valid 32-byte key");
        let ct2 = short.encrypt(plain).expect("encrypt should succeed");
        assert_eq!(short.decrypt(&ct2).as_deref(), Some(plain.as_slice()));
    }
}
