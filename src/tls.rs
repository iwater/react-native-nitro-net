//! TLS-specific functionality
//!
//! This module contains the custom certificate verifier for handling
//! `rejectUnauthorized` option in TLS connections.

use std::sync::{Arc, Mutex};

use log::debug;
use rustls::client::danger::{ServerCertVerified, ServerCertVerifier, HandshakeSignatureValid};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error, RootCertStore, SignatureScheme, NamedGroup, KeyLog};
use rustls::client::{Tls12ClientSessionValue, Tls13ClientSessionValue};
use rustls::server::{ResolvesServerCert, ClientHello};
use rustls::sign::CertifiedKey;
use dashmap::DashMap;

// -----------------------------------------------------------------------------
// Keylogging
// -----------------------------------------------------------------------------

/// Custom keylogger that emits keylog events to JS.
/// This allows standard tools like Wireshark to decrypt the TLS traffic.
#[derive(Debug)]
pub struct NitroKeyLog {
    pub socket_id: Option<u32>,
}

impl KeyLog for NitroKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let line = format!("{} {} {}\n", label, hex::encode(client_random), hex::encode(secret));
        let id = self.socket_id.unwrap_or(0); // 0 means global/unassociated
        crate::runtime::emit_event(id, crate::types::NET_EVENT_KEYLOG, line.as_bytes());
    }
}

// -----------------------------------------------------------------------------
// Certificate Verifier
// -----------------------------------------------------------------------------

/// Custom certificate verifier that can bypass verification when `reject_unauthorized` is false.
///
/// This allows connecting to servers with self-signed or untrusted certificates when
/// the user explicitly sets `rejectUnauthorized: false` in the connection options.
#[derive(Debug)]
pub struct LazyVerifier {
    pub reject_unauthorized: bool,
    pub error: Arc<Mutex<Option<String>>>,
    pub root_cert_store: Arc<RootCertStore>,
    /// 信任锚的证书本体（#75）。只用于**把握手结果之外的事实记下来**，
    /// 不参与校验决定 —— 决定仍由 `root_cert_store` 那条路径给出。
    pub root_der_anchors: Arc<Vec<rustls::pki_types::CertificateDer<'static>>>,
    /// 每条连接一个槽；成功校验时把**已验证链**写进去（node 的
    /// `getPeerCertificate(true)` 形状）。没有它（外层代理 TLS）就什么都不记。
    pub chain: Option<crate::verified_chain::VerifiedChainSink>,
}

// 注：原有一个 `LazyVerifier::new(reject_unauthorized)` 便利构造，它内部总是新建
// **空** root store 和**孤儿** error 槽 —— 两处调用点（Unix TLS 路径、SecureContext 的
// 客户端配置）都因此接错线（R-H10/R-H11）。Task 19 把它删掉，改为两处都显式构造：
// error 槽来自 socket ctx、root store 来自 `runtime::DEFAULT_ROOT_STORE`。

impl ServerCertVerifier for LazyVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let name_str = match server_name {
            ServerName::DnsName(dns) => dns.as_ref().to_string(),
            ServerName::IpAddress(ip) => format!("{:?}", ip),
            _ => "Unknown".to_string(),
        };

        debug!(
            "LazyVerifier: verifying cert for {}, reject_unauthorized={}",
            name_str, self.reject_unauthorized
        );

        // If root store is empty, we can't properly verify
        // If reject_unauthorized is false, just accept
        if self.root_cert_store.is_empty() {
            debug!("LazyVerifier: root cert store is empty");
            if self.reject_unauthorized {
                let err_msg = "No root certificates available for verification".to_string();
                let mut err_guard = self.error.lock().unwrap();
                *err_guard = Some(err_msg.clone());
                return Err(Error::General(err_msg));
            } else {
                debug!("LazyVerifier: bypassing verification (no roots, reject_unauthorized=false)");
                return Ok(ServerCertVerified::assertion());
            }
        }

        // Build verifier with available roots
        let verifier = match rustls::client::WebPkiServerVerifier::builder(self.root_cert_store.clone()).build() {
            Ok(v) => v,
            Err(e) => {
                let err_msg = format!("Failed to build verifier: {:?}", e);
                debug!("LazyVerifier: {}", err_msg);
                if self.reject_unauthorized {
                    let mut err_guard = self.error.lock().unwrap();
                    *err_guard = Some(err_msg.clone());
                    return Err(Error::General(err_msg));
                } else {
                    return Ok(ServerCertVerified::assertion());
                }
            }
        };
        
        let res = verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );

        if let Err(e) = &res {
            debug!("LazyVerifier: default verification failed for {}: {}", name_str, e);
            let mut err_guard = self.error.lock().unwrap();
            *err_guard = Some(e.to_string());
        } else {
            debug!("LazyVerifier: default verification passed for {}", name_str);
            // Clear any previous error if verification passed
            let mut err_guard = self.error.lock().unwrap();
            *err_guard = None;
            // #75：只有**真校验通过**才记已验证链。校验失败时 node 也回落到对端下发的链
            // （#64 实测），所以 `reject_unauthorized:false` 那条路上这里同样不记。
            if let Some(sink) = &self.chain {
                if let Some(chain) = crate::verified_chain::build_verified_chain(
                    end_entity,
                    intermediates,
                    &self.root_der_anchors,
                    now,
                ) {
                    *sink.lock().unwrap() = Some(chain);
                }
            }
        }

        if self.reject_unauthorized {
            if res.is_err() {
                 debug!("LazyVerifier: rejecting connection to {} due to verification error", name_str);
            }
            res
        } else {
            debug!("LazyVerifier: bypassing verification error for {} because reject_unauthorized is false", name_str);
            Ok(ServerCertVerified::assertion())
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

// -----------------------------------------------------------------------------
// Session Store
// -----------------------------------------------------------------------------

use rustls::client::ClientSessionStore;

/// Proxy session store that emits events when a new session ticket is received.
#[derive(Debug)]
pub struct ProxyClientSessionStore {
    socket_id: u32,
    inner: Arc<dyn ClientSessionStore>,
}

impl ProxyClientSessionStore {
    pub fn new(socket_id: u32, inner: Arc<dyn ClientSessionStore>) -> Self {
        Self {
            socket_id,
            inner,
        }
    }

    /// 命中缓存 → 写回本 socket 的复用标志
    ///
    /// 不能用全局标志：并发握手下会被其他 socket 覆盖，
    /// 导致 `net_is_session_reused` 返回错误值（见计划 R-M1）。
    fn mark_session_reused(&self) {
        if let Some(ctx) = crate::runtime::SOCKET_MAP.get(&self.socket_id) {
            *ctx.is_session_reused.lock().unwrap() = true;
        }
    }
}

impl ClientSessionStore for ProxyClientSessionStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(&self, server_name: ServerName<'static>, value: Tls12ClientSessionValue) {
        debug!("ProxyClientSessionStore: set_tls12_session for {:?}", server_name);

        // 注：这里以前会把一个 dummy 字节串（vec![1,2,12,0]）塞进 ctx.last_session，让
        // net_get_session() 看起来"有 session 可用"。但 rustls 的会话值无法序列化，
        // 那段数据从未参与任何恢复 —— 是纯粹的假实现，Task 20 删除（假实现比没有更糟）。

        self.inner.set_tls12_session(server_name, value);
        
        // Emit session event to JS
        debug!("Emitting NET_EVENT_SESSION for socket {}", self.socket_id);
        crate::runtime::emit_event(self.socket_id, crate::types::NET_EVENT_SESSION, &[]);
    }

    fn tls12_session(&self, server_name: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        debug!("ProxyClientSessionStore: tls12_session lookup for {:?}", server_name);
        let res = self.inner.tls12_session(server_name);
        if res.is_some() {
            self.mark_session_reused();
        }
        res
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'_>) {
        self.inner.remove_tls12_session(&server_name.to_owned());
    }

    fn insert_tls13_ticket(&self, server_name: ServerName<'static>, value: Tls13ClientSessionValue) {
        debug!("ProxyClientSessionStore: insert_tls13_ticket for {:?}", server_name);

        // 注：同 set_tls12_session —— 这里以前写 dummy（vec![1,3,13,1]）冒充"有 session"，
        // 但 rustls 不会把会话序列化成字节，那段数据从未参与恢复。Task 20 删除。

        self.inner.insert_tls13_ticket(server_name, value);
        
        // Emit session event to JS
        debug!("Emitting NET_EVENT_SESSION for socket {}", self.socket_id);
        crate::runtime::emit_event(self.socket_id, crate::types::NET_EVENT_SESSION, &[]);
    }

    fn take_tls13_ticket(&self, server_name: &ServerName<'_>) -> Option<Tls13ClientSessionValue> {
        debug!("ProxyClientSessionStore: take_tls13_ticket for {:?}", server_name);
        let res = self.inner.take_tls13_ticket(&server_name.to_owned());
        if res.is_some() {
            self.mark_session_reused();
        }
        res
    }
}

// -----------------------------------------------------------------------------
// SNI Resolver
// -----------------------------------------------------------------------------

/// Dynamic certificate resolver for SNI (Server Name Indication) support.
///
/// Maintains a mapping from hostnames to certificates, allowing a single
/// server to serve multiple domains.
use std::sync::RwLock;

pub struct DynamicCertResolver {
    pub certs: DashMap<String, Arc<CertifiedKey>>,
    pub default_cert: RwLock<Option<Arc<CertifiedKey>>>,
}

impl std::fmt::Debug for DynamicCertResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DynamicCertResolver")
            .field("certs_count", &self.certs.len())
            .field("has_default", &self.default_cert.read().unwrap().is_some())
            .finish()
    }
}

impl DynamicCertResolver {
    pub fn new(default_cert: Option<CertifiedKey>) -> Self {
        Self {
            certs: DashMap::new(),
            default_cert: RwLock::new(default_cert.map(Arc::new)),
        }
    }

    pub fn add_cert(&self, hostname: String, cert: CertifiedKey) {
        debug!("DynamicCertResolver: adding cert for hostname: '{}'", hostname);
        self.certs.insert(hostname, Arc::new(cert));
    }
    
    pub fn set_default_cert(&self, cert: CertifiedKey) {
        debug!("DynamicCertResolver: setting default cert");
        *self.default_cert.write().unwrap() = Some(Arc::new(cert));
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, client_hello: ClientHello) -> Option<Arc<CertifiedKey>> {
        if let Some(sni) = client_hello.server_name() {
            debug!("DynamicCertResolver: resolving cert for SNI: {}", sni);
            if let Some(cert) = self.certs.get(sni) {
                return Some(cert.clone());
            }
        }
        
        // Use default cert if available
        let default = self.default_cert.read().unwrap();
        if let Some(cert) = &*default {
             debug!("DynamicCertResolver: using default cert");
             Some(cert.clone())
        } else {
             debug!("DynamicCertResolver: no default cert available");
             None
        }
    }
}
