//! #78 正向对照：默认 rustls 路径"命中会话缓存却从不恢复"，到底卡在哪一道关。
//!
//! 背景（#76 实测）：同一个 host 连第二次，`ProxyClientSessionStore::take_tls13_ticket`
//! 确实命中，但第二次连接的 ClientHello 里**根本没有** `pre_shared_key` 扩展，
//! node 服务端也报 `reused=false` ⇒ rustls 在拿到 session 之后又自己作罢了。
//! `client/hs.rs:1090-1126` 的 `retrieve()` 里 take 之后只剩两道关卡：
//! `compatible_config(&config.verifier, &config.client_auth_cert_resolver)`
//! （`msgs/persist.rs:251-273`，用 `Weak::ptr_eq` 比 **Arc 身份**）与 `has_expired()`。
//!
//! 下面四条**必须成对读**，单看任何一条都不构成定性：
//!   A 生产形态（每连接新建 `ClientConfig`：verifier 与 client-auth resolver 都是新 Arc）
//!     ⇒ 第二次仍 `Full`，且 store 确实命中过（`take_hits ≥ 1`）——
//!       这一条把"是 Arc 身份作罢"与"票据压根没存进来"区分开。
//!   B 同一份 `ClientConfig` 复用两次 ⇒ 第二次 `Resumed`
//!     ⇒ 服务端 / ticketer / store / `handshake_kind` 这条链本身没毛病（正向对照）。
//!   C 两份 config，**verifier Arc 与 resolver Arc 都共享** ⇒ `Resumed`
//!     ⇒ 唯一的坎就是那两个 Arc 的身份，不是时效、不是 SNI、不是套件。
//!   D 两份 config，只共享 verifier Arc（resolver 仍是新 Arc）⇒ 仍 `Full`
//!     ⇒ 真要修，**两个** Arc 都得按连接参数分键复用；只把 verifier 提出来不够。
//!
//! 顺带钉住两条本仓反复踩过的执行事实：rustls 服务端默认 `NeverProducesTickets`
//! 必须显式装 `crypto::ring::Ticketer`（T2 spike 的教训），以及 TLS1.3 的
//! NewSessionTicket 在握手**之后**才到，连接必须留一留，否则 store 里是空的。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionMemoryCache, ClientSessionStore, Resumption};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::sign::CertifiedKey;
use rustls::{
    ClientConfig, DigitallySignedStruct, Error, HandshakeKind, ServerConfig, SignatureScheme,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const LEAF_PEM: &str = include_str!("./cert.pem");
const LEAF_KEY: &str = include_str!("./key.pem");

/// 只关心 Arc 身份，不想让信任判定掺进来 ⇒ 一律放行。
/// （恢复与否由 `compatible_config` 决定，与证书内容无关。）
#[derive(Debug)]
struct AcceptAll;

impl ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// 等价于 `with_no_client_auth()` 每次新建的那个 Arc。
#[derive(Debug)]
struct NoAuth;

impl rustls::client::ResolvesClientCert for NoAuth {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        None
    }

    fn has_certs(&self) -> bool {
        false
    }
}

/// 包一层计数，专门用来证明"take 确实返回过 Some"—— 否则 A 组什么都没说明。
#[derive(Debug)]
struct CountingStore {
    inner: ClientSessionMemoryCache,
    take_hits: AtomicUsize,
}

impl CountingStore {
    fn new(sessions: usize) -> Self {
        Self {
            inner: ClientSessionMemoryCache::new(sessions),
            take_hits: AtomicUsize::new(0),
        }
    }
}

impl ClientSessionStore for CountingStore {
    fn set_kx_hint(&self, server_name: ServerName<'static>, group: rustls::NamedGroup) {
        self.inner.set_kx_hint(server_name, group);
    }

    fn kx_hint(&self, server_name: &ServerName<'_>) -> Option<rustls::NamedGroup> {
        self.inner.kx_hint(server_name)
    }

    fn set_tls12_session(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls12ClientSessionValue,
    ) {
        self.inner.set_tls12_session(server_name, value);
    }

    fn tls12_session(
        &self,
        server_name: &ServerName<'_>,
    ) -> Option<rustls::client::Tls12ClientSessionValue> {
        self.inner.tls12_session(server_name)
    }

    fn remove_tls12_session(&self, server_name: &ServerName<'static>) {
        self.inner.remove_tls12_session(server_name);
    }

    fn insert_tls13_ticket(
        &self,
        server_name: ServerName<'static>,
        value: rustls::client::Tls13ClientSessionValue,
    ) {
        self.inner.insert_tls13_ticket(server_name, value);
    }

    fn take_tls13_ticket(
        &self,
        server_name: &ServerName<'static>,
    ) -> Option<rustls::client::Tls13ClientSessionValue> {
        let res = self.inner.take_tls13_ticket(server_name);
        if res.is_some() {
            self.take_hits.fetch_add(1, Ordering::SeqCst);
        }
        res
    }
}

/// `verifier` 与 `resolver` 由调用方决定是"新 Arc"还是"共享 Arc" —— 这是本文件唯一的变量。
fn client_config(store: Arc<CountingStore>, verifier: Arc<AcceptAll>, resolver: Arc<NoAuth>) -> ClientConfig {
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_cert_resolver(resolver);
    cfg.resumption = Resumption::store(store);
    cfg
}

/// 只下发叶证书的服务端；必须显式装 ticketer，否则连票据都没有（`NeverProducesTickets`）。
async fn spawn_server() -> u16 {
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut LEAF_PEM.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut LEAF_KEY.as_bytes())
        .unwrap()
        .unwrap();
    let mut sc = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    sc.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();
    sc.send_tls13_tickets = 4;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(sc));
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut s) = acceptor.accept(tcp).await else { return };
                let mut b = [0u8; 1];
                if s.read_exact(&mut b).await.is_ok() {
                    let _ = s.write_all(b"ok").await;
                    let _ = s.flush().await;
                }
                // 保住连接，让 NewSessionTicket 真的发出去
                let _ = tokio::time::timeout(Duration::from_millis(600), s.read(&mut b)).await;
            });
        }
    });
    port
}

/// 连一次，返回握手类型。
async fn connect_once(cfg: Arc<ClientConfig>, port: u16) -> Option<HandshakeKind> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let domain = ServerName::try_from("localhost").unwrap();
    let mut s = tokio_rustls::TlsConnector::from(cfg)
        .connect(domain, tcp)
        .await
        .unwrap();
    s.write_all(b"x").await.unwrap();
    let mut b = [0u8; 2];
    let _ = s.read(&mut b).await;
    // TLS1.3 的票据在握手之后才到：不留这一会儿，store 里根本没东西
    let mut extra = [0u8; 1];
    let _ = tokio::time::timeout(Duration::from_millis(400), s.read(&mut extra)).await;
    let kind = s.get_ref().1.handshake_kind();
    let _ = s.shutdown().await;
    kind
}

fn install_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// A 生产形态：每连接新建 config（两个 Arc 都是新的）⇒ 命中，但不恢复。
#[tokio::test]
async fn a_per_connection_config_hits_the_store_but_never_resumes() {
    install_provider();
    let port = spawn_server().await;
    let store = Arc::new(CountingStore::new(16));

    let first = connect_once(Arc::new(client_config(store.clone(), Arc::new(AcceptAll), Arc::new(NoAuth))), port).await;
    assert_eq!(first, Some(HandshakeKind::Full), "首条连接必须是完整握手");

    let second = connect_once(Arc::new(client_config(store.clone(), Arc::new(AcceptAll), Arc::new(NoAuth))), port).await;
    assert_eq!(
        second,
        Some(HandshakeKind::Full),
        "A 组：每连接新建 config ⇒ 第二次仍是完整握手"
    );
    // 这一条才是 A 组的全部意义：如果 store 没命中，"不恢复"就只是"没票据"。
    assert!(
        store.take_hits.load(Ordering::SeqCst) >= 1,
        "store 必须确实命中过（take_hits={}），否则 A 组没有证明任何东西",
        store.take_hits.load(Ordering::SeqCst)
    );
}

/// B 正向对照：同一份 config 用两次 ⇒ 恢复成立（说明别的环节都是好的）。
#[tokio::test]
async fn b_same_config_resumes() {
    install_provider();
    let port = spawn_server().await;
    let store = Arc::new(CountingStore::new(16));
    let cfg = Arc::new(client_config(store.clone(), Arc::new(AcceptAll), Arc::new(NoAuth)));

    let first = connect_once(cfg.clone(), port).await;
    assert_eq!(first, Some(HandshakeKind::Full), "首条连接必须是完整握手");

    let second = connect_once(cfg, port).await;
    assert_eq!(
        second,
        Some(HandshakeKind::Resumed),
        "B 组：同一份 config 复用必须真的恢复（服务端 ticketer / 票据 / store 全链路可用）"
    );
    assert_eq!(store.take_hits.load(Ordering::SeqCst), 1, "B 组应当恰好命中一次");
}

/// C 两份 config，verifier Arc 与 resolver Arc 都共享 ⇒ 恢复成立。
/// ⇒ 生产形态唯一的坎就是 `compatible_config` 的 Arc 身份。
#[tokio::test]
async fn c_shared_verifier_and_resolver_arcs_resume() {
    install_provider();
    let port = spawn_server().await;
    let store = Arc::new(CountingStore::new(16));
    let verifier = Arc::new(AcceptAll);
    let resolver = Arc::new(NoAuth);

    let first = connect_once(
        Arc::new(client_config(store.clone(), verifier.clone(), resolver.clone())),
        port,
    )
    .await;
    assert_eq!(first, Some(HandshakeKind::Full), "首条连接必须是完整握手");

    let second = connect_once(
        Arc::new(client_config(store.clone(), verifier.clone(), resolver.clone())),
        port,
    )
    .await;
    assert_eq!(
        second,
        Some(HandshakeKind::Resumed),
        "C 组：两份 config 只要这两个 Arc 相同就该恢复"
    );
}

/// D 只共享 verifier Arc（resolver 仍是新 Arc）⇒ 仍不恢复。
/// ⇒ 修的时候两个都得共享，只把 `LazyVerifier` 提成缓存 key 是不够的。
#[tokio::test]
async fn d_shared_verifier_alone_is_not_enough() {
    install_provider();
    let port = spawn_server().await;
    let store = Arc::new(CountingStore::new(16));
    let verifier = Arc::new(AcceptAll);

    let first = connect_once(
        Arc::new(client_config(store.clone(), verifier.clone(), Arc::new(NoAuth))),
        port,
    )
    .await;
    assert_eq!(first, Some(HandshakeKind::Full), "首条连接必须是完整握手");

    let second = connect_once(
        Arc::new(client_config(store.clone(), verifier.clone(), Arc::new(NoAuth))),
        port,
    )
    .await;
    assert_eq!(
        second,
        Some(HandshakeKind::Full),
        "D 组：resolver Arc 不同就不该恢复（`compatible_config` 两个条件都要成立）"
    );
    assert!(
        store.take_hits.load(Ordering::SeqCst) >= 1,
        "D 组同样要求 store 命中过（take_hits={}）",
        store.take_hits.load(Ordering::SeqCst)
    );
}
