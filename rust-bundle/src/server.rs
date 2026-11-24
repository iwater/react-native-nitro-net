//! Server listen and connection acceptance logic
//!
//! This module handles TCP server listening, connection acceptance,
//! TLS handshake for incoming connections, and connection limit management.
//! It also includes SO_REUSEADDR/SO_REUSEPORT support and bind retry logic.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use log::{debug, error, info, warn};
use tokio::net::TcpListener;
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio_rustls::TlsAcceptor;
use tokio::sync::{mpsc, watch};

use crate::context::{SocketCommand, SocketContext};
use crate::runtime::{
    emit_event, get_runtime, NEXT_ID, SECURE_CONTEXT_MAP, SERVER_MAP, SOCKET_MAP,
    TLS_HANDSHAKE_TIMEOUT,
};
use crate::socket::{format_node_error, spawn_socket_tasks_with_channels};
use crate::stream::NetStream;
use crate::types::{
    NET_EVENT_CLOSE, NET_EVENT_CONNECTION, NET_EVENT_ERROR, NET_EVENT_H2_SERVER_SESSION,
};
use dashmap::DashMap;
use lazy_static::lazy_static;

lazy_static! {
    /// M5-3：每个监听器的 h2 模式。0 / 未登记 = 普通 h1 socket；1 = 只接 h2；
    /// 2 = h2 + HTTP/1.1 回退（`allowHTTP1`，P4）。
    static ref HTTP2_MODE: DashMap<u32, u8> = DashMap::new();
}

/// 在 `listen()` 之前设置；0 会清掉登记。
pub fn set_http2_mode(id: u32, mode: u8) {
    if mode == 0 {
        HTTP2_MODE.remove(&id);
    } else {
        HTTP2_MODE.insert(id, mode);
    }
}

fn http2_mode(id: u32) -> u8 {
    HTTP2_MODE.get(&id).map(|mode| *mode).unwrap_or(0)
}

/// 按 node 的 `listen()` 语义建一个已经 listen 上的 `TcpListener`。
///
/// - 域按**实际地址族**选（原先只看 ipv6_only，host 是 v6 字面量时会去建 IPv4 socket
///   再 bind 失败）。
/// - `IPV6_V6ONLY`：**显式**跟随 `ipv6_only`。绑 v6 通配且没要求 v6-only 时主动关它，
///   否则某些把 `net.ipv6.bindv6only` 默认设成 1 的系统上 IPv4 客户端连不上 ——
///   node 实测是双栈（`listen(0)` 后 127.0.0.1 与 ::1 都连得上），这里要对齐的是那个观察。
/// - `SO_REUSEADDR` 常开；`SO_REUSEPORT` 跟随 `reuse_port`（node 的 `reusePort` 默认 false）。
///   原先无条件开 SO_REUSEPORT：macOS 上表现为「同端口二次 listen 成功」，而 node 报
///   EADDRINUSE（假放行，#81 的判据依赖这里）。
/// - EADDRINUSE 保留一次延迟重试；等待必须是 async 的 —— 本函数跑在 tokio worker 上，
///   worker 只有几个，`std::thread::sleep` 会把整条线程拖住 100ms。
async fn bind_listener(
    id: u32,
    addr: std::net::SocketAddr,
    backlog: i32,
    ipv6_only: bool,
    reuse_port: bool,
) -> Result<TcpListener, std::io::Error> {
    let domain = if addr.is_ipv6() {
        socket2::Domain::IPV6
    } else {
        socket2::Domain::IPV4
    };
    let sock = match socket2::Socket::new(domain, socket2::Type::STREAM, None) {
        Ok(sock) => sock,
        Err(e) => {
            error!("Server {} cannot create socket for {}: {}", id, addr, e);
            return Err(e);
        }
    };
    if addr.is_ipv6() {
        if let Err(e) = sock.set_only_v6(ipv6_only) {
            debug!("Failed to set IPV6_V6ONLY={}: {}", ipv6_only, e);
        }
    }
    if let Err(e) = sock.set_reuse_address(true) {
        debug!("Failed to set SO_REUSEADDR: {}", e);
    }
    #[cfg(unix)]
    {
        if let Err(e) = sock.set_reuse_port(reuse_port) {
            debug!("Failed to set SO_REUSEPORT: {}", e);
        }
    }
    debug!("Server {} binding to {} (SO_REUSEADDR=true)", id, addr);
    match sock.bind(&addr.into()) {
        Ok(_) => {
            debug!("Server {} bind successful", id);
            finish_listen(id, sock, backlog)
        }
        Err(e) => {
            if e.kind() == std::io::ErrorKind::AddrInUse {
                debug!("Server {} bind failed (AddrInUse), retrying...", id);
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                match sock.bind(&addr.into()) {
                    Ok(_) => {
                        debug!("Server {} bind retry successful", id);
                        finish_listen(id, sock, backlog)
                    }
                    Err(e) => {
                        error!("Server {} bind retry failed: {}", id, e);
                        Err(e)
                    }
                }
            } else {
                error!("Server {} bind failed: {}", id, e);
                Err(e)
            }
        }
    }
}

fn finish_listen(
    id: u32,
    sock: socket2::Socket,
    backlog: i32,
) -> Result<TcpListener, std::io::Error> {
    match sock.listen(backlog) {
        Ok(_) => {
            debug!("Server {} listen successful", id);
            sock.set_nonblocking(true).ok();
            let std_listener: std::net::TcpListener = sock.into();
            // `from_std` 自己也返回 Result（注册进 tokio 的反应器可能失败）
            Ok(TcpListener::from_std(std_listener)?)
        }
        Err(e) => {
            error!("Server {} listen failed: {}", id, e);
            Err(e)
        }
    }
}

/// Handles the server listen loop, accepting connections and managing limits
pub async fn handle_server_listen(
    id: u32,
    port: u16,
    host: Option<String>,
    backlog: i32,
    ipv6_only: bool,
    reuse_port: bool,
    secure_context_id: Option<u32>,
) {
    // 监听地址解析：host 未指定时保持原默认（ipv6_only → v6 通配，否则 v4 通配）；
    // 指定时按 Node 语义（net.Server.listen(port, host)）解析并绑定该地址——
    // IP 字面量直通，主机名经 DNS 取首个结果（与 Node 的 dns.lookup 一致）。
    // 原先这里无条件绑通配地址：JS 传入的 host 在 nitro 接口处没有参数可传，
    // listen(0, '127.0.0.1') 实际监听了所有接口，address() 也恒报 '0.0.0.0'。
    let bind_ip: std::net::IpAddr = match host.as_deref() {
        Some(h) => match tokio::net::lookup_host((h, port)).await {
            Ok(mut addrs) => match addrs.next() {
                Some(a) => a.ip(),
                None => {
                    emit_event(id, NET_EVENT_ERROR, "DNS resolution returned no addresses".as_bytes());
                    return;
                }
            },
            Err(e) => {
                error!("Server {} listen address resolution failed for {}: {}", id, h, e);
                emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
                return;
            }
        },
        // #74：**缺省绑 `::`（双栈）**。node v22.11 实测：
        //   `listen(0)` 与 `listen({port:0})` 的 `address()` 都是
        //   `{address:'::', family:'IPv6'}`，而且 IPv4（127.0.0.1）**同样连得上**
        //   （v6 客户端也连得上）；`listen(0,'127.0.0.1')` 才是纯 v4。
        // 只有显式 `ipv6Only:true` 时才把 IPV6_V6ONLY 打开。
        // 以前这里缺省绑 0.0.0.0 ⇒ `address().family` 报 IPv4，且 v6 客户端连不上。
        None => std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    let addr = std::net::SocketAddr::new(bind_ip, port);
    let addr_str = addr.to_string();

    // 建监听 socket 的设序（域 / 选项 / bind / listen + EADDRINUSE 重试）抽进
    // `bind_listener`，这样"这台机器没有 IPv6 栈"的回落只是一次重试，而不是把同一段
    // 代码抄两遍。回落条件刻意收窄到 EAFNOSUPPORT：EADDRINUSE 必须照实报出去
    // （#81「二次 listen 要抛 ERR_SERVER_ALREADY_LISTEN」的判据依赖它）。
    let af_unsupported = |e: &std::io::Error| {
        // EAFNOSUPPORT：macOS/BSD 是 47，Linux 是 97。没有 IPv6 栈时 socket(AF_INET6) 报这个。
        matches!(e.raw_os_error(), Some(47) | Some(97))
    };
    let dual_stack_default = host.is_none() && addr.is_ipv6();
    let result = match bind_listener(id, addr, backlog, ipv6_only, reuse_port).await {
        Ok(listener) => Ok(listener),
        Err(e) if dual_stack_default && af_unsupported(&e) => {
            let v4 = std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                port,
            );
            warn!(
                "Server {} cannot create an IPv6 socket (EAFNOSUPPORT); falling back to {} \
                 — address() will report IPv4 where node would have failed the listen",
                id, v4
            );
            bind_listener(id, v4, backlog, false, reuse_port).await
        }
        Err(e) => Err(e),
    };

    match result {
        Ok(listener) => {
            let actual_addr = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or(addr_str.clone());
            debug!("Server {} listening on {}", id, actual_addr);

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.local_addr = actual_addr;
                }
            }

            let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
            let mut max_conn = 0;
            let current_conn_shared = Arc::new(AtomicU32::new(0));

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.shutdown_tx = Some(shutdown_tx);
                    max_conn = ctx.max_connections;
                    ctx.current_connections = current_conn_shared.clone();
                }
            }

            emit_event(id, NET_EVENT_CONNECTION, "success".as_bytes()); // Signal listening started

            loop {
                if let Some(ctx) = SERVER_MAP.get(&id) {
                    if ctx.want_to_stop {
                        debug!("Server {} already has want_to_stop=true, stopping loop", id);
                        break;
                    }
                }
                tokio::select! {
                    accept_result = listener.accept() => {
                        match accept_result {
                            Ok((stream, remote_addr)) => {
                                // Check max connections
                                let current = current_conn_shared.load(Ordering::SeqCst);
                                // Reload max_conn from ctx to support dynamic updates
                                {
                                    if let Some(ctx) = SERVER_MAP.get(&id) {
                                        max_conn = ctx.max_connections;
                                    }
                                }

                                if max_conn > 0 && current as i32 >= max_conn {
                                    debug!("Server {} reached max connections ({}), dropping connection from {}", id, max_conn, remote_addr);
                                    // drop(stream) closes it
                                    continue;
                                }

                                info!("Server {} accepted connection from {}", id, remote_addr);

                                // TLS Handshake Logic (if enabled)
                                let tls_config = if let Some(sc_id) = secure_context_id {
                                    if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
                                        sc.get_server_config()
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };

                                #[cfg(feature = "impersonate")]
                                let h2_mode = http2_mode(id);
                                #[cfg(not(feature = "impersonate"))]
                                let h2_mode: u8 = 0;
                                // M5-3 h2c：明文连接在 accept 后整条交给 h2 引擎，不走 h1 socket。
                                #[cfg(feature = "impersonate")]
                                if h2_mode > 0 && tls_config.is_none() {
                                    let local_addr = stream.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                    let remote_addr = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
                                    let session_id = crate::h2_server::start_session(
                                        stream,
                                        crate::h2_server::ServerMeta {
                                            alpn: None,
                                            protocol: None,
                                            cipher: None,
                                            cipher_standard_name: None,
                                            peer_cert_json: None,
                                            local_address: local_addr,
                                            remote_address: remote_addr,
                                            session_reused: false,
                                            authorized: false,
                                        },
                                        Some(current_conn_shared.clone()),
                                    );
                                    emit_event(id, NET_EVENT_H2_SERVER_SESSION, session_id.to_string().as_bytes());
                                    continue;
                                }

                                if let Some(config) = tls_config {
                                    let acceptor = tokio_rustls::TlsAcceptor::from(config);
                                    let current_conn_shared = current_conn_shared.clone();

                                    get_runtime().spawn(async move {
                                        // 握手加超时（R-M9）：客户端只建 TCP 不握手时，
                                        // 这个任务会一直挂在 accept 上并占着连接计数。
                                        let accept = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                                        match accept {
                                            Ok(Ok(tls_stream)) => {
                                                // Create a new socket ID for this connection
                                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                                let local_addr_str = tls_stream.get_ref().0.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                                let remote_addr_str = tls_stream.get_ref().0.peer_addr().map(|a| a.to_string()).unwrap_or_default();

                                                debug!("Server {} TLS handshake success for client_id={} ({})", id, client_id, remote_addr);

                                                // Extract TLS metadata
                                                let (_, session) = tls_stream.get_ref();
                                                let protocol = format!("{:?}", session.protocol_version().unwrap_or(tokio_rustls::rustls::ProtocolVersion::Unknown(0)));
                                                let (cipher, cipher_standard) = crate::socket::cipher_names(
                                                    &session
                                                        .negotiated_cipher_suite()
                                                        .map(|cs| format!("{:?}", cs.suite()))
                                                        .unwrap_or_else(|| "Unknown".to_string()),
                                                );
                                                let alpn = session.alpn_protocol()
                                                    .map(|b| String::from_utf8_lossy(b).into_owned());
                                                let peer_cert_bytes = session.peer_certificates()
                                                    .and_then(|certs| certs.first().map(|c| c.as_ref().to_vec()));
                                                // 服务端也要如实报告会话复用（node 的 server TLSSocket 有该属性）
                                                let resumed = session.handshake_kind()
                                                    == Some(tokio_rustls::rustls::HandshakeKind::Resumed);

                                                // M5-3：同一监听器上按 ALPN 分流。h2 交给 h2 引擎；
                                                // 其余在 allowHTTP1（mode 2）下继续走 h1 socket 通道，
                                                // 否则直接关掉（node 的 createSecureServer 同行为）。
                                                #[cfg(feature = "impersonate")]
                                                if h2_mode > 0 {
                                                    if alpn.as_deref() == Some("h2") {
                                                        let peer_cert_json = peer_cert_bytes
                                                            .as_ref()
                                                            .and_then(|der| crate::ffi::peer_certificate_chain_json(std::slice::from_ref(der)));
                                                        let session_id = crate::h2_server::start_session(
                                                            tls_stream,
                                                            crate::h2_server::ServerMeta {
                                                                alpn,
                                                                protocol: Some(protocol),
                                                                cipher: Some(cipher),
                                                                cipher_standard_name: Some(cipher_standard),
                                                                peer_cert_json,
                                                                local_address: local_addr_str,
                                                                remote_address: remote_addr_str,
                                                                session_reused: resumed,
                                                                authorized: peer_cert_bytes.is_some(),
                                                            },
                                                            Some(current_conn_shared),
                                                        );
                                                        emit_event(id, NET_EVENT_H2_SERVER_SESSION, session_id.to_string().as_bytes());
                                                        return;
                                                    }
                                                    if h2_mode != 2 {
                                                        debug!("Server {} h2-only listener rejected ALPN {:?}", id, alpn);
                                                        return;
                                                    }
                                                }

                                                let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                                let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                                let (pause_tx, pause_rx) = watch::channel(true);
                                                let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                                let (activity_tx, activity_rx) = mpsc::channel::<()>(32);
                                                
                                                // Wrap in SharedServerTlsStream for export_keying_material support
                                                let shared_stream = crate::stream::SharedServerTlsStream::<tokio::net::TcpStream>::new(tls_stream);

                                                let ctx = SocketContext {
                                                    tx: Some(tx),
                                                    shutdown_tx: Some(shutdown_tx),
                                                    shutdown_reader_tx: None,
                                                    pause_tx: Some(pause_tx),
                                                    timeout_tx: Some(timeout_tx),
                                                    pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
                                                    activity_tx: Some(activity_tx.clone()),
                                                    local_addr: local_addr_str,
                                                    remote_addr: remote_addr_str,
                                                    is_paused: true,
                                                    verification_error: Arc::new(Mutex::new(None)),
                                                    protocol: Arc::new(Mutex::new(Some(protocol))),
                                                    cipher: Arc::new(Mutex::new(Some(cipher))),
                                                    cipher_standard_name: Arc::new(Mutex::new(Some(cipher_standard))),
                                                    alpn: Arc::new(Mutex::new(alpn)),
                                                    peer_cert: Arc::new(Mutex::new(peer_cert_bytes)),
                                                    peer_cert_chain: Arc::new(Mutex::new(None)),
                                                    is_session_reused: Arc::new(Mutex::new(resumed)),
                                                    sni: Arc::new(Mutex::new(None)),
                                                    last_session: Arc::new(Mutex::new(None)),
                                                    pending_session: Arc::new(Mutex::new(None)),
                                                    keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                                    ephemeral_key_info: Arc::new(Mutex::new(Some("null".to_string()))),
                                                    shared_sigalgs: Arc::new(Mutex::new(None)),
                                                    trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                                    shared_tls_stream: Arc::new(Mutex::new(Some(crate::context::TlsStreamRef::Server(shared_stream.clone())))),
                                                };
                                                SOCKET_MAP.insert(client_id, ctx);

                                                spawn_socket_tasks_with_channels(
                                                    client_id,
                                                    NetStream::SharedTlsServer(shared_stream),
                                                    Some(current_conn_shared),
                                                    rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                                );

                                                let client_id_str = client_id.to_string();
                                                emit_event(id, NET_EVENT_CONNECTION, client_id_str.as_bytes());
                                            }
                                            Ok(Err(e)) => {
                                                error!("Server {} TLS handshake error: {}", id, e);
                                            }
                                            Err(_) => {
                                                error!(
                                                    "Server {} TLS handshake timed out after {:?}; dropping connection",
                                                    id, TLS_HANDSHAKE_TIMEOUT
                                                );
                                            }
                                        }
                                    });
                                    // Continue to accept next connection
                                    continue;
                                }

                                // Create a new socket ID for this connection
                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                 debug!("Server {} assigned client_id={} for connection from {}", id, client_id, remote_addr);

                                 let local_addr_str = stream.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                 let remote_addr_str = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();

                                 let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                 let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                 let (pause_tx, pause_rx) = watch::channel(true);
                                 let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                 let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

                                 let ctx = SocketContext {
                                     tx: Some(tx),
                                     shutdown_tx: Some(shutdown_tx),
                                     shutdown_reader_tx: None,
                                     pause_tx: Some(pause_tx),
                                     timeout_tx: Some(timeout_tx),
                                     pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
                                     activity_tx: Some(activity_tx.clone()),
                                     local_addr: local_addr_str,
                                     remote_addr: remote_addr_str,
                                     is_paused: true,
                                     verification_error: Arc::new(Mutex::new(None)),
                                     protocol: Arc::new(Mutex::new(None)),
                                     cipher: Arc::new(Mutex::new(None)),
                                     cipher_standard_name: Arc::new(Mutex::new(None)),
                                     alpn: Arc::new(Mutex::new(None)),
                                     peer_cert: Arc::new(Mutex::new(None)),
                                     peer_cert_chain: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
                                    keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    ephemeral_key_info: Arc::new(Mutex::new(None)),
                                    shared_sigalgs: Arc::new(Mutex::new(None)),
                                    trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    shared_tls_stream: Arc::new(Mutex::new(None)),
                                 };
                                 SOCKET_MAP.insert(client_id, ctx);

                                 spawn_socket_tasks_with_channels(
                                     client_id,
                                     NetStream::Tcp(stream),
                                     Some(current_conn_shared.clone()),
                                     rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                 );

                                 let client_id_str = client_id.to_string();
                                 emit_event(id, NET_EVENT_CONNECTION, client_id_str.as_bytes());
                            }
                            Err(e) => {
                                error!("Server {} accept error: {}", id, e);
                            }
                        }
                    }
                     _ = shutdown_rx.recv() => {
                        debug!("Server {} shutdown signal received", id);
                        break;
                    }
                }
            }
            // Explicitly drop the listener to release the port
            drop(listener);
            // Remove server context from map to allow port reuse
            SERVER_MAP.remove(&id);
            debug!("Server {} listener dropped and context removed, port released", id);
            emit_event(id, NET_EVENT_CLOSE, &[]);
        }
        Err(e) => {
            error!("Failed to bind server {}: {}", id, e);
            // Node 风格消息（`listen EADDRINUSE 127.0.0.1:8000 (os error 48)`），
            // JS 侧据此挂 error.code / errno / syscall
            let err_msg = format_node_error("listen", &addr_str, &e);
            emit_event(id, NET_EVENT_ERROR, err_msg.as_bytes());
        }
    }
    debug!("Server {} handle_server_listen task finished", id);
}

// -----------------------------------------------------------------------------
// Unix Domain Sockets
// -----------------------------------------------------------------------------

#[cfg(unix)]
pub async fn handle_server_listen_unix(id: u32, path: String, _backlog: i32, secure_context_id: Option<u32>) {
    // Remove old socket file if exists (to avoid "address already in use" error)
    let _ = std::fs::remove_file(&path);

    match UnixListener::bind(&path) {
        Ok(listener) => {
            debug!("Server {} listening on Unix socket {} (tls={:?})", id, path, secure_context_id);

            let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
            let mut max_conn = 0;
            let current_conn_shared = Arc::new(AtomicU32::new(0));

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.shutdown_tx = Some(shutdown_tx);
                    max_conn = ctx.max_connections;
                    ctx.current_connections = current_conn_shared.clone();
                }
            }

            emit_event(id, NET_EVENT_CONNECTION, "success".as_bytes());

            loop {
                if let Some(ctx) = SERVER_MAP.get(&id) {
                    if ctx.want_to_stop {
                        break;
                    }
                }
                tokio::select! {
                    accept_result = listener.accept() => {
                        match accept_result {
                            Ok((stream, _remote_addr)) => {
                                let current = current_conn_shared.load(Ordering::SeqCst);
                                {
                                    if let Some(ctx) = SERVER_MAP.get(&id) {
                                        max_conn = ctx.max_connections;
                                    }
                                }

                                if max_conn > 0 && current as i32 >= max_conn {
                                    continue;
                                }

                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
                                let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                let (pause_tx, pause_rx) = watch::channel(true);
                                let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

                                let socket_ctx = SocketContext {
                                    tx: Some(tx),
                                    shutdown_tx: Some(shutdown_tx),
                                    shutdown_reader_tx: None,
                                    pause_tx: Some(pause_tx),
                                    timeout_tx: Some(timeout_tx),
                                    pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
                                    activity_tx: Some(activity_tx.clone()),
                                    local_addr: String::new(),
                                    remote_addr: String::new(),
                                    is_paused: true,
                                    verification_error: Arc::new(Mutex::new(None)),
                                    protocol: Arc::new(Mutex::new(None)),
                                    cipher: Arc::new(Mutex::new(None)),
                                    cipher_standard_name: Arc::new(Mutex::new(None)),
                                    alpn: Arc::new(Mutex::new(None)),
                                    peer_cert: Arc::new(Mutex::new(None)),
                                    peer_cert_chain: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
                                    keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    ephemeral_key_info: Arc::new(Mutex::new(None)),
                                    shared_sigalgs: Arc::new(Mutex::new(None)),
                                    trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    shared_tls_stream: Arc::new(Mutex::new(None)),
                                };
                                SOCKET_MAP.insert(client_id, socket_ctx);

                                let current_conn_shared_for_task = current_conn_shared.clone();
                                let sc_id_opt = secure_context_id;

                                get_runtime().spawn(async move {
                                    if let Some(sc_id) = sc_id_opt {
                                        if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
                                            if let Some(config) = sc.get_server_config() {
                                                let acceptor = TlsAcceptor::from(config);
                                                // 握手加超时（R-M9）
                                                let accept = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await;
                                                match accept {
                                                Ok(Ok(tls_stream)) => {
                                                    let (_, session) = tls_stream.get_ref();
                                                    let protocol = format!("{:?}", session.protocol_version().unwrap_or(rustls::ProtocolVersion::Unknown(0)));
                                                    let (cipher, cipher_standard) = crate::socket::cipher_names(
                                                        &format!("{:?}", session.negotiated_cipher_suite().map(|c| c.suite()).unwrap_or(rustls::CipherSuite::Unknown(0))),
                                                    );
                                                    let alpn = session.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string());
                                                    let peer_cert = session.peer_certificates().and_then(|certs| certs.first()).map(|c| c.as_ref().to_vec());
                                                    
                                                    // Phase 13 metadata（服务端的 node 形状见下面的 ctx 写入）
                                                    let resumed = session.handshake_kind()
                                                        == Some(rustls::HandshakeKind::Resumed);

                                                    let shared_stream = crate::stream::SharedServerTlsStream::<tokio::net::UnixStream>::new(tls_stream);

                                                    if let Some(ctx) = SOCKET_MAP.get_mut(&client_id) {
                                                        *ctx.protocol.lock().unwrap() = Some(protocol);
                                                        *ctx.cipher.lock().unwrap() = Some(cipher);
                                                        *ctx.cipher_standard_name.lock().unwrap() = Some(cipher_standard);
                                                        *ctx.alpn.lock().unwrap() = alpn;
                                                        *ctx.peer_cert.lock().unwrap() = peer_cert;
                                                        // node 的**服务端** getEphemeralKeyInfo() 返回 null
                                                        *ctx.ephemeral_key_info.lock().unwrap() = Some("null".to_string());
                                                        // rustls 不暴露 ClientHello 的 sigalgs：客户端形状是 []，这里也保持 []（已登记限制）
                                                        *ctx.shared_sigalgs.lock().unwrap() = Some("[]".to_string());
                                                        *ctx.is_session_reused.lock().unwrap() = resumed;
                                                        *ctx.shared_tls_stream.lock().unwrap() = Some(crate::context::TlsStreamRef::ServerUnix(shared_stream.clone()));
                                                    }

                                                    spawn_socket_tasks_with_channels(
                                                        client_id,
                                                        NetStream::SharedTlsServerUnix(shared_stream),
                                                        Some(current_conn_shared_for_task),
                                                        rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                                    );
                                                },
                                                Ok(Err(e)) => {
                                                    error!("Unix TLS accept error for client {}: {}", client_id, e);
                                                    emit_event(client_id, NET_EVENT_ERROR, e.to_string().as_bytes());
                                                    SOCKET_MAP.remove(&client_id);
                                                    return;
                                                }
                                                Err(_) => {
                                                    error!(
                                                        "Unix TLS accept timed out after {:?} for client {}",
                                                        TLS_HANDSHAKE_TIMEOUT, client_id
                                                    );
                                                    emit_event(
                                                        client_id,
                                                        NET_EVENT_ERROR,
                                                        format!("TLS handshake timed out after {:?}", TLS_HANDSHAKE_TIMEOUT).as_bytes(),
                                                    );
                                                    SOCKET_MAP.remove(&client_id);
                                                    return;
                                                }
                                            }
                                        } else {
                                            error!("Secure context {} found but no cert/key configured for Unix server accept", sc_id);
                                            SOCKET_MAP.remove(&client_id);
                                            return;
                                        }
                                    } else {
                                        error!("Secure context {} not found for Unix server accept", sc_id);
                                        SOCKET_MAP.remove(&client_id);
                                        return;
                                    }
                                    } else {
                                        spawn_socket_tasks_with_channels(
                                            client_id,
                                            NetStream::Unix(stream),
                                            Some(current_conn_shared_for_task),
                                            rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                        );
                                    }

                                    let client_id_str = client_id.to_string();
                                    emit_event(id, NET_EVENT_CONNECTION, client_id_str.as_bytes());
                                });
                            }
                            Err(e) => {
                                error!("Server {} accept error: {}", id, e);
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        break;
                    }
                }
            }
            // Cleanup: drop listener and remove socket file
            drop(listener);
            if let Err(e) = std::fs::remove_file(&path) {
                debug!("Failed to remove Unix socket file {}: {}", path, e);
            } else {
                debug!("Unix socket file {} removed", path);
            }
            emit_event(id, NET_EVENT_CLOSE, &[]);
        }
        Err(e) => {
             error!("Failed to bind server {}: {}", id, e);
             let err_msg = e.to_string();
             emit_event(id, NET_EVENT_ERROR, err_msg.as_bytes());
        }
    }
}

/// Listen on an existing file descriptor (handle)
#[cfg(unix)]
pub async fn handle_server_listen_handle(id: u32, fd: std::os::unix::io::RawFd, backlog: i32) {
    use std::os::unix::io::FromRawFd;

    debug!("handle_server_listen_handle: id={}, fd={}, backlog={}", id, fd, backlog);

    // 先 dup 再接管：`from_raw_fd` 会取得所有权，listener 析构时 close 掉该 fd。
    // fd 是调用方（C/JS 侧）的，直接接管会导致它停止监听后被我们 close ——
    // 调用方再 close 就是 double-close，而且可能误关已被复用的 fd（R-H6）。
    let owned_fd = unsafe { libc::dup(fd) };
    if owned_fd < 0 {
        let err = std::io::Error::last_os_error().to_string();
        error!("handle_server_listen_handle: dup({}) failed: {}", fd, err);
        emit_event(id, NET_EVENT_ERROR, err.as_bytes());
        return;
    }

    // Convert duplicated FD to std::net::TcpListener
    let std_listener = unsafe { std::net::TcpListener::from_raw_fd(owned_fd) };

    // Set non-blocking for tokio
    if let Err(e) = std_listener.set_nonblocking(true) {
        error!("Failed to set non-blocking on handle: {}", e);
        emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
        return;
    }

    // Convert to tokio TcpListener
    match TcpListener::from_std(std_listener) {
        Ok(listener) => {
            let actual_addr = listener.local_addr().map(|a| a.to_string()).unwrap_or_default();
            debug!("Server {} listening on handle fd={}, addr={}", id, fd, actual_addr);

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.local_addr = actual_addr;
                }
            }

            let (shutdown_tx, mut shutdown_rx) = mpsc::channel::<()>(1);
            let mut max_conn = 0;
            let current_conn_shared = Arc::new(AtomicU32::new(0));

            {
                if let Some(mut ctx) = SERVER_MAP.get_mut(&id) {
                    ctx.shutdown_tx = Some(shutdown_tx);
                    max_conn = ctx.max_connections;
                    ctx.current_connections = current_conn_shared.clone();
                }
            }

            emit_event(id, NET_EVENT_CONNECTION, "success".as_bytes());

            loop {
                if let Some(ctx) = SERVER_MAP.get(&id) {
                    if ctx.want_to_stop {
                        debug!("Server {} (handle) already has want_to_stop=true, stopping loop", id);
                        break;
                    }
                }
                tokio::select! {
                    accept_result = listener.accept() => {
                        match accept_result {
                            Ok((stream, remote_addr)) => {
                                let current = current_conn_shared.load(Ordering::SeqCst);
                                {
                                    if let Some(ctx) = SERVER_MAP.get(&id) {
                                        max_conn = ctx.max_connections;
                                    }
                                }

                                if max_conn > 0 && current as i32 >= max_conn {
                                    debug!("Server {} reached max connections ({}), dropping", id, max_conn);
                                    continue;
                                }

                                info!("Server {} (handle) accepted connection from {}", id, remote_addr);

                                let client_id = NEXT_ID.fetch_add(1, Ordering::SeqCst);

                                let local_addr_str = stream.local_addr().map(|a| a.to_string()).unwrap_or_default();
                                let remote_addr_str = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();

                                let (tx, rx) = mpsc::channel::<SocketCommand>(32);
                                let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);
                                let (pause_tx, pause_rx) = watch::channel(true);
                                let (timeout_tx, timeout_rx) = watch::channel(0u64);
                                let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

                                let ctx = SocketContext {
                                    tx: Some(tx),
                                    shutdown_tx: Some(shutdown_tx),
                                    shutdown_reader_tx: None,
                                    pause_tx: Some(pause_tx),
                                    timeout_tx: Some(timeout_tx),
                                    pending_timeout_ms: std::sync::atomic::AtomicU64::new(0),
                                    activity_tx: Some(activity_tx.clone()),
                                    local_addr: local_addr_str,
                                    remote_addr: remote_addr_str,
                                    is_paused: true,
                                    verification_error: Arc::new(Mutex::new(None)),
                                    protocol: Arc::new(Mutex::new(None)),
                                    cipher: Arc::new(Mutex::new(None)),
                                    cipher_standard_name: Arc::new(Mutex::new(None)),
                                    alpn: Arc::new(Mutex::new(None)),
                                    peer_cert: Arc::new(Mutex::new(None)),
                                    peer_cert_chain: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
        pending_session: Arc::new(Mutex::new(None)),
                                    keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    ephemeral_key_info: Arc::new(Mutex::new(None)),
                                    shared_sigalgs: Arc::new(Mutex::new(None)),
                                    trace_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                    shared_tls_stream: Arc::new(Mutex::new(None)),
                                };
                                SOCKET_MAP.insert(client_id, ctx);

                                spawn_socket_tasks_with_channels(
                                    client_id,
                                    NetStream::Tcp(stream),
                                    Some(current_conn_shared.clone()),
                                    rx, shutdown_rx, pause_rx, timeout_rx, activity_tx, activity_rx
                                );

                                let client_id_str = client_id.to_string();
                                emit_event(id, NET_EVENT_CONNECTION, client_id_str.as_bytes());
                            }
                            Err(e) => {
                                error!("Server {} accept error: {}", id, e);
                            }
                        }
                    }
                    _ = shutdown_rx.recv() => {
                        debug!("Server {} (handle) shutdown signal received", id);
                        break;
                    }
                }
            }
            drop(listener);
            SERVER_MAP.remove(&id);
            emit_event(id, NET_EVENT_CLOSE, &[]);
        }
        Err(e) => {
            error!("Failed to create listener from handle fd={}: {}", fd, e);
            emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
        }
    }
}

