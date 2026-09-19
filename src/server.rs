//! Server listen and connection acceptance logic
//!
//! This module handles TCP server listening, connection acceptance,
//! TLS handshake for incoming connections, and connection limit management.
//! It also includes SO_REUSEADDR/SO_REUSEPORT support and bind retry logic.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use log::{debug, error, info};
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
use crate::socket::spawn_socket_tasks_with_channels;
use crate::stream::NetStream;
use crate::types::{NET_EVENT_CLOSE, NET_EVENT_CONNECTION, NET_EVENT_ERROR};

/// Handles the server listen loop, accepting connections and managing limits
pub async fn handle_server_listen(
    id: u32,
    port: u16,
    backlog: i32,
    ipv6_only: bool,
    _reuse_port: bool,
    secure_context_id: Option<u32>,
) {
    let addr = if ipv6_only {
        format!("[::]:{}", port)
    } else {
        format!("0.0.0.0:{}", port)
    };

    let result = if ipv6_only {
        // Use socket2 to set only_v6
        let socket = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None);
        match socket {
            Ok(sock) => {
                if let Err(e) = sock.set_only_v6(true) {
                    debug!("Failed to set IPV6_V6ONLY: {}", e);
                }
                if let Err(e) = sock.set_reuse_address(true) {
                    debug!("Failed to set SO_REUSEADDR: {}", e);
                }
                #[cfg(unix)]
                {
                    // Always enable SO_REUSEPORT on Unix to ensure we can restart server quickly
                    // ignoring the reuse_port flag which defaults to false in TS
                    if let Err(e) = sock.set_reuse_port(true) {
                        debug!("Failed to set SO_REUSEPORT: {}", e);
                    }
                }
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                debug!("Server {} binding to {} (SO_REUSEADDR=true)", id, addr);
                match sock.bind(&addr.into()) {
                    Ok(_) => {
                        debug!("Server {} bind successful", id);
                        match sock.listen(backlog) {
                            Ok(_) => {
                                debug!("Server {} listen successful", id);
                                sock.set_nonblocking(true).ok();
                                let listener: std::net::TcpListener = sock.into();
                                TcpListener::from_std(listener)
                            }
                            Err(e) => {
                                error!("Server {} listen failed: {}", id, e);
                                Err(e)
                            }
                        }
                    }
                    Err(e) => {
                        // Quick retry for "address in use"
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                            debug!("Server {} bind failed (AddrInUse), retrying...", id);
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            match sock.bind(&addr.into()) {
                                Ok(_) => {
                                    debug!("Server {} bind retry successful", id);
                                    match sock.listen(backlog) {
                                        Ok(_) => {
                                            sock.set_nonblocking(true).ok();
                                            let listener: std::net::TcpListener = sock.into();
                                            TcpListener::from_std(listener)
                                        }
                                        Err(e) => Err(e),
                                    }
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
            Err(e) => Err(e),
        }
    } else {
        // For IPv4 or dual stack, use socket2 as well to support backlog and reuse_port
        let socket = if ipv6_only {
            socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)
        } else {
            socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None)
        };

        match socket {
            Ok(sock) => {
                if let Err(e) = sock.set_reuse_address(true) {
                    debug!("Failed to set SO_REUSEADDR: {}", e);
                }
                #[cfg(unix)]
                {
                    // Always enable SO_REUSEPORT on Unix
                    if let Err(e) = sock.set_reuse_port(true) {
                        debug!("Failed to set SO_REUSEPORT: {}", e);
                    }
                }
                let addr: std::net::SocketAddr = addr.parse().unwrap();
                debug!("Server {} binding to {} (SO_REUSEADDR=true)", id, addr);
                match sock.bind(&addr.into()) {
                    Ok(_) => {
                        debug!("Server {} bind successful", id);
                        match sock.listen(backlog) {
                            Ok(_) => {
                                debug!("Server {} listen successful", id);
                                sock.set_nonblocking(true).ok();
                                let listener: std::net::TcpListener = sock.into();
                                TcpListener::from_std(listener)
                            }
                            Err(e) => {
                                error!("Server {} listen failed: {}", id, e);
                                Err(e)
                            }
                        }
                    }
                    Err(e) => {
                        // Quick retry for "address in use"
                        if e.kind() == std::io::ErrorKind::AddrInUse {
                            debug!("Server {} bind failed (AddrInUse), retrying...", id);
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            match sock.bind(&addr.into()) {
                                Ok(_) => {
                                    debug!("Server {} bind retry successful", id);
                                    match sock.listen(backlog) {
                                        Ok(_) => {
                                            sock.set_nonblocking(true).ok();
                                            let listener: std::net::TcpListener = sock.into();
                                            TcpListener::from_std(listener)
                                        }
                                        Err(e) => Err(e),
                                    }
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
            Err(e) => Err(e),
        }
    };

    match result {
        Ok(listener) => {
            let actual_addr = listener
                .local_addr()
                .map(|a| a.to_string())
                .unwrap_or(addr.clone());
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

            emit_event(id, NET_EVENT_CONNECTION, format!("success").as_bytes()); // Signal listening started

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
                                                let cipher = session.negotiated_cipher_suite()
                                                    .map(|cs| format!("{:?}", cs.suite()))
                                                    .unwrap_or_else(|| "Unknown".to_string());
                                                let alpn = session.alpn_protocol()
                                                    .map(|b| String::from_utf8_lossy(b).into_owned());
                                                let peer_cert_bytes = session.peer_certificates()
                                                    .and_then(|certs| certs.first().map(|c| c.as_ref().to_vec()));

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
                                                    activity_tx: Some(activity_tx.clone()),
                                                    local_addr: local_addr_str,
                                                    remote_addr: remote_addr_str,
                                                    is_paused: true,
                                                    verification_error: Arc::new(Mutex::new(None)),
                                                    protocol: Arc::new(Mutex::new(Some(protocol))),
                                                    cipher: Arc::new(Mutex::new(Some(cipher))),
                                                    alpn: Arc::new(Mutex::new(alpn)),
                                                    peer_cert: Arc::new(Mutex::new(peer_cert_bytes)),
                                                    is_session_reused: Arc::new(Mutex::new(false)),
                                                    sni: Arc::new(Mutex::new(None)),
                                                    last_session: Arc::new(Mutex::new(None)),
                                                    keylog_enabled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                                                    ephemeral_key_info: Arc::new(Mutex::new(None)),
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
                                     activity_tx: Some(activity_tx.clone()),
                                     local_addr: local_addr_str,
                                     remote_addr: remote_addr_str,
                                     is_paused: true,
                                     verification_error: Arc::new(Mutex::new(None)),
                                     protocol: Arc::new(Mutex::new(None)),
                                     cipher: Arc::new(Mutex::new(None)),
                                     alpn: Arc::new(Mutex::new(None)),
                                     peer_cert: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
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
            let err_msg = e.to_string();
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
                                    activity_tx: Some(activity_tx.clone()),
                                    local_addr: String::new(),
                                    remote_addr: String::new(),
                                    is_paused: true,
                                    verification_error: Arc::new(Mutex::new(None)),
                                    protocol: Arc::new(Mutex::new(None)),
                                    cipher: Arc::new(Mutex::new(None)),
                                    alpn: Arc::new(Mutex::new(None)),
                                    peer_cert: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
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
                                                    let cipher = format!("{:?}", session.negotiated_cipher_suite().map(|c| c.suite()).unwrap_or(rustls::CipherSuite::Unknown(0)));
                                                    let alpn = session.alpn_protocol().map(|p| String::from_utf8_lossy(p).to_string());
                                                    let peer_cert = session.peer_certificates().and_then(|certs| certs.first()).map(|c| c.as_ref().to_vec());
                                                    
                                                    // Phase 13 metadata
                                                    let ephemeral = session.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name()));
                                                    let sigalgs = session.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite()));

                                                    let shared_stream = crate::stream::SharedServerTlsStream::<tokio::net::UnixStream>::new(tls_stream);

                                                    if let Some(mut ctx) = SOCKET_MAP.get_mut(&client_id) {
                                                        *ctx.protocol.lock().unwrap() = Some(protocol);
                                                        *ctx.cipher.lock().unwrap() = Some(cipher);
                                                        *ctx.alpn.lock().unwrap() = alpn;
                                                        *ctx.peer_cert.lock().unwrap() = peer_cert;
                                                        *ctx.ephemeral_key_info.lock().unwrap() = ephemeral;
                                                        *ctx.shared_sigalgs.lock().unwrap() = sigalgs;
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
                                    activity_tx: Some(activity_tx.clone()),
                                    local_addr: local_addr_str,
                                    remote_addr: remote_addr_str,
                                    is_paused: true,
                                    verification_error: Arc::new(Mutex::new(None)),
                                    protocol: Arc::new(Mutex::new(None)),
                                    cipher: Arc::new(Mutex::new(None)),
                                    alpn: Arc::new(Mutex::new(None)),
                                    peer_cert: Arc::new(Mutex::new(None)),
                                    is_session_reused: Arc::new(Mutex::new(false)),
                                    sni: Arc::new(Mutex::new(None)),
                                    last_session: Arc::new(Mutex::new(None)),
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

