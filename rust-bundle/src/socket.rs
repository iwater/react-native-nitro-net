//! Socket connection and task management
//!
//! This module handles TCP and TLS client connections, DNS resolution,
//! and spawning the background reader/writer/timeout tasks for each socket.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

use log::{debug, error, info};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio_rustls::TlsConnector;
#[cfg(unix)]
use tokio::net::UnixStream;

use crate::context::{SocketCommand, UpgradeRequest};
use crate::runtime::{emit_event, get_runtime, SOCKET_MAP, SECURE_CONTEXT_MAP, TLS_HANDSHAKE_TIMEOUT};
use crate::stream::{NetReadHalf, NetStream, NetWriteHalf};
use crate::types::{
    NET_EVENT_CLOSE, NET_EVENT_CONNECT, NET_EVENT_DATA, NET_EVENT_ERROR, NET_EVENT_LOOKUP, NET_EVENT_TIMEOUT,
    NET_EVENT_TLS_READY, NET_EVENT_WRITTEN,
};

// -----------------------------------------------------------------------------
// 读缓冲大小（R-L2）
// -----------------------------------------------------------------------------

/// 每条连接的读缓冲大小。
///
/// 这个值**随连接数线性放大**：它是 reader future 状态的一部分，随任务一起分配在堆上，
/// 一条连接一份。原先是 64KB —— 一万条连接就是 640MB（且每读一次就把整块 64KB
/// 都摸一遍，页是实打实提交了的）；降到 16KB 后是 160MB。
///
/// 吞吐影响可忽略：read 次数变多，但 syscall 与后续处理主导耗时。
/// 16KB 也仍然是典型 TCP 窗口与 TLS 记录大小的整数倍，不会把大块读拆成碎片。
const READ_BUFFER_SIZE: usize = 16 * 1024;

// -----------------------------------------------------------------------------
// HTTP CONNECT proxy (方案 A)
// -----------------------------------------------------------------------------

/// `https://` 代理那一跳的 TLS 参数。
///
/// 与源站的 TLS 参数**完全独立**：两个 `secure_context_id` 可以指向不同的 CA/客户端证书，
/// 校验结论也分别上报（`Proxy TLS error` vs `TLS error`）。
#[derive(Debug, Clone)]
pub struct ProxyTlsConfig {
    pub server_name: String,
    pub reject_unauthorized: bool,
    pub secure_context_id: Option<u32>,
}

#[derive(Debug, Clone)]
pub enum ProxyConfig {
    HttpConnect {
        host: String,
        port: u16,
        authorization: Option<String>,
    },
    /// 先与代理做 TLS#1，再在隧道里 CONNECT，最后与源站做 TLS#2。
    HttpsConnect {
        host: String,
        port: u16,
        authorization: Option<String>,
        tls: ProxyTlsConfig,
    },
    Socks5 {
        host: String,
        port: u16,
        username: Option<String>,
        password: Option<String>,
    },
    Socks4 {
        host: String,
        port: u16,
        user_id: Option<String>,
    },
}

impl ProxyConfig {
    fn host(&self) -> &str {
        match self {
            ProxyConfig::HttpConnect { host, .. }
            | ProxyConfig::HttpsConnect { host, .. }
            | ProxyConfig::Socks5 { host, .. }
            | ProxyConfig::Socks4 { host, .. } => host,
        }
    }

    fn port(&self) -> u16 {
        match self {
            ProxyConfig::HttpConnect { port, .. }
            | ProxyConfig::HttpsConnect { port, .. }
            | ProxyConfig::Socks5 { port, .. }
            | ProxyConfig::Socks4 { port, .. } => *port,
        }
    }
}

const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_PROXY_RESPONSE: usize = 16 * 1024;

fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    }
}

async fn http_connect<S>(
    stream: &mut S,
    authority: &str,
    authorization: Option<&str>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = format!("CONNECT {} HTTP/1.1\r\nHost: {}\r\n", authority, authority);
    if let Some(auth) = authorization {
        if !auth.is_empty() {
            request.push_str("Proxy-Authorization: ");
            request.push_str(auth);
            request.push_str("\r\n");
        }
    }
    request.push_str("\r\n");

    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("write CONNECT request: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("flush CONNECT request: {}", e))?;

    // 逐字节读，避免越过 \r\n\r\n 把后续 TLS 字节一起吃掉。
    let mut response = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    loop {
        let n = stream
            .read(&mut byte)
            .await
            .map_err(|e| format!("read CONNECT response: {}", e))?;
        if n == 0 {
            return Err("proxy closed connection before CONNECT response".to_string());
        }
        response.push(byte[0]);
        if response.ends_with(b"\r\n\r\n") {
            break;
        }
        if response.len() > MAX_PROXY_RESPONSE {
            return Err("proxy CONNECT response too large".to_string());
        }
    }

    let head = String::from_utf8_lossy(&response);
    let status_line = head.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let _version = parts
        .next()
        .ok_or_else(|| format!("invalid proxy response: {}", status_line))?;
    let code = parts
        .next()
        .and_then(|value| value.parse::<u16>().ok())
        .ok_or_else(|| format!("invalid proxy status: {}", status_line))?;

    if !(200..300).contains(&code) {
        return Err(status_line.to_string());
    }
    Ok(())
}

async fn socks5_connect<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    username: Option<&str>,
    password: Option<&str>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let needs_auth = username.is_some() || password.is_some();
    let methods: &[u8] = if needs_auth { &[0x00, 0x02] } else { &[0x00] };
    let mut greeting = Vec::with_capacity(2 + methods.len());
    greeting.push(0x05);
    greeting.push(methods.len() as u8);
    greeting.extend_from_slice(methods);
    stream
        .write_all(&greeting)
        .await
        .map_err(|e| format!("SOCKS5 greeting write: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS5 greeting flush: {}", e))?;

    let mut response = [0u8; 2];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|e| format!("SOCKS5 greeting read: {}", e))?;
    if response[0] != 0x05 {
        return Err(format!("SOCKS5 invalid version: {:#x}", response[0]));
    }

    match response[1] {
        0x00 => {}
        0x02 => {
            let user = username.unwrap_or("");
            let pass = password.unwrap_or("");
            if user.len() > 255 || pass.len() > 255 {
                return Err("SOCKS5 username/password too long".to_string());
            }
            let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
            auth.push(0x01);
            auth.push(user.len() as u8);
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            stream
                .write_all(&auth)
                .await
                .map_err(|e| format!("SOCKS5 auth write: {}", e))?;
            stream
                .flush()
                .await
                .map_err(|e| format!("SOCKS5 auth flush: {}", e))?;

            let mut auth_response = [0u8; 2];
            stream
                .read_exact(&mut auth_response)
                .await
                .map_err(|e| format!("SOCKS5 auth read: {}", e))?;
            if auth_response[1] != 0x00 {
                return Err(format!(
                    "SOCKS5 authentication failed: {:#x}",
                    auth_response[1]
                ));
            }
        }
        method => {
            return Err(format!("SOCKS5 no acceptable auth method: {:#x}", method));
        }
    }

    let mut request = Vec::new();
    request.extend_from_slice(&[0x05, 0x01, 0x00]);
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            request.push(0x01);
            request.extend_from_slice(&ip.octets());
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            request.push(0x04);
            request.extend_from_slice(&ip.octets());
        }
        Err(_) => {
            let bytes = host.as_bytes();
            if bytes.len() > 255 {
                return Err("SOCKS5 target host too long".to_string());
            }
            request.push(0x03);
            request.push(bytes.len() as u8);
            request.extend_from_slice(bytes);
        }
    }
    request.push((port >> 8) as u8);
    request.push((port & 0xff) as u8);

    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS5 CONNECT flush: {}", e))?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT read: {}", e))?;
    if head[0] != 0x05 {
        return Err(format!("SOCKS5 invalid reply version: {:#x}", head[0]));
    }
    if head[1] != 0x00 {
        return Err(format!("SOCKS5 CONNECT failed: {:#x}", head[1]));
    }

    let address_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("SOCKS5 reply domain length read: {}", e))?;
            len[0] as usize
        }
        atyp => {
            return Err(format!("SOCKS5 invalid reply address type: {:#x}", atyp));
        }
    };

    let mut address = vec![0u8; address_len];
    stream
        .read_exact(&mut address)
        .await
        .map_err(|e| format!("SOCKS5 reply address read: {}", e))?;
    let mut bound_port = [0u8; 2];
    stream
        .read_exact(&mut bound_port)
        .await
        .map_err(|e| format!("SOCKS5 reply port read: {}", e))?;
    Ok(())
}

async fn socks4_connect<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    user_id: Option<&str>,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let user = user_id.unwrap_or("");
    let mut request = Vec::new();
    request.push(0x04);
    request.push(0x01);
    request.push((port >> 8) as u8);
    request.push((port & 0xff) as u8);

    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        request.extend_from_slice(&ip.octets());
        request.extend_from_slice(user.as_bytes());
        request.push(0);
    } else {
        if host.parse::<std::net::IpAddr>().is_ok() {
            return Err("SOCKS4 does not support IPv6 targets".to_string());
        }
        // SOCKS4a: 0.0.0.1 + userid + domain
        request.extend_from_slice(&[0, 0, 0, 1]);
        request.extend_from_slice(user.as_bytes());
        request.push(0);
        request.extend_from_slice(host.as_bytes());
        request.push(0);
    }

    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("SOCKS4 CONNECT write: {}", e))?;
    stream
        .flush()
        .await
        .map_err(|e| format!("SOCKS4 CONNECT flush: {}", e))?;

    let mut response = [0u8; 8];
    stream
        .read_exact(&mut response)
        .await
        .map_err(|e| format!("SOCKS4 CONNECT read: {}", e))?;
    if response[0] != 0x00 {
        return Err(format!("SOCKS4 invalid reply version: {:#x}", response[0]));
    }
    if response[1] != 0x5a {
        return Err(format!("SOCKS4 CONNECT failed: {:#x}", response[1]));
    }
    Ok(())
}

async fn proxy_handshake<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    proxy: &ProxyConfig,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match proxy {
        // https 代理的 CONNECT 跑在已建立的 TLS#1 上，走同一段报文逻辑
        ProxyConfig::HttpConnect { authorization, .. }
        | ProxyConfig::HttpsConnect { authorization, .. } => {
            let authority = format_authority(host, port);
            http_connect(stream, &authority, authorization.as_deref()).await
        }
        ProxyConfig::Socks5 {
            username, password, ..
        } => socks5_connect(stream, host, port, username.as_deref(), password.as_deref()).await,
        ProxyConfig::Socks4 { user_id, .. } => {
            socks4_connect(stream, host, port, user_id.as_deref()).await
        }
    }
}

// -----------------------------------------------------------------------------
// Node.js 风格的错误格式化
// -----------------------------------------------------------------------------

/// 把 ErrorKind 映射成 Node.js 的 error.code 字符串。
/// 依据 ErrorKind 而不是 errno 数值：它是跨平台稳定的（macOS 的 ECONNREFUSED=61、
/// Linux 是 111，但两侧的 ErrorKind::ConnectionRefused 一致），模块在
/// iOS/Android/macOS 上跑同一份代码，不能硬编码某一家的 errno 表。
pub fn node_error_code(kind: std::io::ErrorKind) -> Option<&'static str> {
    use std::io::ErrorKind::*;
    Some(match kind {
        ConnectionRefused => "ECONNREFUSED",
        AddrInUse => "EADDRINUSE",
        AddrNotAvailable => "EADDRNOTAVAIL",
        ConnectionReset => "ECONNRESET",
        ConnectionAborted => "ECONNABORTED",
        TimedOut => "ETIMEDOUT",
        HostUnreachable => "EHOSTUNREACH",
        NetworkUnreachable => "ENETUNREACH",
        PermissionDenied => "EACCES",
        NotFound => "ENOENT",
        BrokenPipe => "EPIPE",
        _ => return None,
    })
}

/// 格式化成 Node.js 风格的错误消息：`<syscall> <CODE> <target> (os error N)`，
/// 例如 `connect ECONNREFUSED 127.0.0.1:1 (os error 61)`。JS 侧从该格式解析出
/// code / syscall / errno 挂到 Error 对象上（Node 契约）。kind 无法映射或没有
/// 原始 errno 时退回 io::Error 的原始 Display（与改动前一致）。
pub fn format_node_error(syscall: &str, target: &str, e: &std::io::Error) -> String {
    match (node_error_code(e.kind()), e.raw_os_error()) {
        (Some(code), Some(errno)) => {
            format!("{} {} {} (os error {})", syscall, code, target, errno)
        }
        _ => e.to_string(),
    }
}

// -----------------------------------------------------------------------------
// Socket Connection Logic
// -----------------------------------------------------------------------------

/// Handles a standard TCP socket connection with DNS resolution and multiple address retry
pub async fn handle_socket_connection(id: u32, host: String, port: u16) {
    handle_socket_connection_with_options(id, host, port, None, None, None).await;
}

pub async fn handle_socket_connection_with_options(
    id: u32,
    host: String,
    port: u16,
    local_addr: Option<String>,
    local_port: Option<u16>,
    family: Option<u8>,
) {
    debug!(
        "Connecting to {}:{} (local={:?}:{:?}, family={:?})",
        host, port, local_addr, local_port, family
    );

    let parsed_local_ip: Option<std::net::IpAddr> = match local_addr.as_deref() {
        Some(raw) if !raw.is_empty() => {
            let trimmed = raw.trim().trim_start_matches('[').trim_end_matches(']');
            match trimmed.parse::<std::net::IpAddr>() {
                Ok(ip) => Some(ip),
                Err(e) => {
                    emit_event(
                        id,
                        NET_EVENT_ERROR,
                        format!("Invalid localAddress '{}': {}", raw, e).as_bytes(),
                    );
                    return;
                }
            }
        }
        _ => None,
    };

    match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => {
            let addrs: Vec<_> = addrs
                .filter(|addr| match family {
                    Some(4) => addr.is_ipv4(),
                    Some(6) => addr.is_ipv6(),
                    _ => true,
                })
                .collect();
            if addrs.is_empty() {
                emit_event(id, NET_EVENT_ERROR, "DNS resolution returned no addresses".as_bytes());
                return;
            }

            // Emit lookup event for the first address
            let first_addr = &addrs[0];
            let ip = first_addr.ip().to_string();
            let resolved_family = if first_addr.is_ipv6() { 6 } else { 4 };
            let lookup_data = format!("{},{},{}", ip, resolved_family, host);
            emit_event(id, NET_EVENT_LOOKUP, lookup_data.as_bytes());

            // Try all addresses until one succeeds
            let mut last_error: Option<(std::net::SocketAddr, std::io::Error)> = None;
            for addr in addrs {
                debug!("Trying to connect to {}", addr);
                let result = if parsed_local_ip.is_some() || local_port.is_some() {
                    let socket = if addr.is_ipv6() {
                        tokio::net::TcpSocket::new_v6()
                    } else {
                        tokio::net::TcpSocket::new_v4()
                    };
                    match socket {
                        Ok(sock) => {
                            let bind_ip = parsed_local_ip.unwrap_or_else(|| {
                                if addr.is_ipv6() {
                                    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                                } else {
                                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                                }
                            });
                            let bind_addr =
                                std::net::SocketAddr::new(bind_ip, local_port.unwrap_or(0));
                            if let Err(e) = sock.bind(bind_addr) {
                                Err(e)
                            } else {
                                sock.connect(addr).await
                            }
                        }
                        Err(e) => Err(e),
                    }
                } else {
                    TcpStream::connect(addr).await
                };
                match result {
                    Ok(stream) => {
                        debug!("Connected to {}", addr);
                        // Initialize tasks and context BEFORE emitting NET_EVENT_CONNECT
                        spawn_socket_tasks(id, NetStream::Tcp(stream));
                        emit_event(id, NET_EVENT_CONNECT, &[]);
                        return; // Success, exit early
                    }
                    Err(e) => {
                        debug!("Failed to connect to {}: {}", addr, e);
                        last_error = Some((addr, e));
                        // Continue to next address
                    }
                }
            }

            // All addresses failed
            if let Some((addr, e)) = last_error {
                error!(
                    "Failed to connect to {}:{} - all addresses exhausted: {}",
                    host, port, e
                );
                // Node 风格消息（含 code/syscall/target/errno），JS 侧据此挂 error.code 等
                emit_event(id, NET_EVENT_ERROR, format_node_error("connect", &addr.to_string(), &e).as_bytes());
            }
        }
        Err(e) => {
            error!("DNS resolution failed for {}: {}", host, e);
            emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
        }
    };
}

/// Handles a TLS socket connection with certificate verification support
/// 建一条客户端 TLS 配置（源站与 https 代理的内外层共用）。
///
/// `secure_context_id` 存在时用该上下文的根库/客户端证书；否则用进程级默认根库 +
/// `LazyVerifier`。失败时自己 emit ERROR（文案与改动前逐字一致）并返回 None。
///
/// ⚠️ secure-context 分支也必须把 `keylog_enabled` 传给 `get_client_config`：它内部
/// 根据 `socket_id` 装 `key_log`；漏了它，那一支的 keylog 会静默失效。
///
/// `enable_resumption = false` 用于 **https 代理的外层**：全局会话缓存按 SNI 键，
/// 代理与源站若用同一个 SNI（测试里都是 localhost），内层会命中外层刚存进去的 ticket
/// —— 实测 `isSessionReused()` 因此误报 true，而且会真的尝试用代理的 ticket 恢复源站会话。
fn build_client_config(
    id: u32,
    secure_context_id: Option<u32>,
    reject_unauthorized: bool,
    keylog_enabled: bool,
    verification_error: Arc<std::sync::Mutex<Option<String>>>,
    enable_resumption: bool,
    chain_sink: Option<crate::verified_chain::VerifiedChainSink>,
) -> Option<Arc<ClientConfig>> {
    let config = if let Some(sc_id) = secure_context_id {
        if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
            // Note: For client-only contexts (e.g., custom CA trust), cert_chain and private_key may be None
            // Don't panic if they're not set - they're only needed for mTLS
            let mut cfg: ClientConfig = (*sc.get_client_config(
                reject_unauthorized,
                if keylog_enabled { Some(id) } else { None },
                verification_error, // 复用本 socket 的 error 槽（R-H10）
                chain_sink,        // 每连接一个已验证链槽（#75）
            ))
            .clone();
            cfg.resumption = if enable_resumption {
                tokio_rustls::rustls::client::Resumption::store(Arc::new(
                    crate::tls::ProxyClientSessionStore::new(
                        id,
                        crate::runtime::CLIENT_SESSION_STORE.clone(),
                    ),
                ))
            } else {
                tokio_rustls::rustls::client::Resumption::disabled()
            };
            Arc::new(cfg)
        } else {
            error!("Secure context {} not found for client connection", sc_id);
            emit_event(id, NET_EVENT_ERROR, b"Secure context not found");
            return None;
        }
    } else {
        // 用进程级缓存的默认 RootCertStore：原先这里每次连接都要
        // `load_native_certs()`（macOS/iOS 上是一次 Keychain 查询，阻塞 worker
        // 数十毫秒）并重建整个 store（R-H9）。Arc 克隆是 O(1)。
        let verifier = crate::tls::LazyVerifier {
            reject_unauthorized,
            error: verification_error,
            root_cert_store: crate::runtime::DEFAULT_ROOT_STORE.clone(),
            root_der_anchors: crate::runtime::DEFAULT_ROOT_CERTS.clone(),
            chain: chain_sink,
        };

        let mut cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();

        if keylog_enabled {
            cfg.key_log = Arc::new(crate::tls::NitroKeyLog { socket_id: Some(id) });
        }

        cfg.resumption = if enable_resumption {
            rustls::client::Resumption::store(Arc::new(
                crate::tls::ProxyClientSessionStore::new(
                    id,
                    crate::runtime::CLIENT_SESSION_STORE.clone(),
                ),
            ))
        } else {
            rustls::client::Resumption::disabled()
        };
        Arc::new(cfg)
    };
    Some(config)
}

/// SNI/校验名 → rustls `ServerName`，同时接受域名与 IP 字面量。
fn parse_server_name(server_name: &str) -> Option<ServerName<'static>> {
    match server_name.try_into() {
        Ok(dns_name) => {
            let name: ServerName<'_> = dns_name;
            Some(name.to_owned())
        }
        Err(_) => server_name.parse::<std::net::IpAddr>().ok().map(ServerName::from),
    }
}

/// rustls 的套件名是 IANA 风格（`TLS13_*` 归一成 `TLS_*`）；node 的 `getCipher()`
/// 同时给 OpenSSL 名与 IANA 名。TLS1.3 两者相同；TLS1.2 的 OpenSSL 名需要映射表。
pub(crate) fn cipher_names(raw: &str) -> (String, String) {
    let standard = match raw.strip_prefix("TLS13_") {
        Some(rest) => format!("TLS_{rest}"),
        None => raw.to_string(),
    };
    let name = match standard.as_str() {
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256" => "ECDHE-ECDSA-AES128-GCM-SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" => "ECDHE-ECDSA-AES256-GCM-SHA384",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-ECDSA-CHACHA20-POLY1305",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256" => "ECDHE-RSA-AES128-GCM-SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" => "ECDHE-RSA-AES256-GCM-SHA384",
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256" => "ECDHE-RSA-CHACHA20-POLY1305",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA" => "ECDHE-ECDSA-AES128-SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA" => "ECDHE-ECDSA-AES256-SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA" => "ECDHE-RSA-AES128-SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA" => "ECDHE-RSA-AES256-SHA",
        _ => standard.as_str(),
    };
    (name.to_string(), standard)
}

/// node `getEphemeralKeyInfo()` 的形状：`{type:'ECDH', name, size}`。
///
/// 组名在 rustls（`SECP256R1`）与 OpenSSL/node（`prime256v1`）之间不同，这里统一成
/// node/OpenSSL 的短名；`size` 取 EVP_PKEY_bits 的惯用值（X25519=253）。
pub(crate) fn ephemeral_key_info_json(group: &str) -> String {
    let (name, size) = match group {
        "X25519" => ("X25519", 253),
        "X448" => ("X448", 448),
        "P-256" | "SECP256R1" | "prime256v1" => ("prime256v1", 256),
        "P-384" | "SECP384R1" | "secp384r1" => ("secp384r1", 384),
        "P-521" | "SECP521R1" | "secp521r1" => ("secp521r1", 521),
        "X25519MLKEM768" => ("X25519MLKEM768", 253),
        other => (other, 0),
    };
    serde_json::json!({ "type": "ECDH", "name": name, "size": size }).to_string()
}

/// 把握手结果的协议/套件/ALPN/对端证书/KX/sigalgs 写进 ctx。
///
/// 只用于**内层**（源站）握手：外层（代理）的元数据不对外暴露。
///
/// `verified_chain` 是 #75 由 `LazyVerifier` 记下的**已验证链**（leaf→…→根，
/// 根是从信任库里补出来的）；没有它（校验没过、或锚点只有 subject/SPKI 那类来源）
/// 就回落到 `peer_certificates()` —— 也就是对端下发的那截，改动前的行为。
fn record_client_tls_metadata(
    id: u32,
    session: &tokio_rustls::rustls::ClientConnection,
    verified_chain: Option<Vec<Vec<u8>>>,
) -> bool {
    // 复用真值：`handshake_kind()` 是 rustls 对**这次握手**的判定。
    // 旧实现读 ProxyClientSessionStore 的命中标志 —— 那只是"缓存查到了一条 session"，
    // 实测（#76）：命中后 rustls 因 `compatible_config`/时效检查作罢、ClientHello 里
    // 连 pre_shared_key 扩展都没发，node 服务端报 reused=false，而我们报 true。
    let resumed = session.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
    let protocol = format!(
        "{:?}",
        session
            .protocol_version()
            .unwrap_or(rustls::ProtocolVersion::Unknown(0))
    );
    let (cipher, cipher_standard) = cipher_names(&format!(
        "{:?}",
        session
            .negotiated_cipher_suite()
            .map(|c| c.suite())
            .unwrap_or(rustls::CipherSuite::Unknown(0))
    ));
    let alpn = session
        .alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    let peer_certs: Option<Vec<Vec<u8>>> = session
        .peer_certificates()
        .map(|certs| certs.iter().map(|c| c.as_ref().to_vec()).collect());
    // 已验证链优先；空向量不算（webpki 之外没人保证它有意义），回落对端下发链。
    let chain = verified_chain.filter(|v| !v.is_empty()).or_else(|| peer_certs.clone());
    let peer_cert = chain.as_ref().and_then(|certs| certs.first().cloned());
    let ephemeral = session
        .negotiated_key_exchange_group()
        .map(|group| ephemeral_key_info_json(&format!("{:?}", group.name())));
    // node 客户端实测 `getSharedSigalgs()` 返回 `[]`（OpenSSL 的共享 sigalgs 仅在服务端有值）。
    // 之前这里填的是**套件名**，语义是错的（见 T3）。
    let sigalgs = Some("[]".to_string());
    debug!("TLS Extracted: kx={:?}, sigalgs={:?}", ephemeral, sigalgs);

    if let Some(ctx) = SOCKET_MAP.get_mut(&id) {
        *ctx.protocol.lock().unwrap() = Some(protocol);
        *ctx.cipher.lock().unwrap() = Some(cipher);
        *ctx.cipher_standard_name.lock().unwrap() = Some(cipher_standard);
        *ctx.alpn.lock().unwrap() = alpn;
        *ctx.peer_cert.lock().unwrap() = peer_cert;
        *ctx.peer_cert_chain.lock().unwrap() = chain;
        *ctx.ephemeral_key_info.lock().unwrap() = ephemeral;
        *ctx.shared_sigalgs.lock().unwrap() = sigalgs;
        *ctx.is_session_reused.lock().unwrap() = resumed;
        // rustls 0.23 导不出可复用的 session 字节：getSession() 在默认路径返回 undefined，
        // setSession() 的输入也不会被使用。清掉两个槽，避免把注入值当成真实 session。
        *ctx.last_session.lock().unwrap() = None;
        *ctx.pending_session.lock().unwrap() = None;
    }
    resumed
}

/// 带超时的 TLS 握手（错误文案与既有 TCP 路径一致，JS 侧不引入新形态）。
async fn tls_handshake<IO>(
    config: std::sync::Arc<ClientConfig>,
    domain: ServerName<'static>,
    io: IO,
) -> Result<tokio_rustls::client::TlsStream<IO>, String>
where
    IO: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    match tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        TlsConnector::from(config).connect(domain, io),
    )
    .await
    {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(e)) => Err(format!("TLS error: {}", e)),
        Err(_) => Err(format!(
            "TLS handshake timed out after {:?}",
            TLS_HANDSHAKE_TIMEOUT
        )),
    }
}

/// #82：在**已连接的明文 socket** 上就地起 TLS 握手（由 writer 任务执行）。
///
/// 步骤：向 reader 索要读半区 → 重组整条流 → 带超时握手 → 记录元数据 →
/// 把 TLS 读半区送回 reader、自己带着 TLS 写半区继续跑 → 发 `NET_EVENT_TLS_READY`。
/// **不发 CONNECT**：node 的 `tls.connect({socket})` 在 socket 已连上时不发 `'connect'`
/// （实测 v22；只有"传进来的 socket 还在 connecting"时才发一次）。
async fn upgrade_writer_to_tls(
    id: u32,
    writer: NetWriteHalf,
    upgrade_tx: &tokio::sync::mpsc::Sender<UpgradeRequest>,
    server_name: String,
    config: std::sync::Arc<ClientConfig>,
    chain: crate::verified_chain::VerifiedChainSink,
) -> Result<NetWriteHalf, String> {
    let (half_tx, half_rx) = tokio::sync::oneshot::channel();
    let (new_half_tx, new_half_rx) = tokio::sync::oneshot::channel();
    upgrade_tx
        .send(UpgradeRequest { half_tx, new_half_rx })
        .await
        .map_err(|_| "TLS upgrade failed: reader task is gone".to_string())?;
    let read_half = half_rx
        .await
        .map_err(|_| "TLS upgrade failed: reader did not hand over its half".to_string())?;
    let stream = writer
        .reunite(read_half)
        .ok_or_else(|| "TLS upgrade failed: transport halves do not reunite".to_string())?;
    let Some(domain) = parse_server_name(&server_name) else {
        return Err("TLS upgrade failed: invalid server name".to_string());
    };

    // 与 TCP 建连路径共用同一套握手/元数据/事件语义。
    match stream {
        NetStream::Tcp(tcp) => {
            let tls = tls_handshake(config, domain, tcp).await?;
            let (_, session) = tls.get_ref();
            let resumed = record_client_tls_metadata(id, session, chain.lock().unwrap().clone());
            debug!(
                "In-place TLS upgrade for socket {} completed (tcp), resumed={}",
                id, resumed
            );
            let shared = crate::stream::SharedClientTlsStream::new(tls);
            if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
                *ctx.shared_tls_stream.lock().unwrap() =
                    Some(crate::context::TlsStreamRef::Client(shared.clone()));
            }
            let _ = new_half_tx.send(NetReadHalf::SharedTlsClient(shared.clone()));
            emit_event(id, NET_EVENT_TLS_READY, &[]);
            Ok(NetWriteHalf::SharedTlsClient(shared))
        }
        #[cfg(unix)]
        NetStream::Unix(unix) => {
            let tls = tls_handshake(config, domain, unix).await?;
            let (_, session) = tls.get_ref();
            let resumed = record_client_tls_metadata(id, session, chain.lock().unwrap().clone());
            debug!(
                "In-place TLS upgrade for socket {} completed (unix), resumed={}",
                id, resumed
            );
            let shared = crate::stream::SharedClientTlsStream::new(tls);
            if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
                *ctx.shared_tls_stream.lock().unwrap() =
                    Some(crate::context::TlsStreamRef::ClientUnix(shared.clone()));
            }
            let _ = new_half_tx.send(NetReadHalf::SharedTlsClientUnix(shared.clone()));
            emit_event(id, NET_EVENT_TLS_READY, &[]);
            Ok(NetWriteHalf::SharedTlsClientUnix(shared))
        }
        _ => Err("TLS upgrade failed: unsupported transport for in-place TLS".to_string()),
    }
}

/// #82 的 FFI 入口：把一次 `StartTls` 命令投递给 writer 任务。
///
/// 同步返回；成功/失败都走事件通道（成功 `NET_EVENT_TLS_READY`，失败 `NET_EVENT_ERROR`）。
pub fn start_in_place_tls(
    id: u32,
    server_name: String,
    reject_unauthorized: bool,
    secure_context_id: u32,
) {
    let (verification_error, keylog_enabled, cmd_tx) = match SOCKET_MAP.get(&id) {
        Some(ctx) => (
            ctx.verification_error.clone(),
            ctx.keylog_enabled.load(std::sync::atomic::Ordering::SeqCst),
            ctx.tx.clone(),
        ),
        None => return,
    };
    let chain: crate::verified_chain::VerifiedChainSink =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    // 0 = 未指定 ⇒ 用进程默认根库（与普通 connect 路径一致）；非 0 才用 SecureContext。
    let secure_context = if secure_context_id == 0 {
        None
    } else {
        Some(secure_context_id)
    };
    let Some(config) = build_client_config(
        id,
        secure_context,
        reject_unauthorized,
        keylog_enabled,
        verification_error,
        true,
        Some(chain.clone()),
    ) else {
        emit_event(id, NET_EVENT_ERROR, b"TLS upgrade failed: cannot build client config");
        return;
    };
    let Some(cmd_tx) = cmd_tx else {
        emit_event(id, NET_EVENT_ERROR, b"TLS upgrade failed: socket has no writer task");
        return;
    };
    // FFI 在 JS 线程上，不能 await；通道满（正好在写）时也按失败报出来 ——
    // 升级是一次性的，静默丢弃就等于永远握不上手。
    if cmd_tx
        .try_send(SocketCommand::StartTls { server_name, config, chain })
        .is_err()
    {
        emit_event(id, NET_EVENT_ERROR, b"TLS upgrade failed: writer queue is full or closed");
    }
}

/// 跑代理握手（CONNECT/SOCKS），带 10s 上限；失败时 emit ERROR 并返回 false。///
/// 对 `S` 泛型而不是 `&mut TcpStream`：https 代理的 CONNECT 跑在 TLS#1 上。
pub(crate) async fn connect_via_proxy<S>(
    stream: &mut S,
    host: &str,
    port: u16,
    proxy: &ProxyConfig,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let authority = format_authority(host, port);
    debug!(
        "Establishing proxy handshake for {} via {}:{} ({:?})",
        authority,
        proxy.host(),
        proxy.port(),
        proxy
    );
    match tokio::time::timeout(
        PROXY_CONNECT_TIMEOUT,
        proxy_handshake(stream, host, port, proxy),
    )
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => {
            error!("Proxy CONNECT to {} failed: {}", authority, e);
            Err(format!("Proxy CONNECT failed: {}", e))
        }
        Err(_) => {
            error!(
                "Proxy CONNECT to {} timed out after {:?}",
                authority, PROXY_CONNECT_TIMEOUT
            );
            Err(format!(
                "Proxy CONNECT timed out after {:?}",
                PROXY_CONNECT_TIMEOUT
            ))
        }
    }
}

/// 与**源站**握手：成功后把元数据写进 ctx 并返回共享流。
///
/// 泛型是嵌套 TLS 的关键：无代理/明文代理传 `TcpStream`，https 代理传
/// `ClientTlsStream<TcpStream>`（TLS#1 之上再套 TLS#2）。
async fn finish_origin_handshake<IO>(
    id: u32,
    io: IO,
    server_name: &str,
    reject_unauthorized: bool,
    secure_context_id: Option<u32>,
    keylog_enabled: bool,
    verification_error: Arc<std::sync::Mutex<Option<String>>>,
) -> Result<crate::stream::SharedClientTlsStream<IO>, ()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let chain_sink: crate::verified_chain::VerifiedChainSink =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let Some(config) = build_client_config(
        id,
        secure_context_id,
        reject_unauthorized,
        keylog_enabled,
        verification_error,
        true,
        Some(chain_sink.clone()),
    ) else {
        return Err(());
    };
    let Some(domain) = parse_server_name(server_name) else {
        error!("Invalid server name for TLS: {}", server_name);
        emit_event(id, NET_EVENT_ERROR, "Invalid server name".as_bytes());
        return Err(());
    };

    // 复用标志只由**本次**握手的 handshake_kind 决定（见下方 Ok 分支）：
    // 外层 TLS#1 的复用不会污染内层（每次握手各写各的，见 tests/https_proxy_tests.rs）。
    debug!("Starting TLS handshake for socket {} with domain {:?}", id, domain);

    // 握手必须有上限：对端只 TCP 连上却不完成握手时，这里会一直挂着（R-M9）。
    let handshake = tokio::time::timeout(
        TLS_HANDSHAKE_TIMEOUT,
        TlsConnector::from(config).connect(domain, io),
    )
    .await;

    match handshake {
        Ok(Ok(tls_stream)) => {
            let (_, session) = tls_stream.get_ref();
            let verified_chain = chain_sink.lock().unwrap().clone();
            let is_session_reused = record_client_tls_metadata(id, session, verified_chain);
            debug!(
                "TLS handshake successful for socket {}, resumed={}",
                id, is_session_reused
            );
            Ok(crate::stream::SharedClientTlsStream::new(tls_stream))
        }
        Ok(Err(e)) => {
            error!("TLS handshake failed for socket {}: {}", id, e);
            emit_event(id, NET_EVENT_ERROR, format!("TLS error: {}", e).as_bytes());
            Err(())
        }
        Err(_) => {
            error!(
                "TLS handshake timed out for socket {} after {:?}",
                id, TLS_HANDSHAKE_TIMEOUT
            );
            emit_event(
                id,
                NET_EVENT_ERROR,
                format!("TLS handshake timed out after {:?}", TLS_HANDSHAKE_TIMEOUT).as_bytes(),
            );
            Err(())
        }
    }
}

/// TCP 建连（TLS / 代理 / H2 路径共用）：解析 + 逐个地址尝试。
///
/// 错误只返回、不 emit：调用方决定事件格式（H1 是文本，H2 是结构化 JSON）。
pub(crate) async fn connect_tcp_for_tls(
    connect_host: &str,
    connect_port: u16,
) -> Result<TcpStream, String> {
    match tokio::net::lookup_host((connect_host, connect_port)).await {
        Ok(addrs) => {
            let mut last_error = None;
            for addr in addrs {
                debug!("Trying to connect TCP to {}", addr);
                match TcpStream::connect(addr).await {
                    Ok(stream) => {
                        debug!("Connected TCP to {}", addr);
                        return Ok(stream);
                    }
                    Err(e) => last_error = Some((addr, e)),
                }
            }
            let err_msg = last_error
                .map(|(addr, e)| format_node_error("connect", &addr.to_string(), &e))
                .unwrap_or_else(|| "No addresses found".to_string());
            error!("Failed to connect TCP for TLS to {}: {}", connect_host, err_msg);
            Err(err_msg)
        }
        Err(e) => {
            error!("DNS resolution failed for {}: {}", connect_host, e);
            Err(e.to_string())
        }
    }
}

pub async fn handle_tls_socket_connection(
    id: u32,
    host: String,
    port: u16,
    server_name: String,
    reject_unauthorized: bool,
    secure_context_id: Option<u32>,
    proxy: Option<ProxyConfig>,
) {
    debug!(
        "Connecting TLS to {}:{} (sni={}, reject_unauthorized={}, sc_id={:?}, proxy={:?})",
        host, port, server_name, reject_unauthorized, secure_context_id, proxy
    );

    // 0. Get verification error Arc
    let (verification_error_arc, keylog_enabled) = if let Some(ctx) = SOCKET_MAP.get(&id) {
        (ctx.verification_error.clone(), ctx.keylog_enabled.load(Ordering::SeqCst))
    } else {
        return; // Socket already destroyed
    };

    // 1. Resolve and Connect TCP（元组形式，理由见 handle_socket_connection）
    //    proxy 存在时先连代理；TLS 仍然以目标 host/SNI 握手。
    let (connect_host, connect_port) = match &proxy {
        Some(p) => (p.host().to_string(), p.port()),
        None => (host.clone(), port),
    };
    let tcp_stream = match connect_tcp_for_tls(&connect_host, connect_port).await {
        Ok(stream) => stream,
        Err(message) => {
            emit_event(id, NET_EVENT_ERROR, message.as_bytes());
            return;
        }
    };

    // 2. https 代理：先与代理做 TLS#1；后续 CONNECT 与源站握手都跑在它上面。
    //    明文代理 / 无代理保持原路径：`tcp_io` 直接交给源站握手。
    let mut tcp_io = Some(tcp_stream);
    let mut outer_tls = None;
    if let Some(ProxyConfig::HttpsConnect { tls, .. }) = &proxy {
        let proxy_verification_error = Arc::new(std::sync::Mutex::new(None));
        let Some(config) = build_client_config(
            id,
            tls.secure_context_id,
            tls.reject_unauthorized,
            keylog_enabled,
            proxy_verification_error,
            false, // 外层不复用会话：见 build_client_config 的注释
            None,  // 外层（代理跳）不暴露元数据 ⇒ 不记已验证链（#75）
        ) else {
            return;
        };
        let Some(proxy_domain) = parse_server_name(&tls.server_name) else {
            error!("Invalid proxy server name for TLS: {}", tls.server_name);
            emit_event(id, NET_EVENT_ERROR, "Invalid server name".as_bytes());
            return;
        };
        let io = tcp_io.take().expect("tcp stream already consumed");
        match tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            TlsConnector::from(config).connect(proxy_domain, io),
        )
        .await
        {
            Ok(Ok(stream)) => outer_tls = Some(stream),
            Ok(Err(e)) => {
                error!("Proxy TLS handshake failed for socket {}: {}", id, e);
                emit_event(id, NET_EVENT_ERROR, format!("Proxy TLS error: {}", e).as_bytes());
                return;
            }
            Err(_) => {
                error!(
                    "Proxy TLS handshake timed out for socket {} after {:?}",
                    id, TLS_HANDSHAKE_TIMEOUT
                );
                emit_event(
                    id,
                    NET_EVENT_ERROR,
                    format!(
                        "Proxy TLS handshake timed out after {:?}",
                        TLS_HANDSHAKE_TIMEOUT
                    )
                    .as_bytes(),
                );
                return;
            }
        }
    }

    // 3. 代理握手（CONNECT/SOCKS）：https 代理跑在 TLS#1 上，其余跑在 TCP 上
    if let Some(mut outer) = outer_tls {
        if let Err(message) =
            connect_via_proxy(&mut outer, &host, port, proxy.as_ref().unwrap()).await
        {
            emit_event(id, NET_EVENT_ERROR, message.as_bytes());
            return;
        }
        let shared = match finish_origin_handshake(
            id,
            outer,
            &server_name,
            reject_unauthorized,
            secure_context_id,
            keylog_enabled,
            verification_error_arc,
        )
        .await
        {
            Ok(s) => s,
            Err(()) => return,
        };
        if let Some(ctx) = SOCKET_MAP.get_mut(&id) {
            *ctx.shared_tls_stream.lock().unwrap() =
                Some(crate::context::TlsStreamRef::ClientOverTls(shared.clone()));
        }
        spawn_socket_tasks(id, NetStream::SharedTlsClientOverTls(shared));
    } else {
        let mut io = tcp_io.take().expect("plain path keeps the tcp stream");
        if let Some(proxy) = &proxy {
            if let Err(message) = connect_via_proxy(&mut io, &host, port, proxy).await {
                emit_event(id, NET_EVENT_ERROR, message.as_bytes());
                return;
            }
        }
        let shared = match finish_origin_handshake(
            id,
            io,
            &server_name,
            reject_unauthorized,
            secure_context_id,
            keylog_enabled,
            verification_error_arc,
        )
        .await
        {
            Ok(s) => s,
            Err(()) => return,
        };
        if let Some(ctx) = SOCKET_MAP.get_mut(&id) {
            *ctx.shared_tls_stream.lock().unwrap() =
                Some(crate::context::TlsStreamRef::Client(shared.clone()));
        }
        spawn_socket_tasks(id, NetStream::SharedTlsClient(shared));
    }

    // Trigger standard connect event
    emit_event(id, NET_EVENT_CONNECT, &[]);
}

// -----------------------------------------------------------------------------
// impersonate（BoringSSL + Chrome profile）
// -----------------------------------------------------------------------------

/// btls 握手结果的元数据快照。
///
/// H1 建连（`record_btls_metadata`）与 M5-2 的「ALPN 只答 h1 收编已握手流」共用这一份
/// 提取逻辑：收编发生在 session 线程，目标 socket ctx 要等 JS 调 `net_h2_take_stream`
/// 才存在，所以先把快照存进 `ALPN_H1_STREAMS`，建 ctx 时再写进去。
#[cfg(feature = "impersonate")]
#[derive(Clone, Default)]
pub struct BtlsMetadata {
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub cipher_standard_name: Option<String>,
    pub alpn: Option<String>,
    pub peer_cert: Option<Vec<u8>>,
    pub peer_cert_chain: Option<Vec<Vec<u8>>>,
    pub verification_error: Option<String>,
    pub ephemeral_key_info: Option<String>,
    pub shared_sigalgs: Option<String>,
    pub session_reused: bool,
    /// 握手时那份 session 的 DER（`getSession()` 的初值）。H1 里票据到达后
    /// new-session 回调会覆盖它；收编出来的 socket 没有那个回调，保留握手值。
    pub last_session: Option<Vec<u8>>,
}

#[cfg(feature = "impersonate")]
pub(crate) fn capture_btls_metadata(
    ssl: &btls::ssl::SslRef,
    verification: &crate::impersonate::TlsCaptureSink,
) -> BtlsMetadata {
    let protocol = ssl.version_str().replace('.', "_");
    let cipher = ssl.current_cipher().map(|c| c.name().to_string());
    let cipher_standard = ssl
        .current_cipher()
        .and_then(|cipher| cipher.standard_name().map(str::to_string))
        .or_else(|| cipher.clone());
    let alpn = ssl
        .selected_alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    let peer_cert = ssl.peer_certificate().and_then(|c| c.to_der().ok());
    let ephemeral = ssl.curve_name().map(ephemeral_key_info_json);
    let sigalgs = Some("[]".to_string());
    // node 优先给已验证链（信任库补齐根）；验证失败时它退回对端**下发**的链。
    // 这条规则由握手回调实现的 verify_cert 结果决定，见 `build_ssl`。
    let captured = verification.lock().ok().and_then(|capture| capture.chain.clone());
    let peer_cert_chain: Option<Vec<Vec<u8>>> = captured
        .or_else(|| {
            ssl.peer_cert_chain().map(|stack| {
                stack
                    .iter()
                    .filter_map(|c| c.to_der().ok())
                    .collect::<Vec<_>>()
            })
        })
        .filter(|v| !v.is_empty())
        .or_else(|| peer_cert.clone().map(|leaf| vec![leaf]));
    // `rejectUnauthorized:false` 时握手会成功，但校验结果必须留给 `authorizationError`
    // （node 实测：未知 CA 时该属性是 UNABLE_TO_VERIFY_LEAF_SIGNATURE，而不是空）。
    let auth_error = verification
        .lock()
        .ok()
        .and_then(|capture| crate::impersonate::map_verify_failure(&capture))
        .map(str::to_string)
        .or_else(|| {
            // 会话复用时握手回调不跑；此时退回 session 里保存的校验结果（没有深度可用）
            ssl.verify_result()
                .err()
                .map(crate::impersonate::map_verify_error)
                .map(str::to_string)
        });

    BtlsMetadata {
        protocol: Some(protocol),
        cipher,
        cipher_standard_name: cipher_standard,
        alpn,
        peer_cert,
        peer_cert_chain,
        verification_error: auth_error,
        ephemeral_key_info: ephemeral,
        shared_sigalgs: sigalgs,
        session_reused: ssl.session_reused(),
        last_session: ssl.session().and_then(|session| session.to_der().ok()),
    }
}

/// 把 btls 快照写进一条 socket 的 ctx（H1 建连与 M5-2 收编共用）。
#[cfg(feature = "impersonate")]
pub(crate) fn apply_btls_metadata(
    ctx: &mut crate::context::SocketContext,
    meta: &BtlsMetadata,
) {
    // node 在 secureConnect 时 getSession 就已非空（尚无票据的那份 session）；
    // 票据到达后 new-session 回调会用带票的 DER 覆盖。若回调已先写入则不覆盖。
    {
        let mut slot = ctx.last_session.lock().unwrap();
        if slot.is_none() {
            *slot = meta.last_session.clone();
        }
    }
    *ctx.is_session_reused.lock().unwrap() = meta.session_reused;
    *ctx.protocol.lock().unwrap() = meta.protocol.clone();
    *ctx.cipher.lock().unwrap() = meta.cipher.clone();
    *ctx.cipher_standard_name.lock().unwrap() = meta.cipher_standard_name.clone();
    *ctx.alpn.lock().unwrap() = meta.alpn.clone();
    *ctx.peer_cert.lock().unwrap() = meta.peer_cert.clone();
    *ctx.peer_cert_chain.lock().unwrap() = meta.peer_cert_chain.clone();
    *ctx.verification_error.lock().unwrap() = meta.verification_error.clone();
    *ctx.ephemeral_key_info.lock().unwrap() = meta.ephemeral_key_info.clone();
    *ctx.shared_sigalgs.lock().unwrap() = meta.shared_sigalgs.clone();
}

#[cfg(feature = "impersonate")]
fn record_btls_metadata(
    id: u32,
    ssl: &btls::ssl::SslRef,
    verification: &crate::impersonate::TlsCaptureSink,
) {
    let meta = capture_btls_metadata(ssl, verification);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        apply_btls_metadata(&mut ctx, &meta);
    }
}

/// profile TLS 建连失败：只返回错误，事件格式由调用方决定
/// （H1 保持既有文本，H2 用结构化 JSON）。
#[cfg(feature = "impersonate")]
#[derive(Debug)]
pub(crate) enum ProfileConnectError {
    Tcp(String),
    Proxy(String),
    /// https 代理这一跳（TLS#1）的失败
    ProxyTls(String),
    Build(String),
    Handshake {
        message: String,
        verify_code: Option<&'static str>,
    },
    Timeout(String),
}

#[cfg(feature = "impersonate")]
impl ProfileConnectError {
    pub(crate) fn message(&self) -> &str {
        match self {
            Self::Tcp(m) | Self::Proxy(m) | Self::ProxyTls(m) | Self::Build(m)
            | Self::Timeout(m) => m,
            Self::Handshake { message, .. } => message,
        }
    }

    pub(crate) fn verify_code(&self) -> Option<&'static str> {
        match self {
            Self::Handshake { verify_code, .. } => *verify_code,
            _ => None,
        }
    }
}

/// Chrome TLS 流：直连，或 https 代理下的 TLS#2（套在 rustls TLS#1 上）。
#[cfg(feature = "impersonate")]
pub(crate) enum ProfileTlsStream {
    Direct(tokio_btls::SslStream<TcpStream>),
    OverRustls(tokio_btls::SslStream<tokio_rustls::client::TlsStream<TcpStream>>),
}

#[cfg(feature = "impersonate")]
impl ProfileTlsStream {
    pub(crate) fn ssl(&self) -> &btls::ssl::SslRef {
        match self {
            Self::Direct(stream) => stream.ssl(),
            Self::OverRustls(stream) => stream.ssl(),
        }
    }

    pub(crate) fn local_addr(&self) -> String {
        match self {
            Self::Direct(stream) => stream
                .get_ref()
                .local_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
            Self::OverRustls(stream) => stream
                .get_ref()
                .get_ref()
                .0
                .local_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
        }
    }

    pub(crate) fn peer_addr(&self) -> String {
        match self {
            Self::Direct(stream) => stream
                .get_ref()
                .peer_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
            Self::OverRustls(stream) => stream
                .get_ref()
                .get_ref()
                .0
                .peer_addr()
                .map(|addr| addr.to_string())
                .unwrap_or_default(),
        }
    }
}

#[cfg(feature = "impersonate")]
async fn btls_profile_handshake<IO>(
    ssl: btls::ssl::Ssl,
    io: IO,
    verification: &crate::impersonate::TlsCaptureSink,
) -> Result<tokio_btls::SslStream<IO>, ProfileConnectError>
where
    IO: AsyncRead + AsyncWrite + Unpin,
{
    let mut stream = tokio_btls::SslStream::new(ssl, io)
        .map_err(|e| ProfileConnectError::Build(e.to_string()))?;
    let handshake = async { std::pin::Pin::new(&mut stream).connect().await };
    match tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, handshake).await {
        Ok(Ok(())) => Ok(stream),
        Ok(Err(e)) => {
            // 证书校验失败时优先用握手回调捕获的（码, 深度）：`ssl.verify_result()` 少了
            // 深度，BoringSSL 的 20 在 node 那里会收敛成最终的 21。
            let verify_code = verification
                .lock()
                .ok()
                .and_then(|capture| crate::impersonate::map_verify_failure(&capture))
                .or_else(|| {
                    stream
                        .ssl()
                        .verify_result()
                        .err()
                        .map(crate::impersonate::map_verify_error)
                });
            Err(ProfileConnectError::Handshake {
                message: e.to_string(),
                verify_code,
            })
        }
        Err(_) => Err(ProfileConnectError::Timeout(format!(
            "TLS handshake timed out after {:?}",
            TLS_HANDSHAKE_TIMEOUT
        ))),
    }
}

/// TCP →（可选代理握手）→ BoringSSL 握手。H1 与 H2 共用。
///
/// https 代理：TCP → **rustls** TLS#1（proxyTls）→ CONNECT → **btls** TLS#2（源站）。
#[cfg(feature = "impersonate")]
pub(crate) async fn establish_profile_tls(
    id: u32,
    host: &str,
    port: u16,
    server_name: &str,
    profile: &crate::impersonate::TlsProfile,
    opts: &crate::impersonate::TlsOptions,
    proxy: Option<&ProxyConfig>,
    keylog_sink: crate::impersonate::KeylogSink,
    verification: &crate::impersonate::TlsCaptureSink,
    session_out: Option<crate::impersonate::SessionSink>,
) -> Result<ProfileTlsStream, ProfileConnectError> {
    // setSession 的注入值要**晚读**：JS 的 'socket' 事件在 createConnection 返回后才发，
    // 而 createConnection 已经同步启动了本函数。TCP/代理握手之后、内层 TLS 握手之前
    // 再取，既让 'socket' 处理器赶得上，也不会跨重拨复用。
    let take_pending_session = || {
        SOCKET_MAP
            .get(&id)
            .and_then(|ctx| ctx.pending_session.lock().ok().and_then(|mut slot| slot.take()))
    };
    debug!("establish_profile_tls id={} pending_session_at_entry={}", id,
        SOCKET_MAP.get(&id).and_then(|ctx| ctx.pending_session.lock().ok().map(|s| s.is_some())).unwrap_or(false));
    let (connect_host, connect_port) = match proxy {
        Some(p) => (p.host().to_string(), p.port()),
        None => (host.to_string(), port),
    };
    let tcp = connect_tcp_for_tls(&connect_host, connect_port)
        .await
        .map_err(ProfileConnectError::Tcp)?;

    if let Some(ProxyConfig::HttpsConnect { tls, .. }) = proxy {
        let verification_error = Arc::new(std::sync::Mutex::new(None));
        let Some(config) = build_client_config(
            id,
            tls.secure_context_id,
            tls.reject_unauthorized,
            false, // 代理跳不做 keylog（对外只暴露源站 TLS）
            verification_error,
            false, // 代理跳不复用会话
            None,  // 同上：代理跳不记已验证链（#75）
        ) else {
            return Err(ProfileConnectError::ProxyTls(
                "Proxy TLS error: invalid secure context".to_string(),
            ));
        };
        let Some(domain) = parse_server_name(&tls.server_name) else {
            return Err(ProfileConnectError::ProxyTls(format!(
                "Proxy TLS error: invalid server name {}",
                tls.server_name
            )));
        };
        let mut outer = match tokio::time::timeout(
            TLS_HANDSHAKE_TIMEOUT,
            TlsConnector::from(config).connect(domain, tcp),
        )
        .await
        {
            Ok(Ok(stream)) => stream,
            Ok(Err(e)) => {
                return Err(ProfileConnectError::ProxyTls(format!(
                    "Proxy TLS error: {}",
                    e
                )))
            }
            Err(_) => {
                return Err(ProfileConnectError::ProxyTls(format!(
                    "Proxy TLS handshake timed out after {:?}",
                    TLS_HANDSHAKE_TIMEOUT
                )))
            }
        };
        connect_via_proxy(&mut outer, host, port, proxy.unwrap())
            .await
            .map_err(ProfileConnectError::Proxy)?;
        let pending_session = take_pending_session();
        let mut ssl = crate::impersonate::build_ssl(
            profile,
            opts,
            server_name,
            id,
            keylog_sink,
            Some(verification.clone()),
            session_out.clone(),
        )
        .map_err(ProfileConnectError::Build)?;
        if let Some(der) = pending_session {
            apply_profile_session(&mut ssl, der)?;
        }
        let inner = btls_profile_handshake(ssl, outer, verification).await?;
        return Ok(ProfileTlsStream::OverRustls(inner));
    }

    let mut tcp = tcp;
    if let Some(proxy) = proxy {
        connect_via_proxy(&mut tcp, host, port, proxy)
            .await
            .map_err(ProfileConnectError::Proxy)?;
    }
    let pending_session = take_pending_session();
    let mut ssl = crate::impersonate::build_ssl(
        profile,
        opts,
        server_name,
        id,
        keylog_sink,
        Some(verification.clone()),
        session_out,
    )
    .map_err(ProfileConnectError::Build)?;
    if let Some(der) = pending_session {
        apply_profile_session(&mut ssl, der)?;
    }
    Ok(ProfileTlsStream::Direct(
        btls_profile_handshake(ssl, tcp, verification).await?,
    ))
}

/// 把 `setSession` 注入的 DER 装进尚未握手的 Ssl。
///
/// 内容非法时在**建连阶段**报错（node 的垃圾 session 也是在握手期失败；错误码不同，
/// 已登记）。必须在 `connect()` 之前调用。
#[cfg(feature = "impersonate")]
fn apply_profile_session(
    ssl: &mut btls::ssl::Ssl,
    der: Vec<u8>,
) -> Result<(), ProfileConnectError> {
    let session = btls::ssl::SslSession::from_bytes(&der, ssl.ssl_context()).map_err(|error| {
        ProfileConnectError::Handshake {
            message: format!("invalid TLS session: {error}"),
            verify_code: None,
        }
    })?;
    unsafe { ssl.set_session(&session) }.map_err(|error| ProfileConnectError::Handshake {
        message: format!("set_session failed: {error}"),
        verify_code: None,
    })
}

#[cfg(feature = "impersonate")]
fn h1_profile_error_text(err: &ProfileConnectError) -> String {
    match err {
        ProfileConnectError::Tcp(m) | ProfileConnectError::Proxy(m) | ProfileConnectError::ProxyTls(m) => {
            m.clone()
        }
        ProfileConnectError::Build(m) | ProfileConnectError::Handshake { message: m, .. } => {
            format!("TLS error: {}", m)
        }
        ProfileConnectError::Timeout(m) => m.clone(),
    }
}

/// 用 Chrome profile 连接：TCP →（可选代理握手）→ BoringSSL。
///
/// 服务端选中 h2 时（M1 没有 H2 引擎），在写任何 H1 字节前**重拨一次**、只 offer http/1.1；
/// 重拨对上层透明（只 emit 一次 CONNECT）。
#[cfg(feature = "impersonate")]
pub async fn handle_tls_socket_connection_with_profile(
    id: u32,
    host: String,
    port: u16,
    server_name: String,
    profile: crate::impersonate::TlsProfile,
    opts: crate::impersonate::TlsOptions,
    proxy: Option<ProxyConfig>,
) {
    let mut attempt = 0usize;
    let verification: crate::impersonate::TlsCaptureSink =
        Arc::new(std::sync::Mutex::new(Default::default()));
    // 票据 session 的落点与 ctx 共用：new-session 回调一有票就写，getSession 直接读
    let session_out: Option<crate::impersonate::SessionSink> =
        SOCKET_MAP.get(&id).map(|ctx| ctx.last_session.clone());
    loop {
        // 重拨（h2→h1）会重新握手：上一跳的链/错误不能留给下一跳
        *verification.lock().unwrap() = Default::default();
        let mut attempt_opts = opts.clone();
        attempt_opts.force_http1 = opts.force_http1 || attempt > 0;
        let stream = match establish_profile_tls(
            id,
            &host,
            port,
            &server_name,
            &profile,
            &attempt_opts,
            proxy.as_ref(),
            // H1 这一支发的是 socket 事件通道的 keylog 号
            crate::impersonate::KeylogSink::Socket,
            &verification,
            session_out.clone(),
        )
        .await
        {
            Ok(stream) => stream,
            Err(err) => {
                error!(
                    "profile connect failed for socket {}: {}",
                    id,
                    err.message()
                );
                emit_event(
                    id,
                    NET_EVENT_ERROR,
                    h1_profile_error_text(&err).as_bytes(),
                );
                return;
            }
        };

        let selected_h2 = matches!(stream.ssl().selected_alpn_protocol(), Some(p) if p == b"h2");
        if selected_h2 && !attempt_opts.force_http1 {
            debug!(
                "socket {}: server selected h2; redialing with http/1.1 only",
                id
            );
            attempt += 1;
            drop(stream);
            continue;
        }

        record_btls_metadata(id, stream.ssl(), &verification);
        // 共享句柄：socket 任务与 EKM getter 必须看到同一个 Ssl
        let shared = match stream {
            ProfileTlsStream::Direct(stream) => {
                crate::stream::SharedProfileTls::Direct(crate::stream::SharedBtlsStream::new(stream))
            }
            ProfileTlsStream::OverRustls(stream) => crate::stream::SharedProfileTls::OverRustls(
                crate::stream::SharedBtlsStream::new(stream),
            ),
        };
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            *ctx.shared_tls_stream.lock().unwrap() =
                Some(crate::context::TlsStreamRef::Btls(shared.clone()));
        }
        let net_stream = match &shared {
            crate::stream::SharedProfileTls::Direct(stream) => {
                NetStream::BtlsClient(stream.clone())
            }
            crate::stream::SharedProfileTls::OverRustls(stream) => {
                NetStream::BtlsClientOverTls(stream.clone())
            }
        };
        spawn_socket_tasks(id, net_stream);
        emit_event(id, NET_EVENT_CONNECT, &[]);
        return;
    }
}

// -----------------------------------------------------------------------------
// Socket Task Spawning
// -----------------------------------------------------------------------------

/// Spawns background tasks for a socket and initializes its context
pub fn spawn_socket_tasks(id: u32, stream: NetStream) {
    let local_addr_str = stream.local_addr();
    let peer_addr_str = stream.peer_addr();
    info!(
        "Socket {} addresses: local={}, peer={}",
        id, local_addr_str, peer_addr_str
    );

    let (tx, rx) = mpsc::channel::<SocketCommand>(32);
    let (shutdown_tx, shutdown_rx) = mpsc::channel::<()>(1);

    let (start_paused, start_timeout) = {
        if let Some(ctx) = SOCKET_MAP.get(&id) {
            (
                ctx.is_paused,
                // connect **之前**记下的超时（见 ffi.rs::net_set_timeout）。
                ctx.pending_timeout_ms.load(Ordering::SeqCst),
            )
        } else {
            (true, 0u64)
        }
    };

    let (pause_tx, pause_rx) = watch::channel(start_paused);
    let (timeout_tx, timeout_rx) = watch::channel(start_timeout);
    let (activity_tx, activity_rx) = mpsc::channel::<()>(32);

    {
        if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
            ctx.tx = Some(tx);
            ctx.shutdown_tx = Some(shutdown_tx);
            ctx.pause_tx = Some(pause_tx);
            ctx.timeout_tx = Some(timeout_tx);
            ctx.activity_tx = Some(activity_tx.clone());
            ctx.local_addr = local_addr_str;
            ctx.remote_addr = peer_addr_str;
        }
    }

    spawn_socket_tasks_with_channels(
        id,
        stream,
        None,
        rx,
        shutdown_rx,
        pause_rx,
        timeout_rx,
        activity_tx,
        activity_rx,
    );
}

/// Spawns background tasks with pre-created channels (used for server-accepted sockets)
//
// 9 个参数（阈值 7）：每类 channel 都是独立的一对 tx/rx，硬拆成 struct 只是把
// 参数换成字段、调用点照样要全传一遍，可读性没有净收益。这是 FFI 邻接层的
// 内部函数，不是公共 API —— 单点 allow，不放文件级。
#[allow(clippy::too_many_arguments)]
pub fn spawn_socket_tasks_with_channels(
    id: u32,
    stream: NetStream,
    counter: Option<Arc<AtomicU32>>,
    rx: mpsc::Receiver<SocketCommand>,
    shutdown_rx: mpsc::Receiver<()>,
    mut pause_rx: watch::Receiver<bool>,
    timeout_rx: watch::Receiver<u64>,
    activity_tx: mpsc::Sender<()>,
    activity_rx: mpsc::Receiver<()>,
) {
    debug!("Spawning socket tasks for id={}", id);
    let (mut reader, mut writer) = stream.into_split();

    // reader 需要独立的关闭信号（writer 已占用 shutdown_rx，mpsc 容量 1 只能一个 receiver）。
    // 在这里创建并存入 ctx：既不给本函数加参数，也不必改动所有调用点。
    // 若 ctx 已不存在（socket 在 setup 期间就被销毁），tx 会在语句结束时被 drop，
    // reader 的 recv() 随即返回 None 并退出 —— 不会挂在那里泄漏 fd。
    let (shutdown_reader_tx, shutdown_reader_rx) = mpsc::channel::<()>(1);
    if let Some(mut ctx) = SOCKET_MAP.get_mut(&id) {
        ctx.shutdown_reader_tx = Some(shutdown_reader_tx);
    }
    // #82：就地 TLS 升级的"索要读半区"通道（writer → reader）。两任务都在本函数里创建，
    // 所以不走 ctx —— 升级失败/销毁时通道自动关闭，不会留下悬挂引用。
    let (upgrade_tx, upgrade_rx) = mpsc::channel::<UpgradeRequest>(1);

    // 连接计数：任务起来时 +1、reader 退出时 -1（见下方 reader 的 fetch_sub）。
    // 两者必须严格配对，否则 max_connections 的检查恒读到 0（甚至从 0 下溢到 u32::MAX）
    // —— 这正是 R-H8。放在这里而不是各 accept 循环里：TCP/TLS/unix/handle 五个 accept
    // 点一次性覆盖，而且 +1 与 -1 挨着，日后不容易改歪。
    if let Some(c) = &counter {
        c.fetch_add(1, Ordering::SeqCst);
    }

    // 1. Writer
    let activity_tx_w = activity_tx.clone();
    let writer_id = id;
    let mut writer_rx = rx;
    let mut writer_shutdown_rx = shutdown_rx;
    let writer_upgrade_tx = upgrade_tx;
    get_runtime().spawn(async move {
        debug!("Socket {} writer task started", writer_id);
        loop {
            tokio::select! {
                res = writer_rx.recv() => {
                     match res {
                         Some(cmd) => {
                             let _ = activity_tx_w.send(()).await;
                             match cmd {
                                SocketCommand::Data(data) => {
                                    match writer.write_all(&data).await {
                                         Ok(_) => {
                                             let _ = writer.flush().await;
                                             emit_event(writer_id, NET_EVENT_WRITTEN, &[]);
                                         }
                                         Err(e) => {
                                             emit_event(writer_id, NET_EVENT_ERROR, format!("Write failed: {}", e).as_bytes());
                                         }
                                    }
                                }
                                SocketCommand::SetNoDelay(enable) => {
                                    // 用 with_tcp_stream 而非 as_tcp_writer：后者对 TLS 变体返回
                                    // None，会让 TLS 连接上的 setNoDelay 静默失效
                                    let _ = writer.with_tcp_stream(|tcp| tcp.set_nodelay(enable));
                                }
                                SocketCommand::SetKeepAlive(enable, delay) => {
                                    let _ = writer.with_tcp_stream(|tcp| {
                                        let sock_ref = socket2::SockRef::from(tcp);
                                        if enable {
                                            let ka = socket2::TcpKeepalive::new().with_time(Duration::from_millis(delay));
                                            let _ = sock_ref.set_tcp_keepalive(&ka);
                                            let _ = sock_ref.set_keepalive(true);
                                        } else {
                                            let _ = sock_ref.set_keepalive(false);
                                        }
                                    });
                                }
                                SocketCommand::ShutdownWrite => {
                                     let _ = writer.shutdown().await;
                                 }
                                 SocketCommand::ResetAndDestroy => {
                                     // linger(0)：close 时发 RST 而不是 FIN。必须走 with_tcp_stream ——
                                     // 这正是 R-M13 / C-M5 的修复点：TLS 连接上原先 as_tcp_writer()
                                     // 返回 None、linger 设不上，reset 实际退化成优雅关闭。
                                     let _ = writer.with_tcp_stream(|tcp| {
                                         let sock_ref = socket2::SockRef::from(tcp);
                                         let _ = sock_ref.set_linger(Some(Duration::from_secs(0)));
                                     });
                                     let _ = writer.shutdown().await;
                                     break;
                                 }
                                 // #82：就地 TLS 升级。writer 持有写半区 ⇒ 由它索要读半区、
                                 // 重组、握手，然后把 TLS 写半区换成自己的继续跑。
                                 SocketCommand::StartTls { server_name, config, chain } => {
                                     match upgrade_writer_to_tls(
                                         writer_id,
                                         writer,
                                         &writer_upgrade_tx,
                                         server_name,
                                         config,
                                         chain,
                                     )
                                     .await
                                     {
                                         Ok(upgraded) => { writer = upgraded; }
                                         Err(msg) => {
                                             emit_event(writer_id, NET_EVENT_ERROR, msg.as_bytes());
                                             break;
                                         }
                                     }
                                 }
                             }
                         }
                         None => { break; }
                     }
                }
                _ = writer_shutdown_rx.recv() => {
                     break;
                 }
            }
        }
    });

    // 2. Reader
    let activity_tx_r = activity_tx.clone();
    let counter_r = counter.clone();
    let reader_id = id;
    let mut reader_shutdown_rx = shutdown_reader_rx;
    let mut reader_upgrade_rx = upgrade_rx;
    // reader 退出（EOF / 读错误 / 被销毁）后 timeout watcher 就没有存在意义了，
    // 用它通知 watcher 一起退出（见下方 watcher）。
    let (reader_done_tx, reader_done_rx) = tokio::sync::oneshot::channel::<()>();
    get_runtime().spawn(async move {
        debug!("Socket {} reader task started", reader_id);
        pause_rx.mark_changed();
        let mut buf = [0u8; READ_BUFFER_SIZE];
        // #82：读半区可能被"就地 TLS 升级"换掉 —— 放进槽里，每轮取出、用完放回；
        // 升级分支把它交给 writer，再把 writer 握手后送回的 TLS 读半区换进来。
        let mut reader_slot: Option<NetReadHalf> = Some(reader);
        loop {
            let current_paused = *pause_rx.borrow();
            if current_paused {
                // 暂停期间同样要被销毁唤醒，否则 destroy 后本任务会永久挂起、fd 不释放（R-H5）
                tokio::select! {
                    changed = pause_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    _ = reader_shutdown_rx.recv() => { break; }
                }
                continue;
            }
            let Some(mut reader) = reader_slot.take() else { break };
            tokio::select! {
                res = reader.read(&mut buf) => {
                    reader_slot = Some(reader);
                    match res {
                        Ok(0) => {
                            emit_event(reader_id, NET_EVENT_CLOSE, &[]);
                            break;
                        }
                        Ok(n) => {
                            let _ = activity_tx_r.send(()).await;
                            emit_event(reader_id, NET_EVENT_DATA, &buf[..n]);
                        }
                        Err(e) => {
                            // For TLS, UnexpectedEof implies the connection was closed without a close_notify
                            // which is common for many HTTPS servers. We treat it as a standard close.
                            if e.kind() == std::io::ErrorKind::UnexpectedEof {
                                emit_event(reader_id, NET_EVENT_CLOSE, &[]);
                            } else {
                                emit_event(reader_id, NET_EVENT_ERROR, e.to_string().as_bytes());
                            }
                            break;
                        }
                    }
                }
                _ = reader_shutdown_rx.recv() => { break; }
                Some(req) = reader_upgrade_rx.recv() => {
                    // 交出明文读半区；握手成功后 writer 会把 TLS 读半区送回。
                    // 失败时对端 drop 了 new_half_tx ⇒ 收尾（ERROR 已由 writer 发出）。
                    if req.half_tx.send(reader).is_err() { break; }
                    match req.new_half_rx.await {
                        Ok(new_half) => { reader_slot = Some(new_half); }
                        Err(_) => { break; }
                    }
                }
            }
        }

        // 统一在任务退出时减一：EOF / 读错误 / 被销毁（shutdown 信号）三条路径都必须减，
        // 否则计数器只增不减，max_connections 会越用越容易误拒新连接（R-H8）。
        if let Some(c) = &counter_r {
            c.fetch_sub(1, Ordering::SeqCst);
        }
        // 唤醒 timeout watcher 退出（接收端已不存在时忽略错误）
        let _ = reader_done_tx.send(());
    });

    // 3. Timeout Watcher
    let watcher_id = id;
    let mut watcher_timeout_rx = timeout_rx;
    let mut watcher_activity_rx = activity_rx;
    let mut reader_done_rx = reader_done_rx;
    get_runtime().spawn(async move {
        debug!("Socket {} timeout task started", watcher_id);
        // 初值直接读通道：watch 的接收端**不会**为「构造时就已经是的那个值」触发
        // `changed()`，所以 connect 之前设好的超时（seed 进来的）必须自己读一次并据此
        // 武装，否则它永远躺在通道里等一个不会来的通知。
        let mut current_timeout = *watcher_timeout_rx.borrow();
        // 是否处于"计时中"。触发过一次后解除武装，直到再次有活动或重新 net_set_timeout：
        // Node 的 socket timeout 是**每次空闲期只报一次**（实测 v22.12.0：空闲 100ms 报一次，
        // 之后 250ms 有数据 → 再空闲 100ms 才报第二次）。以前这里周期性重发，上层会收到
        // 一串 'timeout'（R-M7）。
        let mut armed = current_timeout > 0;
        loop {
            let delay = if armed && current_timeout > 0 {
                Duration::from_millis(current_timeout)
            } else {
                Duration::from_secs(3600 * 24 * 365)
            };
            tokio::select! {
                _ = tokio::time::sleep(delay) => {
                    if armed && current_timeout > 0 {
                        emit_event(watcher_id, NET_EVENT_TIMEOUT, &[]);
                        armed = false; // 一次空闲期只报一次，等下次活动/重设再武装
                    }
                }
                // 读写活动都会重置计时（writer 每条命令也发活动，见上方 writer 任务）
                _ = watcher_activity_rx.recv() => { if current_timeout > 0 { armed = true; } }
                change = watcher_timeout_rx.changed() => {
                    if change.is_err() { break; }
                    current_timeout = *watcher_timeout_rx.borrow();
                    armed = current_timeout > 0;
                }
                _ = &mut reader_done_rx => {
                    // reader 已经结束：连接没了。以前这里会一直活着 —— ctx 里存着
                    // timeout_tx/activity_tx，watch/mpsc 的发送端永不 drop，`changed()` 永不返回
                    // Err，于是**每个 socket 泄漏一个任务 + 一个 1 年 sleep**（R-M7）。
                    break;
                }
            }
        }
        debug!("Socket {} timeout task exited", watcher_id);
    });
}

// -----------------------------------------------------------------------------
// Unix Domain Sockets
// -----------------------------------------------------------------------------

#[cfg(unix)]
pub async fn handle_unix_connection(id: u32, path: String) {
    debug!("Connecting to Unix socket: {}", path);
    match UnixStream::connect(&path).await {
        Ok(stream) => {
            debug!("Connected to Unix socket {}", path);
            // 与 TCP 路径保持一致：先装好任务/通道再 emit CONNECT ——
            // 否则 JS 在 connect 回调里立即 write 时 ctx.tx 还没装，数据会被静默丢弃（R-M4）
            spawn_socket_tasks(id, NetStream::Unix(stream));
            emit_event(id, NET_EVENT_CONNECT, &[]);
        }
        Err(e) => {
            error!("Failed to connect to Unix socket {}: {}", path, e);
            let err_msg = e.to_string();
            emit_event(id, NET_EVENT_ERROR, err_msg.as_bytes());
        }
    }
}

#[cfg(unix)]
pub async fn handle_unix_tls_socket_connection(
    id: u32,
    path: String,
    server_name: String,
    reject_unauthorized: bool,
    secure_context_id: Option<u32>,
) {
    debug!(
        "Connecting Unix TLS to {} (sni={}, reject_unauthorized={}, sc_id={:?})",
        path, server_name, reject_unauthorized, secure_context_id
    );

    // 0. Get verification error Arc and keylog status
    let (verification_error_arc, keylog_enabled) = if let Some(ctx) = SOCKET_MAP.get(&id) {
        (ctx.verification_error.clone(), ctx.keylog_enabled.load(Ordering::SeqCst))
    } else {
        return;
    };

    // 1. Connect UnixStream
    let unix_stream = match UnixStream::connect(&path).await {
        Ok(s) => s,
        Err(e) => {
            error!("Failed to connect Unix socket for TLS at {}: {}", path, e);
            emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
            return;
        }
    };

    // 2. Build TlsConnector
    // #73：Unix TLS 这条路径以前**不写证书元数据**（peer_cert/chain 全缺，
    // `getPeerCertificate()` 只有空对象），现在与 TCP 路径共用 `record_client_tls_metadata`，
    // 顺带把 #75 的已验证链槽接上（补根行为与 TCP 一致）。
    let chain_sink: crate::verified_chain::VerifiedChainSink =
        std::sync::Arc::new(std::sync::Mutex::new(None));
    let config = if let Some(sc_id) = secure_context_id {
        if let Some(sc) = SECURE_CONTEXT_MAP.get(&sc_id) {
            let mut cfg: ClientConfig = (*sc.get_client_config(
                reject_unauthorized,
                if keylog_enabled { Some(id) } else { None },
                verification_error_arc.clone(), // 复用本 socket 的 error 槽（R-H10）
                Some(chain_sink.clone()),
            )).clone();
            cfg.resumption = rustls::client::Resumption::store(
                Arc::new(crate::tls::ProxyClientSessionStore::new(id, crate::runtime::CLIENT_SESSION_STORE.clone()))
            );
            Arc::new(cfg)
        } else {
            error!("Secure context {} not found for Unix client connection", sc_id);
            emit_event(id, NET_EVENT_ERROR, b"Secure context not found");
            return;
        }
    } else {
        // 与 TCP 路径对齐：用进程级默认根证书缓存 + **本 socket 的** error 槽（R-H10）。
        // 此前这里走 LazyVerifier::new()，它内部用的是**空** root store —— 默认
        // reject_unauthorized=true 时必然握手失败，且错误信息写进孤儿槽、读不出来。
        let verifier = crate::tls::LazyVerifier {
            reject_unauthorized,
            // 必须 clone：本函数的 Err 分支之后还要从这个槽里取走错误信息
            error: verification_error_arc.clone(),
            root_cert_store: crate::runtime::DEFAULT_ROOT_STORE.clone(),
            root_der_anchors: crate::runtime::DEFAULT_ROOT_CERTS.clone(),
            chain: Some(chain_sink.clone()),
        };
        let mut cfg = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        
        cfg.resumption = rustls::client::Resumption::store(
            Arc::new(crate::tls::ProxyClientSessionStore::new(id, crate::runtime::CLIENT_SESSION_STORE.clone()))
        );
        if keylog_enabled {
            cfg.key_log = Arc::new(crate::tls::NitroKeyLog { socket_id: Some(id) });
        }
        Arc::new(cfg)
    };

    let connector = TlsConnector::from(config);
    let domain = if server_name.is_empty() {
        "localhost".to_string()
    } else {
        server_name
    };

    let p_domain: ServerName<'static> = match domain.as_str().try_into() {
        Ok(dns_name) => {
            let name: rustls::pki_types::ServerName<'_> = dns_name;
            name.to_owned()
        }
        Err(_) => {
            emit_event(id, NET_EVENT_ERROR, b"Invalid server name");
            return;
        }
    };

    // 3. Handshake
    // 握手必须有上限（R-M9），与 TCP 路径一致
    let handshake = tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, connector.connect(p_domain, unix_stream)).await;
    match handshake {
        Ok(Ok(tls_stream)) => {
            debug!("Unix TLS Handshake successful");
            
            // Extract metadata before moving tls_stream
            let (_, conn) = tls_stream.get_ref();
            // #73：与 TCP 路径共用一份写入（证书/已验证链/cipher/alpn/ephemeral/复用真值），
            // 以前这条路径什么都不写 ⇒ `getPeerCertificate()` 在 Unix TLS 上是空对象。
            let verified_chain = chain_sink.lock().unwrap().clone();
            let resumed = record_client_tls_metadata(id, conn, verified_chain);
            debug!("Unix TLS metadata recorded for socket {}, resumed={}", id, resumed);
            
            // Wrap in SharedClientTlsStream for export_keying_material support
            let shared_stream = crate::stream::SharedClientTlsStream::<tokio::net::UnixStream>::new(tls_stream);

            // Store TLS metadata
            if let Some(ctx) = SOCKET_MAP.get_mut(&id) {
                // Store shared stream for export_keying_material
                *ctx.shared_tls_stream.lock().unwrap() = Some(crate::context::TlsStreamRef::ClientUnix(shared_stream.clone()));
            }

            // 与 TCP / unix 普通路径一致：先装任务再 emit CONNECT（R-M4）
            spawn_socket_tasks(id, NetStream::SharedTlsClientUnix(shared_stream));
            emit_event(id, NET_EVENT_CONNECT, &[]);
        }
        Ok(Err(e)) => {
            error!("Unix TLS Handshake failed: {}", e);
            // Check if it was a verification error we suppressed
            let suppressed_error = verification_error_arc.lock().unwrap().take();
            if let Some(err_str) = suppressed_error {
                emit_event(id, NET_EVENT_ERROR, err_str.as_bytes());
            } else {
                emit_event(id, NET_EVENT_ERROR, e.to_string().as_bytes());
            }
        }
        Err(_) => {
            error!(
                "Unix TLS handshake timed out after {:?} (socket {})",
                TLS_HANDSHAKE_TIMEOUT, id
            );
            emit_event(
                id,
                NET_EVENT_ERROR,
                format!("TLS handshake timed out after {:?}", TLS_HANDSHAKE_TIMEOUT).as_bytes(),
            );
        }
    }
}

#[cfg(test)]
mod proxy_tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn format_authority_brackets_ipv6() {
        assert_eq!(format_authority("example.com", 443), "example.com:443");
        assert_eq!(format_authority("::1", 443), "[::1]:443");
    }

    #[test]
    fn https_proxy_config_exposes_host_and_port() {
        let p = ProxyConfig::HttpsConnect {
            host: "proxy.local".into(),
            port: 443,
            authorization: Some("Basic x".into()),
            tls: ProxyTlsConfig {
                server_name: "proxy.local".into(),
                reject_unauthorized: true,
                secure_context_id: None,
            },
        };
        assert_eq!(p.host(), "proxy.local");
        assert_eq!(p.port(), 443);
    }

    /// 代理握手不能锁死在 `TcpStream` 上：https 代理那一条链路是
    /// TCP → TLS#1 → CONNECT，握手拿到的流是 `ClientTlsStream<TcpStream>`。
    ///
    /// 用 `tokio::io::duplex` 钉住「只要实现 AsyncRead + AsyncWrite 就能用」，
    /// 顺带钉住逐字节读 —— 多读一个字节就会吃掉隧道里紧随其后的内层 ClientHello。
    #[tokio::test]
    async fn http_connect_works_over_a_non_tcp_stream() {
        let (mut client, mut server) = tokio::io::duplex(4096);

        let srv = tokio::spawn(async move {
            let mut head = Vec::new();
            let mut b = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                let n = server.read(&mut b).await.unwrap();
                assert!(n > 0);
                head.push(b[0]);
            }
            let text = String::from_utf8_lossy(&head);
            assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            server
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            // 响应后面紧跟的字节属于隧道内部，http_connect 不得把它们读走
            server.write_all(b"\x16\x03\x01tunnel-bytes").await.unwrap();
            server.flush().await.unwrap();
        });

        http_connect(&mut client, "example.com:443", None)
            .await
            .unwrap();
        let mut rest = [0u8; 4];
        client.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest[..3], b"\x16\x03\x01", "http_connect 读过了 \\r\\n\\r\\n");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_connect_sends_connect_and_accepts_2xx() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                let n = socket.read(&mut byte).await.unwrap();
                assert!(n > 0);
                request.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&request);
            assert!(text.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
            assert!(text.contains("Proxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
            socket
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        http_connect(
            &mut client,
            "example.com:443",
            Some("Basic dXNlcjpwYXNz"),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn proxy_connect_rejects_non_2xx() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut byte = [0u8; 1];
            while !request.ends_with(b"\r\n\r\n") {
                let n = socket.read(&mut byte).await.unwrap();
                assert!(n > 0);
                request.push(byte[0]);
            }
            socket
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        let err = http_connect(&mut client, "example.com:443", None)
            .await
            .unwrap_err();
        assert!(err.contains("407"), "unexpected error: {err}");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks5_connect_no_auth() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [0x05, 0x01, 0x00]);
            socket.write_all(&[0x05, 0x00]).await.unwrap();

            let mut head = [0u8; 4];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(head, [0x05, 0x01, 0x00, 0x03]);
            let mut len = [0u8; 1];
            socket.read_exact(&mut len).await.unwrap();
            let mut domain = vec![0u8; len[0] as usize];
            socket.read_exact(&mut domain).await.unwrap();
            assert_eq!(&domain, b"example.com");
            let mut port = [0u8; 2];
            socket.read_exact(&mut port).await.unwrap();
            assert_eq!(u16::from_be_bytes(port), 443);

            socket
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks5_connect(&mut client, "example.com", 443, None, None)
            .await
            .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn socks4_connect_domain_with_userid() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = [0u8; 8];
            socket.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x04, 0x01, 0x01, 0xbb]);
            assert_eq!(&head[4..8], &[0, 0, 0, 1]);

            let mut user = [0u8; 5];
            socket.read_exact(&mut user).await.unwrap();
            assert_eq!(&user, b"user\0");

            let mut domain = [0u8; 12];
            socket.read_exact(&mut domain).await.unwrap();
            assert_eq!(&domain[..11], b"example.com");
            assert_eq!(domain[11], 0);

            socket
                .write_all(&[0x00, 0x5a, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            socket.flush().await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        socks4_connect(&mut client, "example.com", 443, Some("user"))
            .await
            .unwrap();
        server.await.unwrap();
    }
}

#[cfg(test)]
mod cipher_name_tests {
    use super::cipher_names;

    #[test]
    fn tls13_and_tls12_names_match_node() {
        assert_eq!(
            cipher_names("TLS13_AES_256_GCM_SHA384"),
            ("TLS_AES_256_GCM_SHA384".to_string(), "TLS_AES_256_GCM_SHA384".to_string())
        );
        assert_eq!(
            cipher_names("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
            (
                "ECDHE-RSA-AES128-GCM-SHA256".to_string(),
                "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()
            )
        );
        assert_eq!(
            cipher_names("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256"),
            (
                "ECDHE-ECDSA-CHACHA20-POLY1305".to_string(),
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256".to_string()
            )
        );
    }
}
