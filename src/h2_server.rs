//! HTTP/2 **服务端** session（M5-3 P3/P4）。
//!
//! 与客户端的 `h2_session.rs` 对称：一个 session = 一条已建立的连接（h2c 的 TCP，
//! 或 ALPN 协商出 h2 的 TLS 流），由 `server::handshake` 驱动。
//!
//! 所有权：accept 循环在**分流点**直接把整条流交进来（h2c 在 accept 后，TLS 在握手并
//! 读到 ALPN 之后），不经过 `spawn_socket_tasks_with_channels` —— 否则 h1 读者任务会
//! 抢读 h2 前言。JS 侧拿到的 `Http2ServerSession` 只是门面，`destroy()` 通过命令通道
//! 让任务自己收尾。
//!
//! 事件（session 通道，编号与客户端 session 同族但对象不同）：
//!   HEADERS(request) / DATA / TRAILERS(request) / END / ERROR / CLOSE / GOAWAY
//! 命令：respond / write / end / trailers / abort / graceful_shutdown / shutdown。

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::Arc;

use bytes::Bytes;
use dashmap::DashMap;
use http2::frame::Reason;
use http2::server::{self, SendResponse};
use http2::SendStream;
use http2::RecvStream;
use lazy_static::lazy_static;
use log::{debug, info};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use crate::runtime::{emit_event, NEXT_ID};
use crate::types::{
    NET_EVENT_H2_CLOSE, NET_EVENT_H2_DATA, NET_EVENT_H2_DRAIN, NET_EVENT_H2_END,
    NET_EVENT_H2_ERROR, NET_EVENT_H2_GOAWAY, NET_EVENT_H2_HEADERS, NET_EVENT_H2_PING,
    NET_EVENT_H2_TRAILERS,
};

pub enum ServerCommand {
    Respond {
        request_id: u32,
        headers_json: String,
        end_stream: bool,
    },
    Write {
        request_id: u32,
        data: Vec<u8>,
    },
    End {
        request_id: u32,
    },
    Trailers {
        request_id: u32,
        headers_json: String,
    },
    Abort {
        request_id: u32,
        /// RST_STREAM 的错误码（node 的 `stream.close(code)`；默认 0 = NO_ERROR）。
        code: u32,
    },
    GracefulShutdown,
    Shutdown,
    Ping {
        ping_id: u32,
    },
}

pub struct ServerMeta {
    pub alpn: Option<String>,
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub cipher_standard_name: Option<String>,
    pub peer_cert_json: Option<String>,
    pub local_address: String,
    pub remote_address: String,
    pub session_reused: bool,
    /// 客户端证书是否通过校验（node 的 `socket.authorized`）。只有 `requestCert: true`
    /// 的服务端才可能为 true；h2c 恒 false。
    pub authorized: bool,
}

struct ServerState {
    tx: mpsc::Sender<ServerCommand>,
    meta: ServerMeta,
    closed: AtomicBool,
    /// 命令队列满过 ⇒ 排空后发一条 DRAIN，让 JS 恢复被挡住的响应写入。
    blocked: AtomicBool,
}

lazy_static! {
    static ref H2_SERVER_MAP: DashMap<u32, Arc<ServerState>> = DashMap::new();
}

fn emit_error(id: u32, request_id: Option<u32>, code: &str, message: &str) {
    let payload = serde_json::json!({
        "requestId": request_id,
        "code": code,
        "message": message,
    });
    emit_event(id, NET_EVENT_H2_ERROR, payload.to_string().as_bytes());
}

fn emit_headers(id: u32, request_id: u32, headers: &[(String, String)], end_stream: bool) {
    let payload = serde_json::json!({
        "requestId": request_id,
        "headers": headers,
        "endStream": end_stream,
    });
    emit_event(id, NET_EVENT_H2_HEADERS, payload.to_string().as_bytes());
}

fn emit_u32(id: u32, event: std::os::raw::c_int, request_id: u32) {
    emit_event(id, event, &request_id.to_be_bytes());
}

fn header_pairs(parts: &http::request::Parts) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    out.push((":method".to_string(), parts.method.as_str().to_string()));
    if let Some(scheme) = parts.uri.scheme_str() {
        out.push((":scheme".to_string(), scheme.to_string()));
    }
    if let Some(authority) = parts.uri.authority() {
        out.push((":authority".to_string(), authority.as_str().to_string()));
    }
    if let Some(path) = parts.uri.path_and_query() {
        out.push((":path".to_string(), path.as_str().to_string()));
    }
    for (name, value) in parts.headers.iter() {
        if let Ok(text) = value.to_str() {
            out.push((name.as_str().to_string(), text.to_string()));
        }
    }
    out
}

fn is_forbidden_response_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) || name.starts_with(':')
}

fn build_response(
    pairs: &[(String, String)],
) -> Result<http::Response<()>, String> {
    let mut builder = http::Response::builder();
    for (name, value) in pairs {
        let lower = name.to_ascii_lowercase();
        if lower == ":status" {
            let status: u16 = value.parse().map_err(|_| format!("invalid :status {value}"))?;
            builder = builder.status(status);
            continue;
        }
        if is_forbidden_response_header(&lower) {
            continue;
        }
        let header_name = http::header::HeaderName::from_bytes(lower.as_bytes())
            .map_err(|e| format!("invalid header name {lower}: {e}"))?;
        let header_value = http::header::HeaderValue::from_str(value)
            .map_err(|e| format!("invalid header value for {lower}: {e}"))?;
        builder = builder.header(header_name, header_value);
    }
    builder.body(()).map_err(|e| format!("failed to build response: {e}"))
}

fn parse_pairs(json: &str) -> Result<Vec<(String, String)>, String> {
    let pairs: Vec<(String, String)> =
        serde_json::from_str(json).map_err(|e| format!("invalid headers json: {e}"))?;
    Ok(pairs)
}

fn trailers_map(pairs: &[(String, String)]) -> http::HeaderMap {
    let mut map = http::HeaderMap::new();
    for (name, value) in pairs {
        let lower = name.to_ascii_lowercase();
        if is_forbidden_response_header(&lower) {
            continue;
        }
        let Ok(header_name) = http::header::HeaderName::from_bytes(lower.as_bytes()) else { continue };
        if let Ok(header_value) = http::header::HeaderValue::from_str(value) {
            map.append(header_name, header_value);
        }
    }
    map
}

/// 一条请求的响应侧状态：`respond` 在 `respond()` 之后换成 `stream`（后续写入走它）。
struct ResponseEntry {
    respond: Option<SendResponse<Bytes>>,
    stream: Option<SendStream<Bytes>>,
}

fn handle_command(
    id: u32,
    responses: &mut HashMap<u32, ResponseEntry>,
    command: ServerCommand,
) {
    match command {
        ServerCommand::Respond { request_id, headers_json, end_stream } => {
            let Some(entry) = responses.get_mut(&request_id) else {
                emit_error(id, Some(request_id), "ERR_HTTP2_INVALID_STREAM", "unknown request");
                return;
            };
            let Some(respond) = entry.respond.as_mut() else {
                emit_error(id, Some(request_id), "ERR_HTTP2_HEADERS_SENT", "response already sent");
                return;
            };
            let pairs = match parse_pairs(&headers_json) {
                Ok(pairs) => pairs,
                Err(message) => {
                    emit_error(id, Some(request_id), "ERR_INVALID_ARG_VALUE", &message);
                    return;
                }
            };
            match build_response(&pairs) {
                Ok(response) => match respond.send_response(response, end_stream) {
                    Ok(stream) => {
                        entry.respond = None;
                        entry.stream = Some(stream);
                    }
                    Err(e) => {
                        emit_error(id, Some(request_id), "ERR_HTTP2_SEND_RESPONSE", &e.to_string());
                    }
                },
                Err(message) => {
                    emit_error(id, Some(request_id), "ERR_INVALID_ARG_VALUE", &message);
                }
            }
        }
        ServerCommand::Write { request_id, data } => {
            match responses.get_mut(&request_id).and_then(|entry| entry.stream.as_mut()) {
                Some(stream) => {
                    if let Err(e) = stream.send_data(Bytes::from(data), false) {
                        emit_error(id, Some(request_id), "ERR_HTTP2_SEND_DATA", &e.to_string());
                    }
                }
                None => {
                    emit_error(id, Some(request_id), "ERR_HTTP2_INVALID_STREAM", "response headers not sent");
                }
            }
        }
        ServerCommand::End { request_id } => {
            match responses.get_mut(&request_id).and_then(|entry| entry.stream.as_mut()) {
                Some(stream) => {
                    if let Err(e) = stream.send_data(Bytes::new(), true) {
                        emit_error(id, Some(request_id), "ERR_HTTP2_SEND_DATA", &e.to_string());
                    }
                }
                None => emit_error(id, Some(request_id), "ERR_HTTP2_INVALID_STREAM", "response headers not sent"),
            }
        }
        ServerCommand::Trailers { request_id, headers_json } => {
            let Some(stream) = responses.get_mut(&request_id).and_then(|entry| entry.stream.as_mut()) else {
                emit_error(id, Some(request_id), "ERR_HTTP2_INVALID_STREAM", "response headers not sent");
                return;
            };
            match parse_pairs(&headers_json) {
                Ok(pairs) => {
                    if let Err(e) = stream.send_trailers(trailers_map(&pairs)) {
                        emit_error(id, Some(request_id), "ERR_HTTP2_SEND_TRAILERS", &e.to_string());
                    }
                }
                Err(message) => {
                    emit_error(id, Some(request_id), "ERR_INVALID_ARG_VALUE", &message);
                }
            }
        }
        ServerCommand::Abort { request_id, code } => {
            // 码由调用方给（`http2 0.5.20` 的流关闭直接进这里）：以前写死 CANCEL(8)，
            // `close(NGHTTP2_REFUSED_STREAM)` 到对端永远是 CANCEL，客户端的重试判据拿不到 7。
            let reason = Reason::from(code);
            match responses.get_mut(&request_id) {
                Some(entry) => match entry.stream.as_mut() {
                    Some(stream) => stream.send_reset(reason),
                    // 还没 respond：`SendResponse` 自己的 reset 才会写出带码的 RST_STREAM。
                    None => {
                        if let Some(mut respond) = entry.respond.take() {
                            respond.send_reset(reason);
                        }
                    }
                },
                None => {}
            }
        }
        ServerCommand::GracefulShutdown | ServerCommand::Shutdown => {}
        ServerCommand::Ping { .. } => {}
    }
}

fn spawn_body_reader(id: u32, request_id: u32, mut recv: RecvStream) {
    crate::runtime::get_runtime().spawn(async move {
        loop {
            match recv.data().await {
                Some(Ok(chunk)) => {
                    let len = chunk.len();
                    let mut payload = request_id.to_be_bytes().to_vec();
                    payload.extend_from_slice(&chunk);
                    emit_event(id, NET_EVENT_H2_DATA, &payload);
                    // 读完就得把窗口还回去：不还的话对端只能发到初始窗口（64 KiB）就停住，
                    // 表现出来就是「小 body 正常、大 body 卡死」（实测 8 MiB 上传 60s 不动）。
                    // 客户端那份（h2_session.rs 的 body reader）一直有这句，服务端漏了。
                    if let Err(e) = recv.flow_control().release_capacity(len) {
                        debug!(
                            "h2 server {} stream {}: release_capacity({}) failed: {}",
                            id, request_id, len, e
                        );
                    }
                }
                Some(Err(e)) => {
                    emit_error(id, Some(request_id), "ERR_HTTP2_RECV", &e.to_string());
                    return;
                }
                None => break,
            }
        }
        match recv.trailers().await {
            Ok(Some(trailers)) => {
                let pairs: Vec<(String, String)> = trailers
                    .iter()
                    .filter_map(|(name, value)| {
                        value
                            .to_str()
                            .ok()
                            .map(|text| (name.as_str().to_string(), text.to_string()))
                    })
                    .collect();
                let payload = serde_json::json!({ "requestId": request_id, "headers": pairs });
                emit_event(id, NET_EVENT_H2_TRAILERS, payload.to_string().as_bytes());
            }
            Ok(None) => {}
            Err(e) => emit_error(id, Some(request_id), "ERR_HTTP2_RECV", &e.to_string()),
        }
        emit_u32(id, NET_EVENT_H2_END, request_id);
    });
}


fn handle_accepted(
    id: u32,
    responses: &mut HashMap<u32, ResponseEntry>,
    next_request: &mut u32,
    accepted: Option<Result<(http::Request<RecvStream>, SendResponse<Bytes>), http2::Error>>,
) -> bool {
    match accepted {
        None => false,
        Some(Err(e)) => {
            emit_error(id, None, "ERR_HTTP2_CONNECTION", &e.to_string());
            false
        }
        Some(Ok((request, respond))) => {
            let request_id = *next_request;
            *next_request += 1;
            let (parts, recv) = request.into_parts();
            let end_stream = recv.is_end_stream();
            let headers = header_pairs(&parts);
            debug!("h2 server session {} request {} {:?}", id, request_id, parts.uri);
            emit_headers(id, request_id, &headers, end_stream);
            responses.insert(
                request_id,
                ResponseEntry {
                    respond: Some(respond),
                    stream: None,
                },
            );
            if !end_stream {
                spawn_body_reader(id, request_id, recv);
            }
            true
        }
    }
}

/// 启动一个服务端 session：`io` 是 accept 出来的整条流（h2c 的 TCP 或已握手的 TLS）。
/// 返回 session id（accept 循环把它发给 JS）。
pub fn start_session<T>(
    io: T,
    meta: ServerMeta,
    counter: Option<Arc<AtomicU32>>,
) -> u32
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    let (tx, mut rx) = mpsc::channel::<ServerCommand>(64);
    let state = Arc::new(ServerState {
        tx,
        meta,
        closed: AtomicBool::new(false),
        blocked: AtomicBool::new(false),
    });
    H2_SERVER_MAP.insert(id, state.clone());
    if let Some(counter) = &counter {
        counter.fetch_add(1, Ordering::SeqCst);
    }

    crate::runtime::get_runtime().spawn(async move {
        let mut connection = match server::handshake(io).await {
            Ok(connection) => connection,
            Err(e) => {
                emit_error(id, None, "ERR_HTTP2_HANDSHAKE", &format!("h2 server handshake failed: {e}"));
                finish_session(id, counter.as_ref());
                return;
            }
        };
        info!("h2 server session {} ready", id);

        let mut responses: HashMap<u32, ResponseEntry> = HashMap::new();
        let mut next_request: u32 = 1;

        'session: loop {
            tokio::select! {
                accepted = connection.accept() => {
                    if !handle_accepted(id, &mut responses, &mut next_request, accepted) {
                        break 'session;
                    }
                }
                command = rx.recv() => {
                    match command {
                        None => break 'session,
                        Some(ServerCommand::Shutdown) => break 'session,
                        Some(ServerCommand::GracefulShutdown) => {
                            debug!("h2 server session {} graceful shutdown", id);
                            connection.graceful_shutdown();
                            emit_event(id, NET_EVENT_H2_GOAWAY, "{\"code\":\"NO_ERROR\",\"message\":\"graceful shutdown\"}".as_bytes());
                        }
                        Some(ServerCommand::Ping { ping_id }) => {
                            let Some(mut pong) = connection.ping_pong() else {
                                emit_error(id, None, "ERR_HTTP2_PING", "too many outstanding pings");
                                continue;
                            };
                            let started = std::time::Instant::now();
                            // pong 只有连接被轮询才会到；await 期间继续 accept（命令排队等 RTT）。
                            let mut pong_future = Box::pin(pong.ping(http2::Ping::opaque()));
                            loop {
                                tokio::select! {
                                    result = &mut pong_future => {
                                        match result {
                                            Ok(_) => {
                                                let payload = serde_json::json!({
                                                    "id": ping_id,
                                                    "rttMs": started.elapsed().as_millis() as u64,
                                                });
                                                emit_event(id, NET_EVENT_H2_PING, payload.to_string().as_bytes());
                                            }
                                            Err(e) => emit_error(id, None, "ERR_HTTP2_PING", &e.to_string()),
                                        }
                                        break;
                                    }
                                    accepted = connection.accept() => {
                                        if !handle_accepted(id, &mut responses, &mut next_request, accepted) {
                                            break 'session;
                                        }
                                    }
                                }
                            }
                        }
                        Some(command) => {
                            handle_command(id, &mut responses, command);
                            if state.blocked.swap(false, Ordering::SeqCst) {
                                emit_event(id, NET_EVENT_H2_DRAIN, &[]);
                            }
                        }
                    }
                }
            }
        }

        debug!("h2 server session {} finished", id);
        emit_event(id, NET_EVENT_H2_CLOSE, &[]);
        finish_session(id, counter.as_ref());
    });

    id
}

fn finish_session(id: u32, counter: Option<&Arc<AtomicU32>>) {
    H2_SERVER_MAP.remove(&id);
    if let Some(counter) = counter {
        counter.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn send_command(id: u32, command: ServerCommand) -> bool {
    let Some(state) = H2_SERVER_MAP.get(&id).map(|entry| entry.clone()) else {
        return false;
    };
    match state.tx.try_send(command) {
        Ok(()) => true,
        Err(_) => {
            state.blocked.store(true, Ordering::SeqCst);
            false
        }
    }
}

pub fn destroy_session(id: u32) {
    let Some(state) = H2_SERVER_MAP.get(&id).map(|entry| entry.clone()) else {
        return;
    };
    if state.closed.swap(true, Ordering::SeqCst) {
        return;
    }
    let _ = state.tx.try_send(ServerCommand::Shutdown);
}

pub fn session_meta(id: u32) -> Option<ServerMeta> {
    H2_SERVER_MAP.get(&id).map(|state| ServerMeta {
        alpn: state.meta.alpn.clone(),
        protocol: state.meta.protocol.clone(),
        cipher: state.meta.cipher.clone(),
        cipher_standard_name: state.meta.cipher_standard_name.clone(),
        peer_cert_json: state.meta.peer_cert_json.clone(),
        local_address: state.meta.local_address.clone(),
        remote_address: state.meta.remote_address.clone(),
        session_reused: state.meta.session_reused,
        authorized: state.meta.authorized,
    })
}
