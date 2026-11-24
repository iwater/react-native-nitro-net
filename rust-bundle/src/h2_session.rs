//! HTTP/2 session（仅 `impersonate` feature）。
//!
//! 负责连接、ALPN、元数据、请求多路复用与事件。首帧映射见
//! docs/m2_implementation_plan.md §2.2。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use dashmap::DashMap;
use http2::client;
use http2::frame::{
    PseudoId, PseudoOrder, Reason, SettingId, SettingsOrder, StreamDependency, StreamId,
};
use http2::SendStream;
use lazy_static::lazy_static;
use log::{debug, error, info};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{mpsc, Notify};

use crate::impersonate::{Http2Profile, TlsOptions, TlsProfile};
use crate::runtime::{emit_event, NEXT_ID};
use crate::socket::{establish_profile_tls, ProfileConnectError, ProfileTlsStream, ProxyConfig};
use crate::types::{
    NET_EVENT_H2_CLOSE, NET_EVENT_H2_DATA, NET_EVENT_H2_DRAIN, NET_EVENT_H2_END,
    NET_EVENT_H2_ERROR, NET_EVENT_H2_HEADERS, NET_EVENT_H2_PING, NET_EVENT_H2_READY,
    NET_EVENT_H2_TRAILERS,
};

#[derive(Debug, Clone, Default)]
pub struct H2Metadata {
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub peer_cert: Option<Vec<u8>>,
    /// 对端下发的链（leaf 在前）。node 的 detailed 链用**已验证链**（含信任库补齐），
    /// 这里只有对端给的那截 —— 服务端下发完整链时一致，否则少一级（#64）。
    pub peer_cert_chain: Option<Vec<Vec<u8>>>,
    pub local_address: String,
    pub remote_address: String,
    pub session_reused: bool,
    pub authorization_error: Option<String>,
    /// node `getCipher().standardName`（IANA 名）
    pub cipher_standard_name: Option<String>,
    /// node `getEphemeralKeyInfo()` 形状的 JSON（T3）
    pub ephemeral_key_info: Option<String>,
    /// node 客户端 `getSharedSigalgs()` 为 []；这里存 JSON 数组串
    pub shared_sigalgs: Option<String>,
}

pub enum SessionCommand {
    Request { request_id: u32, json: String },
    /// 仅用于「请求还没被命令循环处理」时的首包；其余写入直接走 `try_write`。
    Write { request_id: u32, data: Vec<u8> },
    End { request_id: u32 },
    Trailers { request_id: u32, json: String },
    Abort { request_id: u32 },
    Shutdown,
}

#[derive(Debug)]
enum BodyCommand {
    Data(Vec<u8>),
    End,
    Trailers(Vec<(String, String)>),
    Abort,
}

/// 可重复读取的取消信号：先 abort 后注册等待也不会丢（Notify 的 notify_waiters 会）。
struct AbortSignal {
    aborted: AtomicBool,
    notify: Notify,
}

impl AbortSignal {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            aborted: AtomicBool::new(false),
            notify: Notify::new(),
        })
    }

    fn abort(&self) {
        self.aborted.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    async fn cancelled(&self) {
        if self.aborted.load(Ordering::SeqCst) {
            return;
        }
        self.notify.notified().await;
    }
}

struct RequestHandle {
    body_tx: Option<mpsc::Sender<BodyCommand>>,
    abort: Arc<AbortSignal>,
    /// `try_write` 因通道满返回 false 时置位；body task 消费一条后发 DRAIN。
    blocked: Arc<AtomicBool>,
}

struct SessionState {
    metadata: Mutex<H2Metadata>,
    tx: mpsc::Sender<SessionCommand>,
    rx: Mutex<Option<mpsc::Receiver<SessionCommand>>>,
    close_emitted: AtomicBool,
    send: Mutex<Option<client::SendRequest<Bytes>>>,
    requests: DashMap<u32, RequestHandle>,
    /// TLS 流的共享句柄：`exportKeyingMaterial` 在握手后才能取（T3）
    tls_stream: Mutex<Option<crate::stream::SharedProfileTls>>,
}

lazy_static! {
    static ref H2_SESSION_MAP: DashMap<u32, Arc<SessionState>> = DashMap::new();

    /// M5-2：ALPN 只答 h1 时保留下来的 TLS 流（尚未交给 H2 引擎）及其握手元数据。
    /// 取出即移除 —— 一条流只能被领走一次，避免 H1/H2 两处同时读同一条连接。
    static ref ALPN_H1_STREAMS: DashMap<u32, TakenH1Stream> = DashMap::new();

    /// P5：ping 命令的落点。crate 的 `ping_pong` 只有连接 future 能调，而它跑在
    /// 独立任务里 —— 命令循环拿不到 `&mut Connection`，所以单独一条通道送到那个任务。
    static ref H2_PING_TX: DashMap<u32, mpsc::Sender<u32>> = DashMap::new();
}

pub fn session_available() -> bool {
    true
}

/// 分配一个 session id，并建立命令通道。FFI 与测试共用。
pub fn create_session() -> u32 {
    let id = NEXT_ID.fetch_add(1, Ordering::SeqCst);
    register_session(id);
    id
}

pub fn register_session(id: u32) {
    let (tx, rx) = mpsc::channel(32);
    H2_SESSION_MAP.insert(
        id,
        Arc::new(SessionState {
            metadata: Mutex::new(H2Metadata::default()),
            tx,
            rx: Mutex::new(Some(rx)),
            close_emitted: AtomicBool::new(false),
            send: Mutex::new(None),
            requests: DashMap::new(),
            tls_stream: Mutex::new(None),
        }),
    );
}

pub fn destroy_session(id: u32) {
    if let Some((_, state)) = H2_SESSION_MAP.remove(&id) {
        let _ = state.tx.try_send(SessionCommand::Shutdown);
    }
}

/// T3：H2 session 的 `exportKeyingMaterial`（必须在握手完成后）。
pub fn export_keying_material(
    id: u32,
    out: &mut [u8],
    label: &str,
    context: Option<&[u8]>,
) -> Result<(), String> {
    let Some(state) = H2_SESSION_MAP.get(&id).map(|entry| entry.clone()) else {
        return Err("session not found".to_string());
    };
    let guard = state.tls_stream.lock().unwrap();
    let Some(stream) = guard.as_ref() else {
        return Err("TLS stream is not available yet".to_string());
    };
    stream.export_keying_material(out, label, context)
}

/// M5-2：只读——是否留下了一条可交还的流（问一次不会领走）。
/// P5：发一个 PING；`ping_id` 由 JS 分配，回执走 `NET_EVENT_H2_PING`。
pub fn send_ping(id: u32, ping_id: u32) -> bool {
    let Some(tx) = H2_PING_TX.get(&id).map(|entry| entry.clone()) else {
        return false;
    };
    tx.try_send(ping_id).is_ok()
}

pub fn has_alpn_h1_stream(id: u32) -> bool {
    ALPN_H1_STREAMS.contains_key(&id)
}

/// M5-2：ALPN 只答 h1 时留下的已握手流，连同握手元数据与两端地址。
///
/// 元数据必须在 session 线程里就抓下来：JS 的 `takeStream()` 之后原生 session 已被
/// `close_once` 摘掉，届时没有 `verification` 快照可用，链/authError 就再也补不回来。
pub struct TakenH1Stream {
    pub stream: crate::stream::SharedProfileTls,
    pub metadata: crate::socket::BtlsMetadata,
    /// new-session 回调的落点：领走时**原样**交给 socket ctx，迟到的票据才写得进去。
    pub session_sink: crate::impersonate::SessionSink,
    pub local_address: String,
    pub remote_address: String,
}

/// M5-2：领走「ALPN 只答 h1」那条已握手的 TLS 流。没有就返回 None。
pub fn take_alpn_h1_stream(id: u32) -> Option<crate::stream::SharedProfileTls> {
    ALPN_H1_STREAMS.remove(&id).map(|(_, taken)| taken.stream)
}

/// M5-2：带元数据的领取（FFI 建 socket ctx 用）；同样是一次的。
pub(crate) fn take_alpn_h1_stream_with_metadata(id: u32) -> Option<TakenH1Stream> {
    ALPN_H1_STREAMS.remove(&id).map(|(_, taken)| taken)
}

/// spike 用：读一个字节，证明这条流取回后仍然可用（由 crate 的 runtime 驱动）。
pub fn alpn_h1_read_one(id: u32) -> Option<Vec<u8>> {
    let mut stream = take_alpn_h1_stream(id)?;
    let rt = crate::runtime::get_runtime();
    rt.block_on(async move {
        use tokio::io::AsyncReadExt;
        let mut buf = [0u8; 1];
        match tokio::time::timeout(std::time::Duration::from_secs(2), stream.read(&mut buf)).await {
            Ok(Ok(1)) => Some(vec![buf[0]]),
            _ => None,
        }
    })
}

pub fn session_metadata(id: u32) -> Option<H2Metadata> {
    H2_SESSION_MAP
        .get(&id)
        .map(|state| state.metadata.lock().unwrap().clone())
}

/// 把 body 字节直接投递到请求的有界通道。返回 false 表示暂时不可写（等 DRAIN）。
pub fn try_write(id: u32, request_id: u32, data: Vec<u8>) -> bool {
    let Some(state) = H2_SESSION_MAP.get(&id).map(|entry| entry.clone()) else {
        return false;
    };
    if let Some(handle) = state.requests.get(&request_id) {
        let Some(tx) = handle.body_tx.as_ref() else {
            return false;
        };
        return match tx.try_send(BodyCommand::Data(data)) {
            Ok(()) => true,
            Err(mpsc::error::TrySendError::Full(_)) => {
                handle.blocked.store(true, Ordering::SeqCst);
                false
            }
            Err(mpsc::error::TrySendError::Closed(_)) => false,
        };
    }
    // 请求命令还在队列里（JS 在 request() 之后同步 write）：走同一条有序命令通道，
    // 命令循环会先处理 Request、再处理 Write。
    dispatch(id, SessionCommand::Write { request_id, data })
}

pub fn dispatch(id: u32, command: SessionCommand) -> bool {
    let Some(state) = H2_SESSION_MAP.get(&id).map(|entry| entry.clone()) else {
        return false;
    };
    match state.tx.try_send(command) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            emit_error(
                id,
                None,
                "ERR_HTTP2_BUSY",
                "http2 session command queue is full",
            );
            false
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ErrorEvent<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    request_id: Option<u32>,
    code: &'a str,
    message: String,
}

fn emit_error(id: u32, request_id: Option<u32>, code: &str, message: impl Into<String>) {
    let event = ErrorEvent {
        request_id,
        code,
        message: message.into(),
    };
    match serde_json::to_vec(&event) {
        Ok(bytes) => emit_event(id, NET_EVENT_H2_ERROR, &bytes),
        Err(e) => error!("h2 session {}: failed to encode error event: {}", id, e),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeadersEvent {
    request_id: u32,
    status: u16,
    headers: Vec<(String, String)>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TrailersEvent {
    request_id: u32,
    headers: Vec<(String, String)>,
}

fn header_pairs(headers: &http::HeaderMap) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_string(),
                String::from_utf8_lossy(value.as_bytes()).to_string(),
            )
        })
        .collect()
}

fn emit_request_data(id: u32, request_id: u32, data: &[u8]) {
    let mut payload = Vec::with_capacity(4 + data.len());
    payload.extend_from_slice(&request_id.to_be_bytes());
    payload.extend_from_slice(data);
    emit_event(id, NET_EVENT_H2_DATA, &payload);
}

fn stream_error_code(error: &http2::Error) -> &'static str {
    match error.reason() {
        Some(Reason::REFUSED_STREAM) => "ERR_HTTP2_REFUSED_STREAM",
        Some(Reason::CANCEL) => "ERR_HTTP2_STREAM_CANCELED",
        _ => "ERR_HTTP2_STREAM_ERROR",
    }
}

fn emit_goaway(id: u32, reason: Option<&str>, message: &str) {
    let payload = serde_json::json!({
        "code": "ERR_HTTP2_GOAWAY",
        "reason": reason,
        "message": message,
    });
    emit_event(
        id,
        crate::types::NET_EVENT_H2_GOAWAY,
        payload.to_string().as_bytes(),
    );
}

fn emit_request_drain(id: u32, request_id: u32) {
    emit_event(id, NET_EVENT_H2_DRAIN, &request_id.to_be_bytes());
}

fn emit_request_end(id: u32, request_id: u32) {
    emit_event(id, NET_EVENT_H2_END, &request_id.to_be_bytes());
}

fn close_once(id: u32, state: &SessionState) {
    if !state.close_emitted.swap(true, Ordering::SeqCst) {
        emit_event(id, NET_EVENT_H2_CLOSE, &[]);
    }
}

/// 把 profile 的 H2 配置映射到引擎 builder。单独暴露给首帧金标准测试。
pub fn apply_http2_profile(
    builder: &mut client::Builder,
    http2: &Http2Profile,
) -> Result<(), String> {
    let value_of = |id: u16| {
        http2
            .settings
            .iter()
            .find(|setting| setting.id == id)
            .map(|setting| setting.value)
            .unwrap_or(0)
    };

    let mut order = SettingsOrder::builder();
    for id in &http2.settings_order {
        let setting_id = match *id {
            1 => {
                builder.header_table_size(value_of(1));
                SettingId::HeaderTableSize
            }
            2 => {
                builder.enable_push(value_of(2) != 0);
                SettingId::EnablePush
            }
            3 => {
                builder.max_concurrent_streams(value_of(3));
                SettingId::MaxConcurrentStreams
            }
            4 => {
                builder.initial_window_size(value_of(4));
                SettingId::InitialWindowSize
            }
            5 => {
                builder.max_frame_size(value_of(5));
                SettingId::MaxFrameSize
            }
            6 => {
                builder.max_header_list_size(value_of(6));
                SettingId::MaxHeaderListSize
            }
            8 => {
                builder.enable_connect_protocol(value_of(8) != 0);
                SettingId::EnableConnectProtocol
            }
            9 => {
                builder.no_rfc7540_priorities(value_of(9) != 0);
                SettingId::NoRfc7540Priorities
            }
            other => return Err(format!("unsupported http2 setting id: {other}")),
        };
        order = order.push(setting_id);
    }
    builder.settings_order(order.build());

    let mut pseudo = PseudoOrder::builder();
    for name in &http2.pseudo_header_order {
        pseudo = pseudo.push(match name.as_str() {
            ":method" => PseudoId::Method,
            ":authority" => PseudoId::Authority,
            ":scheme" => PseudoId::Scheme,
            ":path" => PseudoId::Path,
            other => return Err(format!("unsupported pseudo header: {other}")),
        });
    }
    builder.headers_pseudo_order(pseudo.build());

    // profile 存的是 WINDOW_UPDATE 的**增量**；引擎参数是目标窗口
    let target_window = http2
        .window_update
        .checked_add(65_535)
        .ok_or_else(|| "http2.windowUpdate is too large".to_string())?;
    builder.initial_connection_window_size(target_window);

    // 抓包：HEADERS flags=0x25，priority 段 80000000ff（exclusive, dep=0, weight=256）
    builder.headers_stream_dependency(StreamDependency::new(StreamId::zero(), 255, true));
    Ok(())
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RequestJson {
    method: String,
    scheme: String,
    authority: String,
    path: String,
    #[serde(default)]
    headers: Vec<(String, String)>,
    #[serde(default)]
    end_stream: bool,
}

fn is_forbidden_header(name: &str) -> bool {
    matches!(
        name,
        "connection" | "host" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
    ) || name.starts_with(':')
}

/// `te` 在 HTTP/2 里只允许 `trailers`（RFC 9113 §8.2.2）；其它值静默丢弃。
/// 以前把 `te` 整个禁掉，gRPC 风格的客户端（门面直接传 `te: trailers`）会少一个必需头。
fn is_dropped_te(name: &str, value: &str) -> bool {
    name == "te" && !value.eq_ignore_ascii_case("trailers")
}

fn build_request(json: &RequestJson) -> Result<http::Request<()>, String> {
    let method = http::Method::from_bytes(json.method.as_bytes())
        .map_err(|e| format!("invalid method: {e}"))?;
    let uri = http::Uri::builder()
        .scheme(json.scheme.as_str())
        .authority(json.authority.as_str())
        .path_and_query(json.path.as_str())
        .build()
        .map_err(|e| format!("invalid uri: {e}"))?;

    let mut builder = http::Request::builder().method(method).uri(uri);
    let headers = builder
        .headers_mut()
        .ok_or_else(|| "failed to build request headers".to_string())?;
    for (name, value) in &json.headers {
        let name = name.to_ascii_lowercase();
        if is_forbidden_header(&name) || is_dropped_te(&name, value) {
            continue;
        }
        let header_name = http::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| format!("invalid header name {name}: {e}"))?;
        let header_value = http::header::HeaderValue::from_str(value)
            .map_err(|e| format!("invalid header value for {name}: {e}"))?;
        headers.append(header_name, header_value);
    }
    builder
        .body(())
        .map_err(|e| format!("failed to build request: {e}"))
}

fn handle_request(state: &Arc<SessionState>, session_id: u32, request_id: u32, text: &str) {
    let json: RequestJson = match serde_json::from_str(text) {
        Ok(json) => json,
        Err(e) => {
            emit_error(
                session_id,
                Some(request_id),
                "ERR_INVALID_ARG_VALUE",
                format!("invalid http2 request json: {e}"),
            );
            return;
        }
    };
    let request = match build_request(&json) {
        Ok(request) => request,
        Err(message) => {
            emit_error(
                session_id,
                Some(request_id),
                "ERR_INVALID_ARG_VALUE",
                message,
            );
            return;
        }
    };

    let Some(mut send) = state.send.lock().unwrap().as_ref().cloned() else {
        emit_error(
            session_id,
            Some(request_id),
            "ERR_HTTP2_SESSION_CLOSED",
            "session is not ready",
        );
        return;
    };

    let end_stream = json.end_stream;
    let (response_future, send_stream) = match send.send_request(request, end_stream) {
        Ok(pair) => pair,
        Err(e) => {
            emit_error(
                session_id,
                Some(request_id),
                "ERR_HTTP2_SEND_REQUEST",
                format!("failed to open stream: {e}"),
            );
            return;
        }
    };

    let abort = AbortSignal::new();
    let blocked = Arc::new(AtomicBool::new(false));
    let (body_tx, body_rx) = if end_stream {
        (None, None)
    } else {
        // 有界通道：满了就让 JS 侧 `write()` 返回 false，等 DRAIN 再继续。
        let (tx, rx) = mpsc::channel(8);
        (Some(tx), Some(rx))
    };
    state.requests.insert(
        request_id,
        RequestHandle {
            body_tx,
            abort: abort.clone(),
            blocked: blocked.clone(),
        },
    );

    let response_state = state.clone();
    tokio::spawn(drive_response(
        session_id,
        response_state,
        request_id,
        response_future,
        abort.clone(),
    ));

    match body_rx {
        Some(rx) => {
            tokio::spawn(drive_body(
                session_id,
                request_id,
                send_stream,
                rx,
                abort,
                blocked,
            ));
        }
        None => drop(send_stream),
    }
}

async fn drive_body(
    session_id: u32,
    request_id: u32,
    mut stream: SendStream<Bytes>,
    mut rx: mpsc::Receiver<BodyCommand>,
    abort: Arc<AbortSignal>,
    blocked: Arc<AtomicBool>,
) {
    let mut pending: Option<Bytes> = None;
    loop {
        if let Some(data) = pending.take() {
            stream.reserve_capacity(data.len());
            let capacity = std::future::poll_fn(|cx| stream.poll_capacity(cx)).await;
            match capacity {
                Some(Ok(available)) => {
                    let take = available.min(data.len());
                    if take == 0 {
                        pending = Some(data);
                        continue;
                    }
                    if let Err(e) = stream.send_data(data.slice(..take), false) {
                        emit_error(
                            session_id,
                            Some(request_id),
                            "ERR_HTTP2_SEND_REQUEST",
                            format!("failed to send body: {e}"),
                        );
                        stream.send_reset(Reason::CANCEL);
                        return;
                    }
                    if take < data.len() {
                        pending = Some(data.slice(take..));
                    }
                }
                Some(Err(e)) => {
                    emit_error(
                        session_id,
                        Some(request_id),
                        "ERR_HTTP2_STREAM_ERROR",
                        format!("stream closed while sending: {e}"),
                    );
                    stream.send_reset(Reason::CANCEL);
                    return;
                }
                None => return,
            }
            continue;
        }

        let command = rx.recv().await;
        if blocked.swap(false, Ordering::SeqCst) {
            emit_request_drain(session_id, request_id);
        }
        match command {
            Some(BodyCommand::Data(data)) => {
                if !data.is_empty() {
                    pending = Some(Bytes::from(data));
                }
            }
            Some(BodyCommand::End) => {
                if let Err(e) = stream.send_data(Bytes::new(), true) {
                    emit_error(
                        session_id,
                        Some(request_id),
                        "ERR_HTTP2_SEND_REQUEST",
                        format!("failed to end stream: {e}"),
                    );
                }
                return;
            }
            Some(BodyCommand::Trailers(headers)) => {
                let mut trailers = http::HeaderMap::new();
                for (name, value) in headers {
                    let lower = name.to_ascii_lowercase();
                    let Ok(name) = http::header::HeaderName::from_bytes(lower.as_bytes()) else {
                        emit_error(
                            session_id,
                            Some(request_id),
                            "ERR_INVALID_ARG_VALUE",
                            format!("invalid trailer name: {lower}"),
                        );
                        return;
                    };
                    let Ok(value) = http::header::HeaderValue::from_str(&value) else {
                        emit_error(
                            session_id,
                            Some(request_id),
                            "ERR_INVALID_ARG_VALUE",
                            format!("invalid trailer value for {lower}"),
                        );
                        return;
                    };
                    trailers.append(name, value);
                }
                if let Err(e) = stream.send_trailers(trailers) {
                    emit_error(
                        session_id,
                        Some(request_id),
                        "ERR_HTTP2_SEND_REQUEST",
                        format!("failed to send trailers: {e}"),
                    );
                }
                return;
            }
            Some(BodyCommand::Abort) | None => {
                stream.send_reset(Reason::CANCEL);
                abort.abort();
                return;
            }
        }
    }
}

async fn drive_response(
    session_id: u32,
    state: Arc<SessionState>,
    request_id: u32,
    response_future: client::ResponseFuture,
    abort: Arc<AbortSignal>,
) {
    let response = tokio::select! {
        _ = abort.cancelled() => {
            state.requests.remove(&request_id);
            return;
        }
        result = response_future => result,
    };

    let response = match response {
        Ok(response) => response,
        Err(e) => {
            let code = if e.is_go_away() {
                "ERR_HTTP2_GOAWAY_SESSION"
            } else {
                stream_error_code(&e)
            };
            emit_error(
                session_id,
                Some(request_id),
                code,
                format!("http2 response failed: {e}"),
            );
            state.requests.remove(&request_id);
            return;
        }
    };

    let status = response.status().as_u16();
    let headers = header_pairs(response.headers());
    match serde_json::to_vec(&HeadersEvent {
        request_id,
        status,
        headers,
    }) {
        Ok(payload) => emit_event(session_id, NET_EVENT_H2_HEADERS, &payload),
        Err(e) => error!("h2 session {}: failed to encode headers: {}", session_id, e),
    }

    let mut body = response.into_body();
    loop {
        let chunk = tokio::select! {
            _ = abort.cancelled() => break,
            chunk = body.data() => chunk,
        };
        match chunk {
            Some(Ok(bytes)) => {
                let len = bytes.len();
                emit_request_data(session_id, request_id, &bytes);
                if let Err(e) = body.flow_control().release_capacity(len) {
                    debug!(
                        "h2 session {} stream {}: release_capacity({}) failed: {}",
                        session_id, request_id, len, e
                    );
                }
            }
            Some(Err(e)) => {
                emit_error(
                    session_id,
                    Some(request_id),
                    stream_error_code(&e),
                    format!("http2 body failed: {e}"),
                );
                state.requests.remove(&request_id);
                return;
            }
            None => break,
        }
    }

    match body.trailers().await {
        Ok(Some(trailers)) => {
            let payload = serde_json::to_vec(&TrailersEvent {
                request_id,
                headers: header_pairs(&trailers),
            });
            if let Ok(payload) = payload {
                emit_event(session_id, NET_EVENT_H2_TRAILERS, &payload);
            }
        }
        Ok(None) => {}
        Err(e) => {
            debug!(
                "h2 session {} stream {}: trailers failed: {}",
                session_id, request_id, e
            );
        }
    }

    emit_request_end(session_id, request_id);
    state.requests.remove(&request_id);
}

async fn handle_command(state: &Arc<SessionState>, session_id: u32, command: SessionCommand) -> bool {
    match command {
        SessionCommand::Request { request_id, json } => {
            handle_request(state, session_id, request_id, &json)
        }
        SessionCommand::Write { request_id, data } => {
            if let Some(handle) = state.requests.get(&request_id) {
                if let Some(tx) = handle.body_tx.as_ref() {
                    match tx.try_send(BodyCommand::Data(data)) {
                        Ok(()) => {}
                        Err(mpsc::error::TrySendError::Full(cmd)) => {
                            // ⚠️ 原来这里写的是 `Full(_) => { blocked.store(true) }`：**payload 被丢了**。
                            // 走到这一支的 Write 是 `try_write()` 在「请求还没注册」（JS 在
                            // `request()` 之后同步连写）时经 `dispatch()` 排进来的，而那条路径
                            // 已经给 JS 回了 `true`（= 已收下）⇒ JS 不会重试 ⇒ **静默丢字节**。
                            // 实测形态（#59）：8 MiB 上传偶发少 2~5 个 32 KiB chunk，
                            // 客户端 `sent` 满、服务端正常收到 END_STREAM，两端都不报错。
                            // 现在等容量：顺序仍由本任务串行保证；代价是这段时间本会话的命令循环
                            // 不处理其它流的命令，而 drive_body 正在排空 ⇒ 有界且短暂。
                            // 快速路径（请求已注册时 JS 直接 `try_write`）依旧用 try_send，
                            // 满了就照实返回 false，由 JS 背压重试 —— 那条路径本来就不丢数据。
                            handle.blocked.store(true, Ordering::SeqCst);
                            if tx.send(cmd).await.is_err() {
                                debug!(
                                    "h2 session {} stream {}: body channel closed while writing",
                                    session_id, request_id
                                );
                            }
                        }
                        Err(mpsc::error::TrySendError::Closed(_)) => {
                            // 流已经被 drive_body 收尾（End/Abort 之后）—— 这时候的写入
                            // 本来就不该再有机会上线，丢掉是正确行为，但要在日志里留痕。
                            debug!(
                                "h2 session {} stream {}: body channel closed before write",
                                session_id, request_id
                            );
                        }
                    }
                }
            }
        }
        SessionCommand::End { request_id } => {
            let tx = state
                .requests
                .get(&request_id)
                .and_then(|handle| handle.body_tx.clone());
            if let Some(tx) = tx {
                let _ = tx.send(BodyCommand::End).await;
            }
        }
        SessionCommand::Trailers { request_id, json } => {
            let parsed: Vec<(String, String)> = match serde_json::from_str(&json) {
                Ok(parsed) => parsed,
                Err(e) => {
                    emit_error(
                        session_id,
                        Some(request_id),
                        "ERR_INVALID_ARG_VALUE",
                        format!("invalid trailers json: {e}"),
                    );
                    return false;
                }
            };
            let tx = state
                .requests
                .get(&request_id)
                .and_then(|handle| handle.body_tx.clone());
            if let Some(tx) = tx {
                let _ = tx.send(BodyCommand::Trailers(parsed)).await;
            } else {
                emit_error(
                    session_id,
                    Some(request_id),
                    "ERR_HTTP2_TRAILERS_UNSUPPORTED",
                    "trailers require a streaming request body",
                );
            }
        }
        SessionCommand::Abort { request_id } => {
            if let Some(handle) = state.requests.get(&request_id) {
                if let Some(tx) = &handle.body_tx {
                    let _ = tx.send(BodyCommand::Abort).await;
                }
                handle.abort.abort();
            }
        }
        SessionCommand::Shutdown => return true,
    }
    false
}

pub async fn run_session(
    id: u32,
    host: String,
    port: u16,
    server_name: String,
    profile: TlsProfile,
    opts: TlsOptions,
    proxy: Option<ProxyConfig>,
) {
    let Some(state) = H2_SESSION_MAP.get(&id).map(|entry| entry.clone()) else {
        error!("h2 session {} disappeared before connect", id);
        return;
    };
    let Some(mut rx) = state.rx.lock().unwrap().take() else {
        emit_error(
            id,
            None,
            "ERR_HTTP2_SESSION_CONNECTED",
            "session connect called twice",
        );
        return;
    };

    info!("h2 session {} connecting host={} sni={}", id, host, server_name);
    let Some(http2) = profile.http2.clone() else {
        emit_error(
            id,
            None,
            "ERR_INVALID_PROFILE",
            "profile has no http2 section",
        );
        close_once(id, &state);
        return;
    };
    if opts.force_http1 {
        emit_error(
            id,
            None,
            "ERR_HTTP2_FORCE_H1",
            "forceHttp1 is set; the http2 session cannot be used",
        );
        close_once(id, &state);
        return;
    }

    let verification: crate::impersonate::TlsCaptureSink =
        Arc::new(Mutex::new(Default::default()));
    // M5-2：TLS 1.3 的票据在握手**之后**才由 new-session 回调交付。ALPN 只答 h1 时这条
    // 流会交给 H1 的 `getSession()` —— 把同一个 sink 直接交给 ctx，迟到的那份带票 DER
    // 才落得到调用方手里（否则只能给出握手时那份不可复用的 session）。
    let session_sink: crate::impersonate::SessionSink = Arc::new(Mutex::new(None));
    let stream = match establish_profile_tls(
        id,
        &host,
        port,
        &server_name,
        &profile,
        &opts,
        proxy.as_ref(),
        // H2 的 keylog 必须走 session 事件通道（#61）：id 相同但事件号不同，
        // 用 socket 那套号会被 JS 当成未知事件丢掉。
        crate::impersonate::KeylogSink::Session,
        &verification,
        Some(session_sink.clone()),
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            error!("h2 session {}: TLS connect failed: {}", id, err.message());
            let code = match &err {
                ProfileConnectError::ProxyTls(_) => "ERR_HTTP2_PROXY_TLS",
                ProfileConnectError::Proxy(_) => "ERR_HTTP2_PROXY",
                _ => err.verify_code().unwrap_or("ERR_HTTP2_TLS_HANDSHAKE"),
            };
            emit_error(id, None, code, err.message());
            close_once(id, &state);
            return;
        }
    };

    let local_address = stream.local_addr();
    let remote_address = stream.peer_addr();
    // 握手元数据在 ALPN 判定**之前**抓：ALPN 只答 h1 时这条流要交给 H1，而 session
    // 紧接着就 `close_once` —— 那之后 `verification` 快照（已验证链 / authError）就没了。
    let btls_meta = {
        let ssl = stream.ssl();
        crate::socket::capture_btls_metadata(&ssl, &verification)
    };
    let alpn = btls_meta.alpn.clone();
    if alpn.as_deref() != Some("h2") {
        // M5-2：此刻 `stream` 还没交给 H2 引擎，把它包成共享句柄存起来，
        // 让上层可以在这条已握手的 TLS 流上直接做 H1，而不是丢掉重连。
        let shared = match stream {
            ProfileTlsStream::Direct(stream) => {
                crate::stream::SharedProfileTls::Direct(crate::stream::SharedBtlsStream::new(stream))
            }
            ProfileTlsStream::OverRustls(stream) => crate::stream::SharedProfileTls::OverRustls(
                crate::stream::SharedBtlsStream::new(stream),
            ),
        };
        *state.tls_stream.lock().unwrap() = Some(shared.clone());
        ALPN_H1_STREAMS.insert(
            id,
            TakenH1Stream {
                stream: shared,
                metadata: btls_meta,
                session_sink,
                local_address,
                remote_address,
            },
        );
        emit_error(
            id,
            None,
            "ERR_HTTP2_ALPN_H1",
            format!(
                "server did not negotiate h2 (alpn={})",
                alpn.as_deref().unwrap_or("none")
            ),
        );
        close_once(id, &state);
        return;
    }

    {
        let mut metadata = state.metadata.lock().unwrap();
        metadata.protocol = btls_meta.protocol.clone();
        metadata.cipher = btls_meta.cipher.clone();
        metadata.cipher_standard_name = btls_meta.cipher_standard_name.clone();
        metadata.alpn = alpn.clone();
        metadata.peer_cert = btls_meta.peer_cert.clone();
        metadata.peer_cert_chain = btls_meta.peer_cert_chain.clone();
        metadata.local_address = local_address;
        metadata.remote_address = remote_address;
        metadata.session_reused = btls_meta.session_reused;
        metadata.ephemeral_key_info = btls_meta.ephemeral_key_info.clone();
        metadata.shared_sigalgs = btls_meta.shared_sigalgs.clone();
        metadata.authorization_error = btls_meta.verification_error.clone();
    }

    let mut builder = client::Builder::new();
    if let Err(message) = apply_http2_profile(&mut builder, &http2) {
        emit_error(id, None, "ERR_INVALID_PROFILE", message);
        close_once(id, &state);
        return;
    }
    // 两个具体流类型不同；统一包成共享句柄（EKM 需要握手后再访问 Ssl），
    // 一份给 H2 引擎、一份留在 state 里。
    trait H2Io: AsyncRead + AsyncWrite {}
    impl<T: AsyncRead + AsyncWrite> H2Io for T {}
    let shared = match stream {
        ProfileTlsStream::Direct(stream) => {
            crate::stream::SharedProfileTls::Direct(crate::stream::SharedBtlsStream::new(stream))
        }
        ProfileTlsStream::OverRustls(stream) => crate::stream::SharedProfileTls::OverRustls(
            crate::stream::SharedBtlsStream::new(stream),
        ),
    };
    *state.tls_stream.lock().unwrap() = Some(shared.clone());
    let stream: Box<dyn H2Io + Send + Unpin> = Box::new(shared);
    let (send_request, connection) = match builder.handshake::<_, Bytes>(stream).await {
        Ok(pair) => pair,
        Err(e) => {
            emit_error(
                id,
                None,
                "ERR_HTTP2_HANDSHAKE",
                format!("http2 handshake failed: {e}"),
            );
            close_once(id, &state);
            return;
        }
    };
    *state.send.lock().unwrap() = Some(send_request);

    let (ping_tx, mut ping_rx) = mpsc::channel::<u32>(8);
    H2_PING_TX.insert(id, ping_tx);
    let connection_state = state.clone();
    let connection_id = id;
    let connection_task = tokio::spawn(async move {
        let mut connection = connection;
        // PING 串行执行：`pong` 只有**连接 future 被轮询**时才会收到回执，所以等 pong
        // 必须和 `&mut connection` 放在同一个 select 里（直接 await 会死锁，实测）。
        let mut ping_queue: std::collections::VecDeque<u32> = std::collections::VecDeque::new();
        let ended = 'conn: loop {
            if let Some(ping_id) = ping_queue.pop_front() {
                match connection.ping_pong() {
                    Some(mut pong) => {
                        let started = std::time::Instant::now();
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
                                            emit_event(
                                                connection_id,
                                                NET_EVENT_H2_PING,
                                                payload.to_string().as_bytes(),
                                            );
                                        }
                                        Err(e) => emit_error(
                                            connection_id,
                                            None,
                                            "ERR_HTTP2_PING",
                                            &e.to_string(),
                                        ),
                                    }
                                    break;
                                }
                                ended = &mut connection => break 'conn ended,
                            }
                        }
                    }
                    None => emit_error(
                        connection_id,
                        None,
                        "ERR_HTTP2_PING",
                        "too many outstanding pings",
                    ),
                }
                continue;
            }
            tokio::select! {
                ended = &mut connection => break ended,
                Some(ping_id) = ping_rx.recv() => ping_queue.push_back(ping_id),
            }
        };
        H2_PING_TX.remove(&connection_id);
        match &ended {
            Ok(()) => {
                // 平滑关闭：引擎把它报告为 Ok(())，对外仍按 GOAWAY 处理，
                // 让 Agent 不再向这个 session 分配新请求。
                debug!("h2 session {} closed gracefully", connection_id);
                emit_goaway(connection_id, Some("NO_ERROR"), "connection closed gracefully");
            }
            Err(e) if e.is_go_away() => {
                debug!("h2 session {} received GOAWAY: {}", connection_id, e);
                let reason = e.reason().map(|reason| format!("{:?}", reason));
                emit_goaway(connection_id, reason.as_deref(), &e.to_string());
            }
            Err(e) => {
                debug!("h2 session {} connection ended: {}", connection_id, e);
            }
        }
        connection_state.send.lock().unwrap().take();
        connection_state.tls_stream.lock().unwrap().take();
        for entry in connection_state.requests.iter() {
            let request_id = *entry.key();
            emit_error(
                connection_id,
                Some(request_id),
                "ERR_HTTP2_SESSION_CLOSED",
                "http2 session closed with the stream still active",
            );
            entry.abort.abort();
        }
        connection_state.requests.clear();
        close_once(connection_id, &connection_state);
    });

    info!("h2 session {} ready (alpn=h2)", id);
    emit_event(id, NET_EVENT_H2_READY, &[]);

    while let Some(command) = rx.recv().await {
        if handle_command(&state, id, command).await {
            break;
        }
    }

    H2_PING_TX.remove(&id);
    state.send.lock().unwrap().take();
    for entry in state.requests.iter() {
        let request_id = *entry.key();
        emit_error(
            id,
            Some(request_id),
            "ERR_HTTP2_SESSION_CLOSED",
            "http2 session was closed",
        );
        entry.abort.abort();
    }
    state.requests.clear();

    connection_task.abort();
    close_once(id, &state);
}
