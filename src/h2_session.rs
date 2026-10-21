//! HTTP/2 session（仅 `impersonate` feature）。
//!
//! 一期只做连接/ALPN/元数据与命令循环骨架；请求多路复用在 M2 Task 4 接入。
//! 首帧映射见 docs/m2_implementation_plan.md §2.2。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use dashmap::DashMap;
use http2::client;
use http2::frame::{
    PseudoId, PseudoOrder, SettingId, SettingsOrder, StreamDependency, StreamId,
};
use lazy_static::lazy_static;
use log::{debug, error, info};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::impersonate::{Http2Profile, TlsOptions, TlsProfile};
use crate::runtime::{emit_event, NEXT_ID};
use crate::socket::{establish_profile_tls, ProxyConfig};
use crate::types::{
    NET_EVENT_H2_CLOSE, NET_EVENT_H2_ERROR, NET_EVENT_H2_READY,
};

#[derive(Debug, Clone, Default)]
pub struct H2Metadata {
    pub protocol: Option<String>,
    pub cipher: Option<String>,
    pub alpn: Option<String>,
    pub peer_cert: Option<Vec<u8>>,
    pub local_address: String,
    pub remote_address: String,
    pub session_reused: bool,
    pub authorization_error: Option<String>,
}

pub enum SessionCommand {
    Shutdown,
}

struct SessionState {
    metadata: Mutex<H2Metadata>,
    tx: mpsc::Sender<SessionCommand>,
    rx: Mutex<Option<mpsc::Receiver<SessionCommand>>>,
    close_emitted: AtomicBool,
}

lazy_static! {
    static ref H2_SESSION_MAP: DashMap<u32, Arc<SessionState>> = DashMap::new();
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
        }),
    );
}

pub fn destroy_session(id: u32) {
    if let Some((_, state)) = H2_SESSION_MAP.remove(&id) {
        let _ = state.tx.try_send(SessionCommand::Shutdown);
    }
}

pub fn session_metadata(id: u32) -> Option<H2Metadata> {
    H2_SESSION_MAP
        .get(&id)
        .map(|state| state.metadata.lock().unwrap().clone())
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

    let stream = match establish_profile_tls(
        id,
        &host,
        port,
        &server_name,
        &profile,
        &opts,
        proxy.as_ref(),
    )
    .await
    {
        Ok(stream) => stream,
        Err(err) => {
            error!("h2 session {}: TLS connect failed: {}", id, err.message());
            let code = err.verify_code().unwrap_or("ERR_HTTP2_TLS_HANDSHAKE");
            emit_error(id, None, code, err.message());
            close_once(id, &state);
            return;
        }
    };

    let alpn = stream
        .ssl()
        .selected_alpn_protocol()
        .map(|p| String::from_utf8_lossy(p).to_string());
    if alpn.as_deref() != Some("h2") {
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

    let local_address = stream
        .get_ref()
        .local_addr()
        .map(|address| address.to_string())
        .unwrap_or_default();
    let remote_address = stream
        .get_ref()
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_default();
    {
        let ssl = stream.ssl();
        let mut metadata = state.metadata.lock().unwrap();
        metadata.protocol = Some(ssl.version_str().replace('.', "_"));
        metadata.cipher = ssl.current_cipher().map(|cipher| cipher.name().to_string());
        metadata.alpn = alpn.clone();
        metadata.peer_cert = ssl.peer_certificate().and_then(|cert| cert.to_der().ok());
        metadata.local_address = local_address;
        metadata.remote_address = remote_address;
        metadata.session_reused = false;
        metadata.authorization_error = ssl.verify_result().err().map(|error| {
            crate::impersonate::map_verify_error(error).to_string()
        });
    }

    let mut builder = client::Builder::new();
    if let Err(message) = apply_http2_profile(&mut builder, &http2) {
        emit_error(id, None, "ERR_INVALID_PROFILE", message);
        close_once(id, &state);
        return;
    }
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

    info!("h2 session {} ready (alpn=h2)", id);
    emit_event(id, NET_EVENT_H2_READY, &[]);

    let connection_state = state.clone();
    let connection_id = id;
    let connection_task = tokio::spawn(async move {
        if let Err(e) = connection.await {
            debug!("h2 session {} connection ended: {}", connection_id, e);
        }
        close_once(connection_id, &connection_state);
    });

    while let Some(command) = rx.recv().await {
        match command {
            SessionCommand::Shutdown => break,
        }
    }

    drop(send_request);
    connection_task.abort();
    close_once(id, &state);
}
