//! H2 session 连接/ALPN/元数据（M2 Task 2）。

#![cfg(feature = "impersonate")]

mod common;

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use rust_c_net::h2_session;
use rust_c_net::impersonate::{parse_options, parse_profile, TlsOptions};

const PROFILE_JSON: &str = include_str!("./fixtures/chrome_profile.json");

fn server_config(alpn: &[&[u8]]) -> Arc<ServerConfig> {
    let certs =
        rustls_pemfile::certs(&mut include_bytes!("./fixtures/https_proxy/proxy.pem").as_ref())
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
    let key =
        rustls_pemfile::private_key(&mut include_bytes!("./fixtures/https_proxy/proxy.key").as_ref())
            .unwrap()
            .unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|protocol| protocol.to_vec()).collect();
    Arc::new(config)
}

fn test_options() -> TlsOptions {
    let mut opts = parse_options(None).unwrap();
    opts.ca = vec![include_str!("./fixtures/https_proxy/ca.pem").to_string()];
    opts
}

fn init_events() -> std::sync::MutexGuard<'static, ()> {
    let guard = common::begin_event_test();
    common::init_test_env();
    unsafe { rust_c_net::net_init(Some(common::mock_callback), std::ptr::null_mut()) };
    guard
}

/// 启动一个只说 ALPN、不真正处理 H2 的服务端；保持连接直到测试结束。
async fn alpn_only_server(alpn: &[&[u8]]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config(alpn);
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut tls) = TlsAcceptor::from(config).accept(tcp).await else {
            return;
        };
        let mut buf = [0u8; 2048];
        let _ = tls.read(&mut buf).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        let _ = tls.shutdown().await;
    });
    port
}

#[tokio::test]
async fn h2_session_reports_ready_and_tls_metadata() {
    let _guard = init_events();
    let port = alpn_only_server(&[b"h2"]).await;

    let id = h2_session::create_session();
    let profile = parse_profile(PROFILE_JSON).unwrap();
    tokio::spawn(h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        port,
        "localhost".to_string(),
        profile,
        test_options(),
        None,
    ));

    let ready = common::wait_for_event(id, common::EVENT_H2_READY, 3000)
        .await
        .expect("h2 session should become ready");
    assert!(ready.data.is_empty(), "READY carries no payload");

    let metadata = h2_session::session_metadata(id).expect("metadata should be stored");
    assert_eq!(metadata.alpn.as_deref(), Some("h2"));
    assert_eq!(metadata.protocol.as_deref(), Some("TLSv1_3"));
    assert!(metadata.cipher.is_some(), "cipher should be reported");
    assert!(!metadata.local_address.is_empty());
    assert!(!metadata.remote_address.is_empty());

    h2_session::destroy_session(id);
}

#[tokio::test]
async fn falls_back_with_a_clear_code_when_alpn_is_h1() {
    let _guard = init_events();
    let port = alpn_only_server(&[b"http/1.1"]).await;

    let id = h2_session::create_session();
    let profile = parse_profile(PROFILE_JSON).unwrap();
    tokio::spawn(h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        port,
        "localhost".to_string(),
        profile,
        test_options(),
        None,
    ));

    let error = common::wait_for_event(id, common::EVENT_H2_ERROR, 3000)
        .await
        .expect("ALPN mismatch should emit an error");
    let parsed: serde_json::Value = serde_json::from_slice(&error.data).unwrap();
    assert_eq!(parsed["code"], "ERR_HTTP2_ALPN_H1");
    assert!(
        parsed["message"].as_str().unwrap().contains("http/1.1"),
        "error should name the negotiated protocol: {parsed}"
    );

    assert!(
        common::wait_for_event(id, common::EVENT_H2_CLOSE, 3000)
            .await
            .is_some(),
        "session should close after the ALPN mismatch"
    );
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn force_http1_never_connects() {
    let _guard = init_events();

    let id = h2_session::create_session();
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = test_options();
    opts.force_http1 = true;
    h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        9,
        "localhost".to_string(),
        profile,
        opts,
        None,
    )
    .await;

    let error = common::wait_for_event(id, common::EVENT_H2_ERROR, 1000)
        .await
        .expect("forceHttp1 should fail fast");
    let parsed: serde_json::Value = serde_json::from_slice(&error.data).unwrap();
    assert_eq!(parsed["code"], "ERR_HTTP2_FORCE_H1");
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn profile_without_http2_is_rejected() {
    let _guard = init_events();

    let mut value: serde_json::Value = serde_json::from_str(PROFILE_JSON).unwrap();
    value.as_object_mut().unwrap().remove("http2");
    let profile = parse_profile(&value.to_string()).unwrap();

    let id = h2_session::create_session();
    h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        9,
        "localhost".to_string(),
        profile,
        test_options(),
        None,
    )
    .await;

    let error = common::wait_for_event(id, common::EVENT_H2_ERROR, 1000)
        .await
        .expect("missing http2 section should fail fast");
    let parsed: serde_json::Value = serde_json::from_slice(&error.data).unwrap();
    assert_eq!(parsed["code"], "ERR_INVALID_PROFILE");
    h2_session::destroy_session(id);
}

// ---------------------------------------------------------------------------
// Task 4：请求/响应多路复用
// ---------------------------------------------------------------------------

use bytes::Bytes;
use http2::server;
use serde_json::json;

use rust_c_net::h2_session::SessionCommand;

async fn start_h2_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config(&[b"h2"]);
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = TlsAcceptor::from(config).accept(tcp).await else {
            return;
        };
        let Ok(mut connection) = server::handshake(tls).await else {
            return;
        };
        while let Some(result) = connection.accept().await {
            let Ok((request, mut respond)) = result else {
                break;
            };
            tokio::spawn(async move {
                let path = request.uri().path().to_string();
                let mut body = request.into_body();
                let response = http::Response::builder()
                    .status(200)
                    .header("content-type", "text/plain")
                    .body(())
                    .unwrap();

                if path == "/slow" {
                    tokio::time::sleep(Duration::from_millis(400)).await;
                    if let Ok(mut send) = respond.send_response(response, false) {
                        let _ = send.send_data(Bytes::from_static(b"late"), true);
                    }
                    return;
                }

                if path == "/refuse" {
                    respond.send_reset(http2::Reason::REFUSED_STREAM);
                    return;
                }

                if path == "/trailers" {
                    if let Ok(mut send) = respond.send_response(response, false) {
                        let _ = send.send_data(Bytes::from_static(b"chunk"), false);
                        let mut trailers = http::HeaderMap::new();
                        trailers.insert("x-trailer", http::HeaderValue::from_static("yes"));
                        let _ = send.send_trailers(trailers);
                    }
                    return;
                }

                let mut received = Vec::new();
                while let Some(chunk) = body.data().await {
                    match chunk {
                        Ok(chunk) => received.extend_from_slice(&chunk),
                        Err(_) => break,
                    }
                }
                let trailer = body
                    .trailers()
                    .await
                    .ok()
                    .flatten()
                    .and_then(|trailers| {
                        trailers
                            .get("x-trailer")
                            .and_then(|value| value.to_str().ok())
                            .map(str::to_string)
                    });
                if let Some(trailer) = trailer {
                    received = format!("trailer:{trailer}").into_bytes();
                }
                if let Ok(mut send) = respond.send_response(response, false) {
                    let _ = send.send_data(Bytes::from(received), true);
                }
            });
        }
    });
    port
}

async fn start_h2(port: u16) -> u32 {
    let id = h2_session::create_session();
    let profile = parse_profile(PROFILE_JSON).unwrap();
    tokio::spawn(h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        port,
        "localhost".to_string(),
        profile,
        test_options(),
        None,
    ));
    common::wait_for_event(id, common::EVENT_H2_READY, 3000)
        .await
        .expect("h2 session should become ready");
    id
}

fn request_json(method: &str, path: &str, end_stream: bool) -> String {
    json!({
        "method": method,
        "scheme": "https",
        "authority": "localhost",
        "path": path,
        "headers": [["user-agent", "probe"]],
        "endStream": end_stream,
    })
    .to_string()
}

fn dispatch_request(id: u32, request_id: u32, path: &str, end_stream: bool) {
    assert!(h2_session::dispatch(
        id,
        SessionCommand::Request {
            request_id,
            json: request_json("GET", path, end_stream),
        },
    ));
}

fn data_for(id: u32, request_id: u32) -> Vec<u8> {
    common::get_events()
        .into_iter()
        .filter(|event| {
            event.id == id
                && event.event_type == common::EVENT_H2_DATA
                && event.data.len() >= 4
                && u32::from_be_bytes(event.data[..4].try_into().unwrap()) == request_id
        })
        .flat_map(|event| event.data[4..].to_vec())
        .collect()
}

fn event_json(event: &common::ReceivedEvent) -> serde_json::Value {
    serde_json::from_slice(&event.data).unwrap()
}

#[tokio::test]
async fn get_request_roundtrip() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    dispatch_request(id, 1, "/", true);
    let headers = common::wait_for_event(id, common::EVENT_H2_HEADERS, 3000)
        .await
        .expect("response headers");
    let parsed = event_json(&headers);
    assert_eq!(parsed["requestId"], 1);
    assert_eq!(parsed["status"], 200);

    common::wait_for_event(id, common::EVENT_H2_END, 3000)
        .await
        .expect("response end");
    assert!(data_for(id, 1).is_empty(), "server echoes an empty GET body");
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn post_body_is_streamed_and_echoed() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    assert!(h2_session::dispatch(
        id,
        SessionCommand::Request {
            request_id: 7,
            json: json!({
                "method": "POST",
                "scheme": "https",
                "authority": "localhost",
                "path": "/echo",
                "headers": [["content-type", "text/plain"]],
                "endStream": false,
            })
            .to_string(),
        },
    ));
    assert!(h2_session::try_write(id, 7, b"abc".to_vec()));
    assert!(h2_session::try_write(id, 7, b"def".to_vec()));
    assert!(h2_session::dispatch(id, SessionCommand::End { request_id: 7 }));

    common::wait_for_event(id, common::EVENT_H2_END, 3000)
        .await
        .expect("response end");
    assert_eq!(data_for(id, 7), b"abcdef");
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn trailers_are_emitted_before_end() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    dispatch_request(id, 2, "/trailers", true);
    let trailers = common::wait_for_event(id, common::EVENT_H2_TRAILERS, 3000)
        .await
        .expect("response trailers");
    let parsed = event_json(&trailers);
    assert_eq!(parsed["requestId"], 2);
    assert!(parsed["headers"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry[0] == "x-trailer" && entry[1] == "yes"));
    assert_eq!(data_for(id, 2), b"chunk");
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn concurrent_streams_share_one_session() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    for request_id in 10..13 {
        dispatch_request(id, request_id, "/", true);
    }
    for request_id in 10..13 {
        common::wait_for_event(id, common::EVENT_H2_END, 3000)
            .await
            .unwrap_or_else(|| panic!("stream {request_id} did not end"));
    }
    let ends = common::get_events()
        .into_iter()
        .filter(|event| event.id == id && event.event_type == common::EVENT_H2_END)
        .count();
    assert_eq!(ends, 3);
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn abort_resets_only_the_stream() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    dispatch_request(id, 3, "/slow", true);
    assert!(h2_session::dispatch(
        id,
        SessionCommand::Abort { request_id: 3 },
    ));
    tokio::time::sleep(Duration::from_millis(100)).await;

    // session 仍可用：同一个 session 上再发一个请求
    dispatch_request(id, 4, "/", true);
    common::wait_for_event(id, common::EVENT_H2_END, 3000)
        .await
        .expect("session should stay usable after abort");
    let events = common::get_events();
    assert!(
        !events.iter().any(|event| {
            event.id == id
                && event.event_type == common::EVENT_H2_END
                && event.data == 3u32.to_be_bytes()
        }),
        "aborted stream must not complete"
    );
    h2_session::destroy_session(id);
}

// ---------------------------------------------------------------------------
// Task 3：首帧与头序对 M0b 抓包的金标准
// ---------------------------------------------------------------------------

fn parse_frames(data: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
    let mut offset = 0;
    if data.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n") {
        offset = 24;
    }
    let mut frames = Vec::new();
    while offset + 9 <= data.len() {
        let len = ((data[offset] as usize) << 16)
            | ((data[offset + 1] as usize) << 8)
            | data[offset + 2] as usize;
        if offset + 9 + len > data.len() {
            break;
        }
        let kind = data[offset + 3];
        let flags = data[offset + 4];
        let stream = u32::from_be_bytes([
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
            data[offset + 8],
        ]) & 0x7fff_ffff;
        frames.push((kind, flags, stream, data[offset + 9..offset + 9 + len].to_vec()));
        offset += 9 + len;
    }
    frames
}

fn decode_headers(block: &[u8]) -> Vec<(String, String)> {
    let mut decoder = hpack::Decoder::new();
    decoder
        .decode(block)
        .expect("HPACK decode")
        .into_iter()
        .map(|(name, value)| {
            (
                String::from_utf8_lossy(&name).to_string(),
                String::from_utf8_lossy(&value).to_string(),
            )
        })
        .collect()
}

async fn capture_raw_h2() -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config(&[b"h2"]);
    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return Vec::new();
        };
        let Ok(mut tls) = TlsAcceptor::from(config).accept(tcp).await else {
            return Vec::new();
        };
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match tokio::time::timeout(Duration::from_millis(400), tls.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    data.extend_from_slice(&buf[..n]);
                    if parse_frames(&data).len() >= 3 {
                        break;
                    }
                }
            }
        }
        data
    });
    (port, handle)
}

#[tokio::test]
async fn first_frames_and_header_order_match_the_captured_reference() {
    let _guard = init_events();
    let reference = include_bytes!("../spikes/m0b/reference/accepted_h2.bin");
    let reference_json: serde_json::Value = serde_json::from_str(include_str!(
        "../spikes/m0b/reference/chrome_accepted.json"
    ))
    .unwrap();
    let reference_frames = parse_frames(reference);
    assert_eq!(reference_frames[0].0, 4, "reference starts with SETTINGS");
    assert_eq!(reference_frames[1].0, 8, "reference then WINDOW_UPDATE");
    assert_eq!(reference_frames[2].0, 1, "reference then HEADERS");

    let (port, capture) = capture_raw_h2().await;
    let id = start_h2(port).await;

    let headers = reference_json["headers"].as_array().unwrap();
    let request = json!({
        "method": "GET",
        "scheme": "https",
        "authority": "mi.content.raz-plus.com",
        "path": "/audio/845/2/raz_fr_alberteinstein_lz33_p5_text.mp3",
        "headers": headers,
        "endStream": true,
    });
    assert!(h2_session::dispatch(
        id,
        SessionCommand::Request {
            request_id: 1,
            json: request.to_string(),
        },
    ));

    let captured = capture.await.unwrap();
    assert!(
        captured.starts_with(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"),
        "connection preface"
    );
    let frames = parse_frames(&captured);
    assert!(frames.len() >= 3, "captured only {} frames", frames.len());

    // 1) SETTINGS：值与顺序逐字节一致
    assert_eq!(frames[0].0, 4);
    assert_eq!(frames[0].1, reference_frames[0].1, "SETTINGS flags");
    assert_eq!(frames[0].3, reference_frames[0].3, "SETTINGS payload");

    // 2) WINDOW_UPDATE：增量必须是 15663105（profile 值 + 引擎的 +65535 修正）
    assert_eq!(frames[1].0, 8);
    assert_eq!(frames[1].2, 0);
    assert_eq!(frames[1].3, reference_frames[1].3, "WINDOW_UPDATE payload");

    // 3) HEADERS：priority 标志 + 段 + 伪头/普通头顺序
    assert_eq!(frames[2].0, 1);
    assert_eq!(frames[2].1, reference_frames[2].1, "HEADERS flags");
    assert_eq!(
        &frames[2].3[..5],
        &reference_frames[2].3[..5],
        "HEADERS priority section"
    );
    assert!(
        frames.iter().all(|frame| frame.0 != 2),
        "Chrome does not send standalone PRIORITY frames here"
    );

    let ours = decode_headers(&frames[2].3[5..]);
    let theirs = decode_headers(&reference_frames[2].3[5..]);
    assert_eq!(ours, theirs, "pseudo + normal header order and values");

    let names: Vec<&str> = ours.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(
        &names[..4],
        &[":method", ":authority", ":scheme", ":path"],
        "pseudo order must be m,a,s,p"
    );

    h2_session::destroy_session(id);
}

// ---------------------------------------------------------------------------
// Task 5：C ABI
// ---------------------------------------------------------------------------

use std::ffi::{CStr, CString};

#[tokio::test]
async fn ffi_exposes_the_h2_session_and_metadata() {
    let _guard = init_events();
    let port = start_h2_server().await;

    let id = rust_c_net::net_create_http2_session();
    assert!(id > 0, "feature build must allocate a session id");
    assert!(rust_c_net::net_http2_available());

    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let profile = CString::new(PROFILE_JSON).unwrap();
    let options = CString::new(
        json!({ "ca": [include_str!("./fixtures/https_proxy/ca.pem")] }).to_string(),
    )
    .unwrap();
    unsafe {
        rust_c_net::net_http2_connect(
            id,
            host.as_ptr(),
            port as i32,
            sni.as_ptr(),
            profile.as_ptr(),
            options.as_ptr(),
            std::ptr::null(),
        );
    }
    common::wait_for_event(id, common::EVENT_H2_READY, 3000)
        .await
        .expect("FFI connect should become ready");

    let mut buf = [0i8; 256];
    let n = unsafe { rust_c_net::net_http2_get_alpn(id, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0);
    assert_eq!(
        unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(),
        "h2"
    );

    let n = unsafe { rust_c_net::net_http2_get_protocol(id, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0);
    let protocol = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap().to_string();
    assert_eq!(protocol, "TLSv1_3");

    let n = unsafe { rust_c_net::net_http2_get_cipher(id, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0);
    assert!(!unsafe { rust_c_net::net_http2_is_session_reused(id) });

    let mut cert_buf = vec![0i8; 8192];
    let n = unsafe {
        rust_c_net::net_http2_get_peer_certificate_json(
            id,
            cert_buf.as_mut_ptr(),
            cert_buf.len(),
        )
    };
    assert!(n > 0, "peer certificate JSON should be available");
    let cert = unsafe { CStr::from_ptr(cert_buf.as_ptr()) }.to_str().unwrap();
    assert!(cert.contains("\"subject\"") && cert.contains("CN"), "cert json: {cert}");

    let json = request_json("GET", "/", true);
    let c_json = CString::new(json).unwrap();
    unsafe { rust_c_net::net_http2_request(id, 42, c_json.as_ptr()) };
    common::wait_for_event(id, common::EVENT_H2_END, 3000)
        .await
        .expect("FFI request should complete");

    rust_c_net::net_http2_destroy(id);
}


#[tokio::test]
async fn client_trailers_reach_the_server() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    assert!(h2_session::dispatch(
        id,
        SessionCommand::Request {
            request_id: 21,
            json: json!({
                "method": "POST",
                "scheme": "https",
                "authority": "localhost",
                "path": "/echo",
                "headers": [["content-type", "text/plain"]],
                "endStream": false,
            })
            .to_string(),
        },
    ));
    assert!(h2_session::try_write(id, 21, b"abc".to_vec()));
    assert!(h2_session::dispatch(
        id,
        SessionCommand::Trailers {
            request_id: 21,
            json: r#"[["x-trailer","yes"]]"#.to_string(),
        },
    ));

    common::wait_for_event(id, common::EVENT_H2_END, 3000)
        .await
        .expect("response end");
    assert_eq!(data_for(id, 21), b"trailer:yes");
    h2_session::destroy_session(id);
}

#[tokio::test]
async fn refused_stream_maps_to_a_specific_code() {
    let _guard = init_events();
    let port = start_h2_server().await;
    let id = start_h2(port).await;

    dispatch_request(id, 22, "/refuse", true);
    let error = common::wait_for_event(id, common::EVENT_H2_ERROR, 3000)
        .await
        .expect("REFUSED_STREAM should emit an error");
    let parsed = event_json(&error);
    assert_eq!(parsed["requestId"], 22);
    assert_eq!(parsed["code"], "ERR_HTTP2_REFUSED_STREAM");
    h2_session::destroy_session(id);
}

async fn start_goaway_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config(&[b"h2"]);
    tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(tls) = TlsAcceptor::from(config).accept(tcp).await else {
            return;
        };
        let Ok(mut connection) = server::handshake(tls).await else {
            return;
        };
        // 不发响应，只发 GOAWAY：验证客户端的事件映射
        connection.graceful_shutdown();
        while connection.accept().await.is_some() {}
    });
    port
}

#[tokio::test]
async fn goaway_is_reported_before_close() {
    let _guard = init_events();
    let port = start_goaway_server().await;
    let id = start_h2(port).await;

    let goaway = common::wait_for_event(id, common::EVENT_H2_GOAWAY, 3000)
        .await
        .expect("GOAWAY should be emitted");
    let parsed = event_json(&goaway);
    assert_eq!(parsed["code"], "ERR_HTTP2_GOAWAY");
    common::wait_for_event(id, common::EVENT_H2_CLOSE, 3000)
        .await
        .expect("session should close after GOAWAY");
    h2_session::destroy_session(id);
}


#[test]
fn writing_to_an_unknown_stream_is_rejected() {
    assert!(!h2_session::try_write(u32::MAX, 999, b"x".to_vec()));
}

// ---------------------------------------------------------------------------
// M5-2 spike：ALPN 只答 h1 时，把已握手的 TLS 流取回来继续用
// ---------------------------------------------------------------------------

#[test]
fn alpn_h1_stream_can_be_taken_back_and_read() {
    let _guard = init_events();

    // h1-only 服务端：接受一条 TLS 连接，握手后写 1 字节，然后保持连接不关。
    let port = rust_c_net::runtime::get_runtime().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = server_config(&[b"http/1.1"]);
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let Ok(mut tls) = TlsAcceptor::from(config).accept(tcp).await else { return };
            use tokio::io::AsyncWriteExt;
            let _ = tls.write_all(b"X").await;
            let _ = tls.flush().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        port
    });

    let id = rust_c_net::net_create_http2_session();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let profile = CString::new(PROFILE_JSON).unwrap();
    let options = CString::new(
        json!({ "ca": [include_str!("./fixtures/https_proxy/ca.pem")] }).to_string(),
    )
    .unwrap();
    unsafe {
        rust_c_net::net_http2_connect(
            id, host.as_ptr(), port as i32, sni.as_ptr(), profile.as_ptr(),
            options.as_ptr(), std::ptr::null(),
        );
    }

    // 等服务端报 ALPN 不匹配（扫事件表找关键字，不猜常量名）。
    let mut seen = String::new();
    for _ in 0..200 {
        for e in common::get_events() {
            if e.id == id && String::from_utf8_lossy(&e.data).contains("ERR_HTTP2_ALPN_H1") {
                seen = String::from_utf8_lossy(&e.data).to_string();
                break;
            }
        }
        if !seen.is_empty() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.contains("ERR_HTTP2_ALPN_H1"), "应当报 ALPN 不匹配，实际: {seen:?}");

    // 关键判据：流能取回，而且**还能读**到服务端握手后写的那个字节。
    let byte = rust_c_net::h2_session::alpn_h1_read_one(id);
    assert_eq!(byte.as_deref(), Some(&b"X"[..]), "取回的流应当仍可读");

    // 一条流只能被领走一次。
    assert!(
        rust_c_net::h2_session::take_alpn_h1_stream(id).is_none(),
        "同一条流不能领两次"
    );

    // 反例：真正协商出 h2 的会话不得登记任何可移交的流。
    let port2 = rust_c_net::runtime::get_runtime().block_on(start_h2_server());
    let id2 = rust_c_net::net_create_http2_session();
    let profile2 = CString::new(PROFILE_JSON).unwrap();
    let options2 = CString::new(
        json!({ "ca": [include_str!("./fixtures/https_proxy/ca.pem")] }).to_string(),
    )
    .unwrap();
    unsafe {
        rust_c_net::net_http2_connect(
            id2, host.as_ptr(), port2 as i32, sni.as_ptr(), profile2.as_ptr(),
            options2.as_ptr(), std::ptr::null(),
        );
    }
    let ready = rust_c_net::runtime::get_runtime()
        .block_on(common::wait_for_event(id2, common::EVENT_H2_READY, 3000));
    assert!(ready.is_some(), "h2 服务端应当 ready");
    assert!(
        rust_c_net::h2_session::take_alpn_h1_stream(id2).is_none(),
        "h2 会话不该有可移交的流"
    );
}

#[test]
fn ffi_take_h2_stream_returns_a_socket_with_handshake_metadata() {
    let _guard = init_events();

    let port = rust_c_net::runtime::get_runtime().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let config = server_config(&[b"http/1.1"]);
        tokio::spawn(async move {
            let Ok((tcp, _)) = listener.accept().await else { return };
            let Ok(mut tls) = TlsAcceptor::from(config).accept(tcp).await else { return };
            use tokio::io::AsyncWriteExt;
            let _ = tls.write_all(b"X").await;
            let _ = tls.flush().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        port
    });

    let id = rust_c_net::net_create_http2_session();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let profile = CString::new(PROFILE_JSON).unwrap();
    let options = CString::new(
        json!({ "ca": [include_str!("./fixtures/https_proxy/ca.pem")] }).to_string(),
    )
    .unwrap();
    unsafe {
        rust_c_net::net_http2_connect(
            id, host.as_ptr(), port as i32, sni.as_ptr(), profile.as_ptr(),
            options.as_ptr(), std::ptr::null(),
        );
    }
    let mut seen = String::new();
    for _ in 0..200 {
        for e in common::get_events() {
            if e.id == id && String::from_utf8_lossy(&e.data).contains("ERR_HTTP2_ALPN_H1") {
                seen = String::from_utf8_lossy(&e.data).to_string();
            }
        }
        if !seen.is_empty() { break; }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(seen.contains("ERR_HTTP2_ALPN_H1"), "应当报 ALPN 不匹配: {seen:?}");

    // 通过 FFI 把流变成一个普通 socket：id 有效、且已带握手结果。
    let sock = rust_c_net::net_h2_take_stream(id);
    assert!(sock > 0, "应当能把已握手的流变成 socket");

    let mut buf = [0i8; 64];
    let n = unsafe { rust_c_net::net_get_protocol(sock, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0, "新 socket 应当报告协议");
    assert_eq!(
        unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(),
        "TLSv1_3"
    );
    let n = unsafe { rust_c_net::net_get_alpn(sock, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0, "新 socket 应当报告 ALPN");
    assert_eq!(
        unsafe { CStr::from_ptr(buf.as_ptr()) }.to_str().unwrap(),
        "http/1.1"
    );

    // 收编出来的 socket 必须与一条正常 H1 btls 连接**同形**：JS 的 getCipher /
    // getPeerCertificate / authorizationError / getSession 都只读这些槽。
    let n = unsafe { rust_c_net::net_get_cipher(sock, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0, "新 socket 应当报告 cipher");
    let mut big = vec![0i8; 16 * 1024];
    let n = unsafe { rust_c_net::net_get_peer_certificate_json(sock, big.as_mut_ptr(), big.len()) };
    assert!(n > 2, "新 socket 应当报告对端证书（叶子链 JSON 数组）");
    assert_eq!(
        unsafe { CStr::from_ptr(big.as_ptr()) }.to_str().unwrap().chars().next(),
        Some('['),
        "证书 JSON 应当是数组（叶子在前）"
    );
    let n = unsafe { rust_c_net::net_get_session(sock, big.as_mut_ptr() as *mut u8, big.len()) };
    assert!(n > 0, "新 socket 应当带握手 session 字节（getSession）");
    assert_eq!(
        unsafe { rust_c_net::net_get_authorization_error(sock, buf.as_mut_ptr(), buf.len()) },
        0,
        "夹具 CA 校验通过 ⇒ 不应有 authorizationError"
    );
    let n = unsafe { rust_c_net::net_get_local_address(sock, buf.as_mut_ptr(), buf.len()) };
    assert!(n > 0, "新 socket 应当有本地地址");

    // 一条流只能被领一次。
    assert_eq!(rust_c_net::net_h2_take_stream(id), 0, "同一条流不能领两次");
}
