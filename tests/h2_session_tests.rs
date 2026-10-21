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
