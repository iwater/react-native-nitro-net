//! `impersonate` feature 的 profile 解析与 SSL 构造测试（M1 Task 3）。

#![cfg(feature = "impersonate")]

use btls::x509::X509VerifyError;

use rust_c_net::impersonate::{build_ssl, map_verify_error, parse_options, parse_profile};

const PROFILE_JSON: &str = include_str!("./fixtures/chrome_profile.json");

#[test]
fn parses_the_builtin_profile() {
    let profile = parse_profile(PROFILE_JSON).expect("profile should parse");
    assert_eq!(profile.id, "chrome");
    assert_eq!(profile.tls.alpn, vec!["h2", "http/1.1"]);
    assert_eq!(profile.tls.certificate_compression, vec!["brotli"]);
}

#[test]
fn rejects_alpn_without_http11() {
    let json = PROFILE_JSON.replace("\"alpn\": [\"h2\", \"http/1.1\"]", "\"alpn\": [\"h2\"]");
    let err = parse_profile(&json).expect_err("must reject h2-only ALPN");
    assert!(err.contains("http/1.1"), "unexpected error: {err}");
}

#[test]
fn rejects_unsupported_certificate_compression() {
    let json = PROFILE_JSON.replace("\"certificateCompression\": [\"brotli\"]", "\"certificateCompression\": [\"zstd\"]");
    let err = parse_profile(&json).expect_err("must reject unsupported compression");
    assert!(err.contains("compression"), "unexpected error: {err}");
}

#[test]
fn maps_verify_results_to_node_codes() {
    assert_eq!(
        map_verify_error(X509VerifyError::SELF_SIGNED_CERT_IN_CHAIN),
        "SELF_SIGNED_CERT_IN_CHAIN"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::DEPTH_ZERO_SELF_SIGNED_CERT),
        "DEPTH_ZERO_SELF_SIGNED_CERT"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::CERT_HAS_EXPIRED),
        "CERT_HAS_EXPIRED"
    );
    assert_eq!(
        map_verify_error(X509VerifyError::HOSTNAME_MISMATCH),
        "ERR_TLS_CERT_ALTNAME_INVALID"
    );
}

#[test]
fn builds_ssl_for_the_chrome_profile() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let opts = parse_options(None).unwrap();
    build_ssl(&profile, &opts, "example.com", 1).expect("build_ssl should accept the profile");

    let mut no_verify = opts.clone();
    no_verify.reject_unauthorized = false;
    build_ssl(&profile, &no_verify, "example.com", 1).expect("rejectUnauthorized=false should build");

    let mut h1_only = opts.clone();
    h1_only.force_http1 = true;
    build_ssl(&profile, &h1_only, "example.com", 1).expect("force_http1 should build");
}

#[test]
fn surfaces_invalid_fingerprint_values() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.force_http1 = false;

    let mut broken = profile.clone();
    broken.tls.cipher_list = "NOT-A-CIPHER".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1).is_err(),
        "invalid cipher list must fail"
    );

    let mut broken = profile;
    broken.tls.curves_list = "NOT-A-CURVE".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1).is_err(),
        "invalid curves list must fail"
    );
}

// ---------------------------------------------------------------------------
// Task 4：真实握手（直连、h2→h1 重拨）
// ---------------------------------------------------------------------------

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use rust_c_net::{net_create_socket, net_destroy_socket, net_init, net_resume, net_write};

fn server_config() -> Arc<ServerConfig> {
    let certs = rustls_pemfile::certs(&mut include_bytes!("./fixtures/https_proxy/proxy.pem").as_ref())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut include_bytes!("./fixtures/https_proxy/proxy.key").as_ref())
        .unwrap()
        .unwrap();
    let mut config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    // 服务端偏好 h2：第一次选 h2，客户端重拨只 offer http/1.1 时选 h1
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(config)
}

#[tokio::test]
async fn h1_roundtrip_redials_when_server_selects_h2() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let config = server_config();
    let handshakes = Arc::new(AtomicUsize::new(0));
    let counter = handshakes.clone();

    let server = tokio::spawn(async move {
        for _ in 0..2 {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = match TlsAcceptor::from(config.clone()).accept(tcp).await {
                Ok(tls) => tls,
                Err(_) => return,
            };
            counter.fetch_add(1, Ordering::SeqCst);
            if tls.get_ref().1.alpn_protocol() == Some(b"h2") {
                // 客户端应在写 H1 之前断掉并重拨
                continue;
            }
            let mut req = vec![0u8; 1024];
            let n = match tls.read(&mut req).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            assert!(req[..n].starts_with(b"GET / HTTP/1.1"));
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await;
            let _ = tls.shutdown().await;
        }
    });

    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.ca = vec![include_str!("./fixtures/https_proxy/ca.pem").to_string()];

    let id = net_create_socket();
    rust_c_net::socket::handle_tls_socket_connection_with_profile(
        id,
        "127.0.0.1".to_string(),
        port,
        "localhost".to_string(),
        profile,
        opts,
        None,
    )
    .await;

    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "profile handshake failed"
    );
    let mut alpn_buf = [0i8; 64];
    let alpn_n = unsafe { rust_c_net::net_get_alpn(id, alpn_buf.as_mut_ptr(), alpn_buf.len()) };
    assert!(alpn_n > 0, "ALPN should be reported");
    let alpn = unsafe { std::ffi::CStr::from_ptr(alpn_buf.as_ptr()) }
        .to_string_lossy()
        .to_string();
    assert_eq!(alpn, "http/1.1", "redial should negotiate h1");
    let connects = common::get_events()
        .iter()
        .filter(|e| e.id == id && e.event_type == common::EVENT_CONNECT)
        .count();
    assert_eq!(connects, 1, "redial must be transparent to the caller");

    net_resume(id);
    let req = b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n";
    unsafe { net_write(id, req.as_ptr(), req.len()) };
    let data = common::wait_for_event(id, common::EVENT_DATA, 3000)
        .await
        .expect("no response over the redialed h1 connection");
    assert!(String::from_utf8_lossy(&data.data).contains("hi"));
    assert_eq!(
        handshakes.load(Ordering::SeqCst),
        2,
        "server should see the h2 attempt and the h1 redial"
    );

    let mut buf = [0i8; 64];
    let n = unsafe {
        rust_c_net::net_get_protocol(id, buf.as_mut_ptr(), buf.len())
    };
    assert!(n > 0, "getProtocol should report the negotiated version");

    net_destroy_socket(id);
    server.abort();
}
