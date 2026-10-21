//! impersonate + https 代理：TCP → rustls TLS#1 → CONNECT → btls TLS#2。
//!
//! 外层（代理跳）用 rustls + proxyTls 的 SecureContext；源站仍用 Chrome profile
//! 的 BoringSSL。H1 与 H2 各一条端到端用例。

#![cfg(feature = "impersonate")]

mod common;

use std::ffi::CString;
use std::sync::Arc;

use bytes::Bytes;
use http2::server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use rust_c_net::h2_session::{self, SessionCommand};
use rust_c_net::impersonate::{parse_options, parse_profile, TlsOptions};
use rust_c_net::socket::{ProxyConfig, ProxyTlsConfig};
use rust_c_net::{net_secure_context_add_ca, net_secure_context_create};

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
    config.alpn_protocols = alpn.iter().map(|proto| proto.to_vec()).collect();
    Arc::new(config)
}

fn ca_context() -> u32 {
    let ca = CString::new(include_str!("./fixtures/https_proxy/ca.pem")).unwrap();
    let sc = net_secure_context_create();
    unsafe { net_secure_context_add_ca(sc, ca.as_ptr()) };
    sc
}

fn origin_options() -> TlsOptions {
    let mut opts = parse_options(None).unwrap();
    opts.ca = vec![include_str!("./fixtures/https_proxy/ca.pem").to_string()];
    opts
}

fn proxy_config(port: u16) -> ProxyConfig {
    ProxyConfig::HttpsConnect {
        host: "127.0.0.1".to_string(),
        port,
        authorization: None,
        tls: ProxyTlsConfig {
            server_name: "localhost".to_string(),
            reject_unauthorized: true,
            secure_context_id: Some(ca_context()),
        },
    }
}

/// 外层 TLS 收 CONNECT，回 200，再在同一流上做内层 TLS（ALPN 由参数决定）。
async fn start_proxy(inner_alpn: &'static [&'static [u8]]) -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let outer_cfg = server_config(&[]);
    let inner_cfg = server_config(inner_alpn);
    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut outer) = TlsAcceptor::from(outer_cfg).accept(tcp).await else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match outer.read(&mut byte).await {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(byte[0]),
            }
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("CONNECT 127.0.0.1:443 HTTP/1.1"),
            "unexpected CONNECT: {}",
            String::from_utf8_lossy(&head)
        );
        if outer
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let Ok(inner) = TlsAcceptor::from(inner_cfg).accept(outer).await else {
            return;
        };
        if inner_alpn.iter().any(|proto| *proto == b"h2") {
            let Ok(mut connection) = server::handshake(inner).await else {
                return;
            };
            if let Some(Ok((request, mut respond))) = connection.accept().await {
                let mut body = request.into_body();
                while let Some(chunk) = body.data().await {
                    if chunk.is_err() {
                        break;
                    }
                }
                let response = http::Response::builder().status(200).body(()).unwrap();
                if let Ok(mut send) = respond.send_response(response, false) {
                    let _ = send.send_data(Bytes::from_static(b"h2-via-proxy"), true);
                }
                while connection.accept().await.is_some() {}
            }
        } else {
            let mut inner = inner;
            let mut request = vec![0u8; 4096];
            let n = match inner.read(&mut request).await {
                Ok(0) | Err(_) => return,
                Ok(n) => n,
            };
            assert!(
                request[..n].starts_with(b"GET /ok HTTP/1.1"),
                "unexpected request: {}",
                String::from_utf8_lossy(&request[..n])
            );
            let _ = inner
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await;
            let _ = inner.shutdown().await;
        }
    });
    (port, handle)
}

#[tokio::test]
async fn h1_over_https_proxy_with_chrome_profile() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { rust_c_net::net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let (proxy_port, proxy_task) = start_proxy(&[b"http/1.1"]).await;
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let id = rust_c_net::net_create_socket();

    let proxy = proxy_config(proxy_port);
    rust_c_net::socket::handle_tls_socket_connection_with_profile(
        id,
        "127.0.0.1".to_string(),
        443,
        "localhost".to_string(),
        profile,
        origin_options(),
        Some(proxy),
    )
    .await;

    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "impersonated H1 over https proxy failed"
    );
    let mut alpn = [0i8; 64];
    let n = unsafe { rust_c_net::net_get_alpn(id, alpn.as_mut_ptr(), alpn.len()) };
    assert!(n > 0);
    assert_eq!(
        unsafe { std::ffi::CStr::from_ptr(alpn.as_ptr()) }
            .to_str()
            .unwrap(),
        "http/1.1"
    );

    rust_c_net::net_resume(id);
    let request = b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n";
    unsafe { rust_c_net::net_write(id, request.as_ptr(), request.len()) };
    let data = common::wait_for_event(id, common::EVENT_DATA, 3000)
        .await
        .expect("no response through the nested proxy");
    assert!(String::from_utf8_lossy(&data.data).contains("hi"));

    rust_c_net::net_destroy_socket(id);
    proxy_task.abort();
}

#[tokio::test]
async fn h2_over_https_proxy_with_chrome_profile() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { rust_c_net::net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let (proxy_port, proxy_task) = start_proxy(&[b"h2"]).await;
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let id = h2_session::create_session();
    let proxy = proxy_config(proxy_port);

    tokio::spawn(h2_session::run_session(
        id,
        "127.0.0.1".to_string(),
        443,
        "localhost".to_string(),
        profile,
        origin_options(),
        Some(proxy),
    ));

    common::wait_for_event(id, common::EVENT_H2_READY, 5000)
        .await
        .expect("h2 session over https proxy should be ready");
    assert!(h2_session::dispatch(
        id,
        SessionCommand::Request {
            request_id: 1,
            json: serde_json::json!({
                "method": "GET",
                "scheme": "https",
                "authority": "localhost",
                "path": "/",
                "headers": [["user-agent", "probe"]],
                "endStream": true,
            })
            .to_string(),
        },
    ));

    common::wait_for_event(id, common::EVENT_H2_END, 5000)
        .await
        .expect("h2 response end");
    let data: Vec<u8> = common::get_events()
        .into_iter()
        .filter(|event| event.id == id && event.event_type == common::EVENT_H2_DATA)
        .flat_map(|event| event.data[4..].to_vec())
        .collect();
    assert_eq!(data, b"h2-via-proxy");

    h2_session::destroy_session(id);
    proxy_task.abort();
}
