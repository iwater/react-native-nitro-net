//! HTTPS 代理（嵌套 TLS）的端到端测试。
//!
//! 链路：TCP → TLS#1（到代理）→ CONNECT → TLS#2（到源站）。
//! 测试里的「代理」在同一进程内实现：外层 `TlsAcceptor` 收 CONNECT、回 200，
//! 然后**在同一条流上**再起一个 `TlsAcceptor` 当源站 —— 与真实隧道等价。

mod common;

use std::ffi::CString;
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::rustls::ServerConfig;
use tokio_rustls::TlsAcceptor;

use rust_c_net::{
    net_connect_tls_with_https_proxy, net_create_socket, net_destroy_socket,
    net_get_local_address, net_init, net_is_session_reused, net_resume,
    net_secure_context_add_ca, net_secure_context_create, net_write,
};

fn server_config() -> Arc<ServerConfig> {
    let certs = rustls_pemfile::certs(&mut include_bytes!("./fixtures/https_proxy/proxy.pem").as_ref())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    // `private_key` 对 PKCS#1 / PKCS#8 / SEC1 都兼容
    let key = rustls_pemfile::private_key(&mut include_bytes!("./fixtures/https_proxy/proxy.key").as_ref())
        .unwrap()
        .unwrap();
    ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap()
        .into()
}

/// 外层 TLS 收 CONNECT → 回 200 → 在同一流上再起内层 TLS（源站）。
///
/// 所有步骤都容错：负向用例里客户端会在某一跳主动断开，服务器端不应 panic。
async fn start_nested_proxy() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let cfg = server_config();
    let handle = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut outer) = TlsAcceptor::from(cfg.clone()).accept(tcp).await else {
            return;
        };

        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match outer.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(b[0]),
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

        let Ok(mut inner) = TlsAcceptor::from(cfg).accept(outer).await else {
            return;
        };
        let mut req = vec![0u8; 4096];
        let n = match inner.read(&mut req).await {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        assert!(
            req[..n].starts_with(b"GET /ok HTTP/1.1"),
            "unexpected request: {}",
            String::from_utf8_lossy(&req[..n])
        );
        let _ = inner
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
            .await;
        let _ = inner.shutdown().await;
    });
    (port, handle)
}

/// 只含 CA 的 SecureContext（客户端证书留空）= 自定义信任锚。
fn ca_context() -> u32 {
    let ca = CString::new(include_str!("./fixtures/https_proxy/ca.pem")).unwrap();
    let sc = net_secure_context_create();
    unsafe { net_secure_context_add_ca(sc, ca.as_ptr()) };
    sc
}

#[tokio::test]
async fn nested_tls_roundtrip_over_https_proxy() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let (proxy_port, srv) = start_nested_proxy().await;
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let proxy_host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let origin_sc = ca_context();
    let proxy_sc = ca_context();

    unsafe {
        net_connect_tls_with_https_proxy(
            id,
            host.as_ptr(),
            443,
            sni.as_ptr(),
            1,
            origin_sc,
            proxy_host.as_ptr(),
            proxy_port as i32,
            std::ptr::null(),
            sni.as_ptr(),
            1,
            proxy_sc,
        )
    };

    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "nested TLS handshake failed"
    );

    // net_create_socket 建的 socket 初始是 paused（等上层 resume），不 resume 收不到 data
    net_resume(id);

    // 嵌套流的 local_addr 必须转发到底层 TCP
    let mut buf = [0i8; 256];
    unsafe { net_get_local_address(id, buf.as_mut_ptr(), buf.len()) };
    let local = unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .to_string();
    assert!(!local.is_empty(), "local address is empty");

    // 结构保证：内层握手的 `handshake_kind()` 自己写标志（#76），
    // 外层 TLS#1 即使恢复了也不会污染 origin 的 isSessionReused。
    assert!(!net_is_session_reused(id));

    let req = b"GET /ok HTTP/1.1\r\nHost: localhost\r\n\r\n";
    unsafe { net_write(id, req.as_ptr(), req.len()) };
    let data = common::wait_for_event(id, common::EVENT_DATA, 3000)
        .await
        .expect("no response");
    assert!(String::from_utf8_lossy(&data.data).contains("hi"));

    net_destroy_socket(id);
    srv.abort();
}

#[tokio::test]
async fn inner_hop_failure_while_proxy_hop_is_trusted() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let (proxy_port, srv) = start_nested_proxy().await;
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let proxy_host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let sc = ca_context();

    // 代理跳用自定义 CA（可信）；源站跳用系统根（自签必败）⇒ 错误必须是 TLS error
    unsafe {
        net_connect_tls_with_https_proxy(
            id,
            host.as_ptr(),
            443,
            sni.as_ptr(),
            1,
            0,
            proxy_host.as_ptr(),
            proxy_port as i32,
            std::ptr::null(),
            sni.as_ptr(),
            1,
            sc,
        )
    };

    let ev = common::wait_for_event(id, common::EVENT_ERROR, 3000)
        .await
        .expect("expected error");
    let msg = String::from_utf8_lossy(&ev.data);
    assert!(msg.starts_with("TLS error:"), "actual: {}", msg);

    net_destroy_socket(id);
    srv.abort();
}

#[tokio::test]
async fn outer_hop_failure_is_reported_as_proxy_tls_error() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let (proxy_port, srv) = start_nested_proxy().await;
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let proxy_host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();

    // 代理跳用系统根（自签必败）、源站跳关校验 ⇒ 错误必须是 Proxy TLS error
    unsafe {
        net_connect_tls_with_https_proxy(
            id,
            host.as_ptr(),
            443,
            sni.as_ptr(),
            0,
            0,
            proxy_host.as_ptr(),
            proxy_port as i32,
            std::ptr::null(),
            sni.as_ptr(),
            1,
            0,
        )
    };

    let ev = common::wait_for_event(id, common::EVENT_ERROR, 3000)
        .await
        .expect("expected error");
    let msg = String::from_utf8_lossy(&ev.data);
    assert!(msg.starts_with("Proxy TLS error:"), "actual: {}", msg);

    net_destroy_socket(id);
    srv.abort();
}
