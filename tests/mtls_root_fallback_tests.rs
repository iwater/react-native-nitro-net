//! 只配了 `cert/key`、没有 `ca` 的客户端上下文必须回退**系统根库**。
//!
//! Node 的语义是「`ca` 缺省 = 系统默认 CA，显式给了才替换」。本包此前把空的
//! `SecureContext` 根库原样交给 `LazyVerifier`，于是这类 mTLS 客户端在默认校验下
//! 直接报 `No root certificates available for verification`，连证书链都没验。
//!
//! 这条用 fixture 自签证书做服务端：客户端用系统根**一定**验不过，所以判据不是
//! 「连接成功」，而是**错误类型**——修复后应变成证书链错误（UnknownIssuer），
//! 而不是「没有根证书」。

mod common;

use std::ffi::{CStr, CString};
use std::ptr;

use rust_c_net::{
    net_connect_tls_with_context, net_create_secure_context, net_create_server,
    net_create_socket, net_destroy_server, net_destroy_socket, net_get_server_local_address,
    net_init, net_listen_tls,
};

#[tokio::test]
async fn client_cert_without_ca_falls_back_to_system_roots() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), std::ptr::null_mut()) };

    let cert_pem = include_str!("./fixtures/https_proxy/proxy.pem");
    let key_pem = include_str!("./fixtures/https_proxy/proxy.key");
    let cert = CString::new(cert_pem).unwrap();
    let key = CString::new(key_pem).unwrap();

    // 服务端：自签（CA:TRUE）证书，客户端用系统根一定不信任
    let server_sc = unsafe { net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, server_sc, std::ptr::null());
    assert!(
        common::wait_for_event(server_id, common::EVENT_CONNECTION, 1000)
            .await
            .is_some(),
        "TLS server failed to listen"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()) };
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .to_string();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    // 客户端上下文：只有 cert/key，**没有 ca**
    let client_sc = unsafe { net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    unsafe {
        net_connect_tls_with_context(id, host.as_ptr(), port as i32, sni.as_ptr(), 1, client_sc)
    };

    let ev = common::wait_for_event(id, common::EVENT_ERROR, 3000)
        .await
        .expect("expected a verification error");
    let msg = String::from_utf8_lossy(&ev.data).to_string();

    assert!(
        !msg.contains("No root certificates available"),
        "空根库没有回退系统根：{}",
        msg
    );
    assert!(
        msg.contains("UnknownIssuer") || msg.to_lowercase().contains("certificate"),
        "应为证书链校验失败（系统根不信任 fixture），实际: {}",
        msg
    );

    net_destroy_socket(id);
    net_destroy_server(server_id);
}
