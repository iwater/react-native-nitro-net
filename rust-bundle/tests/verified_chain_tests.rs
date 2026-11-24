//! #75：默认 rustls 路径的**已验证链**（node 的 `getPeerCertificate(true)` 形状）。
//!
//! 走真实 FFI 连接路径：per-layer 的单测证明不了 verifier 真的被接到那条握手上
//! （本仓反复吃过这个亏，见 `docs/m3_implementation_plan.md` 的「分层测试 ≠ 原生路径」）。
//!
//! 夹具：`fixtures/https_proxy/origin.pem` 是由 `ca.pem` 签发的**单张叶证书**
//! （服务端不下发根，正是 TLS 的常态）。node 在这种情况下会把根从信任库里补出来；
//! 判据因此是「链有几级 + 最后一级是不是那张根」。

mod common;

use std::ffi::{CStr, CString};
use std::ptr;

use rust_c_net::{
    net_connect_tls_with_context, net_create_secure_context, net_create_server, net_create_socket,
    net_get_peer_certificate_json, net_get_server_local_address, net_init, net_listen_tls,
    net_secure_context_add_ca,
};

const LEAF_PEM: &str = include_str!("./fixtures/https_proxy/origin.pem");
const LEAF_KEY: &str = include_str!("./fixtures/https_proxy/origin.key");
const CA_PEM: &str = include_str!("./fixtures/https_proxy/ca.pem");

/// 起一个**只下发叶证书**的 TLS 服务端，返回监听端口。
async fn leaf_only_server() -> u16 {
    let cert = CString::new(LEAF_PEM).unwrap();
    let key = CString::new(LEAF_KEY).unwrap();
    let server_sc =
        unsafe { net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, server_sc, std::ptr::null());
    assert!(
        common::wait_for_event(server_id, common::EVENT_CONNECTION, 1000)
            .await
            .is_some(),
        "TLS 服务端没能开始监听"
    );
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()) };
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .to_string();
    addr.rsplit(':').next().unwrap().parse().unwrap()
}

fn connect_with_ca(port: u16, ca_pem: Option<&str>, reject_unauthorized: i32) -> u32 {
    let client_sc =
        unsafe { net_create_secure_context(ptr::null(), ptr::null(), ptr::null()) };
    if let Some(ca) = ca_pem {
        let ca = CString::new(ca).unwrap();
        unsafe { net_secure_context_add_ca(client_sc, ca.as_ptr()) };
    }
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    unsafe {
        net_connect_tls_with_context(
            id,
            host.as_ptr(),
            port as i32,
            sni.as_ptr(),
            reject_unauthorized,
            client_sc,
        )
    };
    id
}

fn peer_chain_json(id: u32) -> serde_json::Value {
    let mut buf = vec![0i8; 262_144];
    let len =
        unsafe { net_get_peer_certificate_json(id, buf.as_mut_ptr(), buf.len()) };
    let text = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    assert!(len > 0 && text.starts_with('['), "证书 JSON 缺失: len={len}");
    serde_json::from_str(&text).expect("证书 JSON 可解析")
}

/// 正判据：信任库里有签发根 ⇒ 链变成**叶 + 根**（改动前只有一级）。
#[tokio::test]
async fn verified_chain_completes_the_root_on_the_rustls_path() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), ptr::null_mut()) };

    let port = leaf_only_server().await;
    let id = connect_with_ca(port, Some(CA_PEM), 1);
    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "带正确 ca 的握手应当成功"
    );

    let chain = peer_chain_json(id);
    let arr = chain.as_array().expect("链是数组");
    assert_eq!(arr.len(), 2, "应当补出根，实际: {chain}");
    assert_eq!(arr[0]["subject"]["CN"], "localhost", "第一级是叶");
    assert_eq!(arr[1]["subject"]["CN"], "Test Proxy CA", "最后一级是补出来的根");
    assert_eq!(arr[1]["issuer"]["CN"], "Test Proxy CA", "根是自签名");
    // #77：叶有 SAN ⇒ 键存在；根**没有任何扩展** ⇒ 键整个不出现（node 实测形状，
    // 以前我们恒给空串，链上条目比 node 多一个键）。
    assert!(
        arr[0].get("subjectaltname").is_some(),
        "有 SAN 的叶证书必须带 subjectaltname: {chain}"
    );
    assert!(
        arr[1].get("subjectaltname").is_none(),
        "无 SAN 的根不应出现 subjectaltname 键（node 形状）: {chain}"
    );
    // 叶的 issuerCertificate 应当指向根（JS 侧按 detailed 组装时靠 DN 相等串联）
    assert_eq!(arr[0]["issuer"]["CN"], "Test Proxy CA");

    unsafe { rust_c_net::net_destroy_socket(id) };
}

/// 反证（回落判据）：根**不在**信任库里 ⇒ 校验没过 ⇒ 只能给对端下发的那一级。
/// node 也是这个规则（#64 实测：校验失败时不补根）。
#[tokio::test]
async fn verification_failure_falls_back_to_the_peer_chain() {
    let _guard = common::begin_event_test();
    common::init_test_env();
    unsafe { net_init(Some(common::mock_callback), ptr::null_mut()) };

    let port = leaf_only_server().await;
    // 拿叶证书自己当信任锚：DN 关系接不上 ⇒ 补不出根，且校验必然失败
    let id = connect_with_ca(port, Some(LEAF_PEM), 0);
    assert!(
        common::wait_for_event(id, common::EVENT_CONNECT, 3000)
            .await
            .is_some(),
        "reject_unauthorized=0 时连接应当建立（校验失败但被容忍）"
    );

    let chain = peer_chain_json(id);
    let arr = chain.as_array().expect("链是数组");
    assert_eq!(
        arr.len(),
        1,
        "校验没过就不该假装补出了根，实际: {chain}"
    );
    assert_eq!(arr[0]["subject"]["CN"], "localhost");

    unsafe { rust_c_net::net_destroy_socket(id) };
}
