//! #84：服务端回选 ALPN 的端到端判据。
//!
//! 走的是**真 FFI 链路**（`net_secure_context_set_alpn` → `SecureContext::get_server_config`
//! → rustls 服务端 → 已 accept 连接上的 `net_get_alpn`），不是「rustls 自己能协商」这种上游
//! 事实 —— 后者本来就没坏，坏的是我们从不给 `ServerConfig` 设 `alpn_protocols`。
//!
//! 客户端故意用测试自带的 rustls（不经本库）：本库**默认 rustls 客户端至今不提供 ALPN**
//! （登记为 #84 的残留），拿它当客户端会把「客户端没发」误读成「服务端没选」。
//! 参照系（node v22.11 实测）：`https.createServer({})` 对 offer `[h2, http/1.1]` 的客户端
//! 回 `http/1.1`；只 offer 无交集协议时握手直接失败（alert 120 no_application_protocol）。

use rust_c_net::{
    net_create_secure_context, net_create_server, net_get_alpn, net_get_server_local_address,
    net_listen_tls, net_secure_context_set_alpn, net_secure_context_set_cert_key,
};
use std::ffi::{CStr, CString};
use std::net::{SocketAddr, TcpStream};
use std::os::raw::c_char;
use std::ptr;
use std::sync::Arc;
use std::time::Duration;

mod common;
use common::{init_test_env, wait_for_event, EVENT_CONNECTION};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/https_proxy/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("读夹具失败 {}: {}", path, e))
}

fn pem(name: &str) -> CString {
    CString::new(String::from_utf8(fixture(name)).unwrap()).unwrap()
}

/// node 的线缆形态：每项 `1 字节长度 + 内容`（与 JS 侧 `convertALPNProtocols` 同形）。
fn alpn_wire(list: &[&str]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in list {
        out.push(p.len() as u8);
        out.extend_from_slice(p.as_bytes());
    }
    out
}

/// 监听地址是原生直接给的 `"ip:port"` 文本（**不是** JSON，见 `ffi.rs` 的
/// `net_get_server_local_address`），#74 之后默认是 `::` 双栈，所以端口按「最后一个冒号」取。
fn listener_port(server_id: u32) -> u16 {
    for _ in 0..80 {
        let mut buf = [0i8; 256];
        let len = unsafe { net_get_server_local_address(server_id, buf.as_mut_ptr(), buf.len()) };
        if len > 0 {
            let addr = unsafe { CStr::from_ptr(buf.as_ptr()) }.to_string_lossy().to_string();
            if let Ok(port) = addr.rsplit(':').next().unwrap_or("").parse::<u16>() {
                return port;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    panic!("拿不到监听端口");
}

/// 测试自带的 rustls 客户端：在 `std::net` 上手动泵（不经本库，所以能自由设 ALPN）。
fn client_handshake(port: u16, offer: Vec<Vec<u8>>) -> Result<Option<Vec<u8>>, String> {
    let ca = fixture("ca.pem");
    let mut roots = rustls::RootCertStore::empty();
    let mut cur = std::io::Cursor::new(&ca[..]);
    for cert in rustls_pemfile::certs(&mut cur).filter_map(|r| r.ok()) {
        roots.add(cert).map_err(|e| format!("加根失败: {}", e))?;
    }
    let mut config = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = offer;

    let addr: SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();
    let mut sock = TcpStream::connect(addr).map_err(|e| format!("connect: {}", e))?;
    sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    sock.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
    let name = rustls::pki_types::ServerName::try_from("localhost".to_string()).unwrap();
    let mut conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();

    for _ in 0..300 {
        conn.write_tls(&mut sock).map_err(|e| format!("write_tls: {}", e))?;
        if !conn.is_handshaking() {
            return Ok(conn.alpn_protocol().map(|p| p.to_vec()));
        }
        match conn.read_tls(&mut sock) {
            Ok(0) => return Err("对端在握手完成前关闭".into()),
            Ok(_) => {
                conn.process_new_packets()
                    .map_err(|e| format!("handshake: {}", e))?;
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            Err(e) => return Err(format!("read_tls: {}", e)),
        }
    }
    Err("握手未在预算内完成".into())
}

async fn start_server(alpn: Option<Vec<&str>>) -> (u32, u16) {
    init_test_env();
    // 事件回调不是 init_test_env 装的（它只起 logger 与 ring provider），
    // 少了这一步 `get_events()` 永远是空 —— 判据会退化成「什么都没观测到」。
    unsafe { rust_c_net::net_init(Some(common::mock_callback), ptr::null_mut()) };
    let cert = pem("proxy.pem");
    let key = pem("proxy.key");
    let sc = unsafe { net_create_secure_context(ptr::null(), ptr::null(), ptr::null()) };
    unsafe { net_secure_context_set_cert_key(sc, cert.as_ptr(), key.as_ptr(), ptr::null()) };
    if let Some(list) = alpn {
        let wire = alpn_wire(&list);
        unsafe { net_secure_context_set_alpn(sc, wire.as_ptr(), wire.len()) };
    }
    let server = unsafe { net_create_server() };
    unsafe { net_listen_tls(server, 0, 128, false, false, sc, ptr::null()) };
    wait_for_event(server, EVENT_CONNECTION, 3000).await;
    let port = listener_port(server);
    (server, port)
}

async fn accepted_ids(server_id: u32) -> Vec<u32> {
    // 每 accept 一条连接，监听器会发一条 data=client_id 的 EVENT_CONNECTION。
    let mut ids = Vec::new();
    for _ in 0..20 {
        let batch = common::get_events()
            .into_iter()
            .filter(|e| e.id == server_id && e.event_type == EVENT_CONNECTION)
            .filter_map(|e| String::from_utf8(e.data).ok())
            .filter_map(|s| s.parse::<u32>().ok())
            .collect::<Vec<u32>>();
        if !batch.is_empty() {
            ids.extend(batch);
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ids
}

/// 已 accept 的服务端连接上，本库记下的 alpn（`net_get_alpn`）。
fn server_side_alpn(client_id: u32) -> Option<String> {
    let mut buf = vec![0u8; 128];
    let len = unsafe { net_get_alpn(client_id, buf.as_mut_ptr() as *mut c_char, buf.len()) };
    if len <= 0 {
        return None;
    }
    let s = unsafe { CStr::from_ptr(buf.as_ptr() as *const c_char) }.to_str().ok()?;
    if s.is_empty() {
        return None;
    }
    Some(s.to_string())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_selects_http_1_1_when_client_offers_h2_and_http_1_1() {
    let (server, port) = start_server(Some(vec!["http/1.1"])).await;
    let negotiated = client_handshake(port, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .expect("握手应当成功");
    assert_eq!(negotiated.as_deref(), Some(&b"http/1.1"[..]));

    let ids = accepted_ids(server).await;
    assert!(
        !ids.is_empty(),
        "服务端应当已 accept 一条连接（server={}，原始事件={:?}）",
        server,
        common::get_events()
            .iter()
            .map(|e| (e.id, e.event_type, String::from_utf8_lossy(&e.data).to_string()))
            .collect::<Vec<_>>()
    );
    let seen: Vec<Option<String>> = ids.iter().map(|id| server_side_alpn(*id)).collect();
    assert!(
        seen.iter().any(|v| v.as_deref() == Some("http/1.1")),
        "已 accept 连接的 net_get_alpn 应当报 http/1.1，实际 {:?}",
        seen
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_honours_its_own_preference_order() {
    // 服务端给 [h2, http/1.1]：客户端只要 http/1.1 ⇒ 回 http/1.1；
    // 客户端给 [h2, http/1.1] ⇒ 按**服务端**偏好回 h2（node 实测 J/K 两格同形）。
    let (_server, port) = start_server(Some(vec!["h2", "http/1.1"])).await;
    let one = client_handshake(port, vec![b"http/1.1".to_vec()]).expect("应当成功");
    assert_eq!(one.as_deref(), Some(&b"http/1.1"[..]));
    let two = client_handshake(port, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).expect("应当成功");
    assert_eq!(two.as_deref(), Some(&b"h2"[..]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_overlap_fails_the_handshake() {
    // node 实测 B：服务端只配 http/1.1、客户端只 offer h2 ⇒ alert no_application_protocol。
    let (_server, port) = start_server(Some(vec!["http/1.1"])).await;
    let err = client_handshake(port, vec![b"h2".to_vec()])
        .err()
        .expect("无交集时握手必须失败");
    println!("无交集握手错误: {}", err);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_without_alpn_negotiates_nothing() {
    // 不设 ALPN 的既有行为必须保持：握手成功、协商为空（node 实测 E 同形）。
    let (server, port) = start_server(None).await;
    let negotiated = client_handshake(port, vec![b"h2".to_vec(), b"http/1.1".to_vec()])
        .expect("不设 ALPN 时握手仍应成功");
    assert_eq!(negotiated, None);
    let ids = accepted_ids(server).await;
    let seen: Vec<Option<String>> = ids.iter().map(|id| server_side_alpn(*id)).collect();
    assert!(
        seen.iter().all(|v| v.is_none()),
        "未配置 ALPN 时服务端不该报协议，实际 {:?}",
        seen
    );
}

#[test]
fn alpn_wire_parser_stops_on_malformed_input() {
    use rust_c_net::context::parse_alpn_wire;
    assert_eq!(parse_alpn_wire(&[]), Vec::<Vec<u8>>::new());
    assert_eq!(
        parse_alpn_wire(&[8, b'h', b't', b't', b'p', b'/', b'1', b'.', b'1']),
        vec![b"http/1.1".to_vec()]
    );
    // 长度 0 的项与越界项：停住、不 panic（输入校验在 JS 侧按 node 做过）。
    assert_eq!(parse_alpn_wire(&[0]), Vec::<Vec<u8>>::new());
    assert_eq!(parse_alpn_wire(&[5, b'a']), Vec::<Vec<u8>>::new());
    assert_eq!(parse_alpn_wire(&[2, b'h', b'2', 3, b'x']), vec![b"h2".to_vec()]);
}
