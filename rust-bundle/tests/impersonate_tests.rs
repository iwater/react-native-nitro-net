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
fn parses_the_http2_section() {
    let profile = parse_profile(PROFILE_JSON).expect("profile should parse");
    let h2 = profile.http2.as_ref().expect("http2 section should be parsed");
    assert_eq!(
        h2.settings
            .iter()
            .map(|s| (s.id, s.value))
            .collect::<Vec<_>>(),
        vec![(1, 65_536), (2, 0), (4, 6_291_456), (6, 262_144)]
    );
    assert_eq!(h2.settings_order, vec![1, 2, 4, 6]);
    assert_eq!(h2.window_update, 15_663_105);
    assert_eq!(
        h2.pseudo_header_order,
        vec![":method", ":authority", ":scheme", ":path"]
    );
}

#[test]
fn rejects_http2_order_that_does_not_cover_every_setting() {
    let json = PROFILE_JSON.replace(
        "\"settingsOrder\": [1, 2, 4, 6]",
        "\"settingsOrder\": [1, 2, 4]",
    );
    let err = parse_profile(&json).expect_err("must reject incomplete settingsOrder");
    assert!(err.contains("settingsOrder"), "unexpected error: {err}");
}

#[test]
fn rejects_non_chrome_pseudo_header_order() {
    let json = PROFILE_JSON.replace(
        "\":method\", \":authority\", \":scheme\", \":path\"",
        "\":method\", \":scheme\", \":authority\", \":path\"",
    );
    let err = parse_profile(&json).expect_err("must reject non-Chrome pseudo order");
    assert!(err.contains("pseudo"), "unexpected error: {err}");
}

#[test]
fn rejects_zero_window_update() {
    let json = PROFILE_JSON.replace("\"windowUpdate\": 15663105", "\"windowUpdate\": 0");
    let err = parse_profile(&json).expect_err("must reject zero window update");
    assert!(err.contains("windowUpdate"), "unexpected error: {err}");
}

#[test]
fn rejects_alps_payload_that_disagrees_with_settings() {
    // 改 settings 但保留旧 payload：两份数据漂移，必须拒绝
    let json = PROFILE_JSON.replace(
        "{ \"id\": 6, \"value\": 262144 }",
        "{ \"id\": 6, \"value\": 131072 }",
    );
    let err = parse_profile(&json).expect_err("must reject drifted ALPS payload");
    assert!(err.contains("settings"), "unexpected error: {err}");
}

#[test]
fn profile_without_http2_still_parses_for_h1() {
    let mut value: serde_json::Value = serde_json::from_str(PROFILE_JSON).unwrap();
    value.as_object_mut().unwrap().remove("http2");
    let profile = parse_profile(&value.to_string()).expect("h1-only profile should parse");
    assert!(profile.http2.is_none());
    build_ssl(
        &profile,
        &parse_options(None).unwrap(),
        "example.com",
        1,
        rust_c_net::impersonate::KeylogSink::Socket,
        None,
        None,
    )
    .expect("h1-only profile must still build an SSL object");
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
    build_ssl(&profile, &opts, "example.com", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).expect("build_ssl should accept the profile");

    let mut no_verify = opts.clone();
    no_verify.reject_unauthorized = false;
    build_ssl(&profile, &no_verify, "example.com", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).expect("rejectUnauthorized=false should build");

    let mut h1_only = opts.clone();
    h1_only.force_http1 = true;
    build_ssl(&profile, &h1_only, "example.com", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).expect("force_http1 should build");
}

#[test]
fn surfaces_invalid_fingerprint_values() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.force_http1 = false;

    let mut broken = profile.clone();
    broken.tls.cipher_list = "NOT-A-CIPHER".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).is_err(),
        "invalid cipher list must fail"
    );

    let mut broken = profile;
    broken.tls.curves_list = "NOT-A-CURVE".to_string();
    assert!(
        build_ssl(&broken, &opts, "example.com", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).is_err(),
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

// ---------------------------------------------------------------------------
// Task 5：ClientHello 与 M0b 参考逐项比对（验收 A）
// ---------------------------------------------------------------------------

struct CapturedHello {
    ciphers: Vec<u16>,
    ext_types: Vec<u16>,
    ext: std::collections::HashMap<u16, Vec<u8>>,
    groups: Vec<u16>,
    sigalgs: Vec<u16>,
    alpn: Vec<String>,
}

fn is_grease(value: u16) -> bool {
    value & 0x0f0f == 0x0a0a
}

fn non_grease(values: &[u16]) -> Vec<u16> {
    values.iter().copied().filter(|v| !is_grease(*v)).collect()
}

fn parse_client_hello(data: &[u8]) -> CapturedHello {
    assert_eq!(data[0], 22, "not a handshake record");
    let record_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    let hs = &data[5..5 + record_len];
    assert_eq!(hs[0], 1, "not a ClientHello");
    let mut p = 4;
    p += 2 + 32; // legacy_version + random
    let session_id = hs[p] as usize;
    p += 1 + session_id;
    let cipher_len = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let ciphers = (0..cipher_len / 2)
        .map(|i| u16::from_be_bytes([hs[p + 2 * i], hs[p + 2 * i + 1]]))
        .collect::<Vec<_>>();
    p += cipher_len;
    let compression_len = hs[p] as usize;
    p += 1 + compression_len;
    let ext_total = u16::from_be_bytes([hs[p], hs[p + 1]]) as usize;
    p += 2;
    let end = p + ext_total;

    let mut ext_types = Vec::new();
    let mut ext = std::collections::HashMap::new();
    while p + 4 <= end {
        let ty = u16::from_be_bytes([hs[p], hs[p + 1]]);
        let len = u16::from_be_bytes([hs[p + 2], hs[p + 3]]) as usize;
        let body = hs[p + 4..p + 4 + len].to_vec();
        ext_types.push(ty);
        ext.insert(ty, body);
        p += 4 + len;
    }

    fn u16_list(body: &[u8]) -> Vec<u16> {
        let len = u16::from_be_bytes([body[0], body[1]]) as usize;
        (0..len / 2)
            .map(|i| u16::from_be_bytes([body[2 + 2 * i], body[3 + 2 * i]]))
            .collect()
    }
    let groups = ext.get(&10).map(|b| u16_list(b)).unwrap_or_default();
    let sigalgs = ext.get(&13).map(|b| u16_list(b)).unwrap_or_default();
    let alpn = ext
        .get(&16)
        .map(|b| {
            let mut out = Vec::new();
            let mut q = 2;
            while q < b.len() {
                let len = b[q] as usize;
                out.push(String::from_utf8_lossy(&b[q + 1..q + 1 + len]).to_string());
                q += 1 + len;
            }
            out
        })
        .unwrap_or_default();

    CapturedHello {
        ciphers,
        ext_types,
        ext,
        groups,
        sigalgs,
        alpn,
    }
}

async fn capture_hello(profile: &rust_c_net::impersonate::TlsProfile) -> Vec<u8> {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let capture = tokio::spawn(async move {
        let (mut tcp, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 8192];
        let n = tcp.read(&mut buf).await.unwrap();
        buf.truncate(n);
        buf
    });

    let opts = parse_options(None).unwrap();
    let ssl = build_ssl(profile, &opts, "localhost", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None).unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
    // 服务端只读不答，握手必然失败；我们只关心它发出的首个 ClientHello
    let _ = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        std::pin::Pin::new(&mut stream).connect(),
    )
    .await;
    capture.await.unwrap()
}

#[tokio::test]
async fn client_hello_matches_the_captured_chrome_reference() {
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let hello = parse_client_hello(&capture_hello(&profile).await);

    // 15 个非 GREASE cipher，顺序与抓包一致（TLS1.3 三项由 BoringSSL 固定）
    let expected_ciphers: Vec<u16> = vec![
        0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014,
        0x009c, 0x009d, 0x002f, 0x0035,
    ];
    assert_eq!(non_grease(&hello.ciphers), expected_ciphers, "cipher list/order");

    // 16 个扩展的集合（顺序受 permute/GREASE 影响，不比顺序）；0xca34 不应出现
    let mut ext_set = non_grease(&hello.ext_types);
    ext_set.sort_unstable();
    ext_set.dedup();
    let expected_ext: Vec<u16> = vec![
        0x0000, 0x0005, 0x000a, 0x000b, 0x000d, 0x0010, 0x0012, 0x0017, 0x001b, 0x0023, 0x002b,
        0x002d, 0x0033, 0x44cd, 0xfe0d, 0xff01,
    ];
    assert_eq!(ext_set, expected_ext, "extension set");
    assert!(!hello.ext.contains_key(&0xca34), "trust_anchors must not be sent");

    // groups / sigalgs / ALPN
    assert_eq!(
        non_grease(&hello.groups),
        vec![0x11ec, 0x001d, 0x0017, 0x0018],
        "supported groups"
    );
    assert_eq!(
        non_grease(&hello.sigalgs),
        vec![
            0x0904, 0x0905, 0x0906, 0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806,
            0x0601
        ],
        "signature algorithms"
    );
    assert_eq!(hello.alpn, vec!["h2", "http/1.1"], "ALPN");

    // ALPS 只带协议名 h2；证书压缩只含 brotli
    assert_eq!(
        hello.ext.get(&0x44cd).map(Vec::as_slice),
        Some(&[0x00, 0x03, 0x02, b'h', b'2'][..]),
        "ALPS extension payload"
    );
    assert_eq!(
        hello.ext.get(&0x1b).map(Vec::as_slice),
        Some(&[0x02, 0x00, 0x02][..]),
        "certificate compression payload"
    );
    assert!(hello.ext.contains_key(&0xfe0d), "ECH grease must be present");
}


/// T1：profile（btls）连接上的 socket 选项必须真的落到 TCP 上。
///
/// 之前 `NetWriteHalf::BtlsClient` 走 `tokio::io::split`，`WriteHalf` 拿不到底层
/// `TcpStream` ⇒ `with_tcp_stream()` 返回 None ⇒ `setNoDelay`/`setKeepAlive`/`set_linger`
/// 在 impersonated 连接上**静默失效**（reset 退化成优雅关闭）。
/// 现在改用 `SharedBtlsStream`（`SslStream::get_ref()` 可穿透），判据是：**在这一层
/// 设了之后立刻读回**，三个值都必须变。
#[tokio::test]
async fn btls_write_half_reaches_the_tcp_stream() {
    use rust_c_net::stream::NetStream;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { listener.accept().await });

    let profile = parse_profile(PROFILE_JSON).unwrap();
    let opts = parse_options(None).unwrap();
    let ssl = build_ssl(&profile, &opts, "localhost", 1, rust_c_net::impersonate::KeylogSink::Socket, None, None)
        .unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    // 不需要完成握手：只验证 split 之后写半边仍能拿到底层 TCP 并作用选项。
    let stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
    let (_read, write) =
        NetStream::BtlsClient(rust_c_net::stream::SharedBtlsStream::new(stream)).into_split();

    let observed = write.with_tcp_stream(|tcp| {
        tcp.set_nodelay(true).unwrap();
        let sock = socket2::SockRef::from(tcp);
        let nodelay = sock.nodelay().unwrap();
        sock.set_keepalive(true).unwrap();
        let keepalive = sock.keepalive().unwrap();
        sock.set_linger(Some(std::time::Duration::from_secs(0))).unwrap();
        let linger = sock.linger().unwrap();
        (nodelay, keepalive, linger)
    });

    let (nodelay, keepalive, linger) =
        observed.expect("btls 变体的 with_tcp_stream 不能再返回 None");
    assert!(nodelay, "set_nodelay 之后 getsockopt(TCP_NODELAY) 必须为真");
    assert!(keepalive, "set_keepalive 之后 getsockopt(SO_KEEPALIVE) 必须为真");
    assert_eq!(
        linger,
        Some(std::time::Duration::from_secs(0)),
        "set_linger(0) 之后 getsockopt(SO_LINGER) 必须读回 0（reset 依赖它）"
    );
    accept.abort();
}

const CA_PEM: &str = include_str!("./fixtures/https_proxy/ca.pem");
const LEAF_PEM: &str = include_str!("./fixtures/https_proxy/proxy.pem");
const LEAF_KEY: &str = include_str!("./fixtures/https_proxy/proxy.key");

/// 起一个只发**叶证书**的本地 TLS 服务端（`SslAcceptor` 只装一张 cert）。
async fn spawn_leaf_server() -> (u16, tokio::task::JoinHandle<()>) {
    use btls::pkey::PKey;
    use btls::ssl::{Ssl, SslAcceptor, SslMethod};
    use btls::x509::X509;
    use std::pin::Pin;
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls()).unwrap();
        acceptor
            .set_certificate(&X509::from_pem(LEAF_PEM.as_bytes()).unwrap())
            .unwrap();
        acceptor
            .set_private_key(&PKey::private_key_from_pem(LEAF_KEY.as_bytes()).unwrap())
            .unwrap();
        let acceptor = acceptor.build();
        let ssl = Ssl::new(acceptor.context()).unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
        let _ = Pin::new(&mut stream).accept().await;
        let mut buf = [0u8; 1];
        let _ = stream.read(&mut buf).await;
    });
    (port, server)
}

/// 跑一次握手，返回 `build_ssl` 捕获的已验证链（没有则 None）与原始校验错误码/深度。
async fn capture_verified_chain(
    ca: Option<&str>,
    reject_unauthorized: bool,
) -> (Option<Vec<Vec<u8>>>, Option<(i32, u32)>) {
    use rust_c_net::impersonate::{KeylogSink, TlsCaptureSink};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    let (port, server) = spawn_leaf_server().await;

    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.reject_unauthorized = reject_unauthorized;
    if let Some(ca) = ca {
        opts.ca = vec![ca.to_string()];
    }
    let sink: TlsCaptureSink = Arc::new(Mutex::new(Default::default()));
    let ssl = build_ssl(
        &profile,
        &opts,
        "localhost",
        1,
        KeylogSink::Socket,
        Some(sink.clone()),
        None,
    )
    .unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut client = tokio_btls::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut client).connect().await.unwrap();
    let (captured, failure) = {
        let capture = sink.lock().unwrap();
        (
            capture.chain.clone(),
            capture.failure.map(|(error, depth)| (error.as_raw(), depth)),
        )
    };
    drop(client);
    let _ = server.await;
    (captured, failure)
}

/// #64：`getPeerCertificate(true)` 用**已验证链** —— 服务端只发叶证书时，node 也会用
/// 信任库把根补齐（实测：发叶/发全链 × rejectUnauthorized true/false 四组都是叶→根；
/// 信任库建不出链时才退回对端下发的链）。
#[tokio::test]
async fn verified_chain_includes_the_trust_store_root() {
    use btls::x509::X509;

    let leaf_der = X509::from_pem(LEAF_PEM.as_bytes()).unwrap().to_der().unwrap();
    let ca_der = X509::from_pem(CA_PEM.as_bytes()).unwrap().to_der().unwrap();

    let (verified, failure) = capture_verified_chain(Some(CA_PEM), true).await;
    assert_eq!(failure, None, "验证成功时不能留校验错误");
    let verified = verified.expect("验证成功时必须捕获已验证链");
    assert_eq!(verified.len(), 2, "叶 + 信任库根");
    assert_eq!(verified[0], leaf_der, "叶必须在第一位");
    assert_eq!(verified[1], ca_der, "第二位必须是信任库里的根（服务端没发它）");

    // node 实测：rejectUnauthorized:false 时只要链能建出来，detailed 依然带根。
    let (no_verify, failure) = capture_verified_chain(Some(CA_PEM), false).await;
    assert_eq!(failure, None);
    assert_eq!(no_verify.expect("rejectUnauthorized=false 也要补链"), verified);

    // 信任库建不出链 ⇒ 退回对端链（服务端只发叶 ⇒ 只剩叶）。node 同形。
    let (none, failure) = capture_verified_chain(None, false).await;
    assert!(none.is_none(), "未知 CA 时不能伪造已验证链，必须留给调用方退回对端链");
    assert_eq!(
        failure,
        Some((20, 0)),
        "BoringSSL 原始码应为 UNABLE_TO_GET_ISSUER_CERT_LOCALLY(20) 且失败在叶层(depth=0)"
    );

    // node/OpenSSL 的最终码会把「叶层 20」收敛成 21（实测 openssl s_client）；
    // 链上更高层的 20 保持原样。这条是 `authorizationError` / H2 错误码的共同判据。
    use rust_c_net::impersonate::{map_verify_failure, TlsCapture};
    let leaf_level = TlsCapture {
        chain: None,
        failure: Some((X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY, 0)),
        ..Default::default()
    };
    assert_eq!(
        map_verify_failure(&leaf_level),
        Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE")
    );
    let higher_level = TlsCapture {
        chain: None,
        failure: Some((X509VerifyError::UNABLE_TO_GET_ISSUER_CERT_LOCALLY, 1)),
        ..Default::default()
    };
    assert_eq!(
        map_verify_failure(&higher_level),
        Some("UNABLE_TO_GET_ISSUER_CERT_LOCALLY")
    );
}

/// 自定义 cert-verify 回调必须保持 BoringSSL 的失败语义：`rejectUnauthorized` 时校验
/// 失败仍要中止握手（回调返回 false），且失败码用 node 的最终码。否则「补链」会把
/// 本应失败的连接放行 —— 这是比链形状更严重的假绿。
#[tokio::test]
async fn rejected_verification_still_aborts_the_handshake() {
    use rust_c_net::impersonate::{map_verify_failure, KeylogSink, TlsCaptureSink};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};

    let (port, server) = spawn_leaf_server().await;
    let profile = parse_profile(PROFILE_JSON).unwrap();
    let opts = parse_options(None).unwrap(); // 默认 reject_unauthorized=true，且不带 ca
    let sink: TlsCaptureSink = Arc::new(Mutex::new(Default::default()));
    let ssl = build_ssl(
        &profile,
        &opts,
        "localhost",
        1,
        KeylogSink::Socket,
        Some(sink.clone()),
        None,
    )
    .unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut client = tokio_btls::SslStream::new(ssl, tcp).unwrap();
    assert!(
        Pin::new(&mut client).connect().await.is_err(),
        "校验失败必须中止握手，不能被自定义回调放行"
    );
    let capture = sink.lock().unwrap();
    assert_eq!(capture.chain, None, "失败的握手不能留下已验证链");
    assert_eq!(
        capture.failure.map(|(error, depth)| (error.as_raw(), depth)),
        Some((20, 0)),
        "失败点应在叶层，BoringSSL 原始码 20"
    );
    assert_eq!(
        map_verify_failure(&capture),
        Some("UNABLE_TO_VERIFY_LEAF_SIGNATURE"),
        "node 的最终码是 21（openssl s_client 先 20 后 21）"
    );
    drop(capture);
    drop(client);
    let _ = server.await;
}

/// T2 门禁：btls 的客户端会话复用必须跨上下文可用，且能经 DER 字节往返。
///
/// 我们的拓扑是每条连接 `build_ssl` 一个新上下文；JS 的 `getSession()/setSession()`
/// 还要经过字节往返。服务端同时用 `HandshakeKind::Resumed` 做独立对照，避免只信
/// 客户端的 `session_reused()` 自证。
///
/// 关键前提（实测踩过两次）：rustls 服务端默认 ticketer 是 `NeverProducesTickets`，
/// 必须显式装 `rustls::crypto::ring::Ticketer`；BoringSSL 客户端默认缓存模式是 SERVER，
/// 必须设 `SslSessionCacheMode::CLIENT`，否则 TLS1.3 票据既不回调也不入缓存。
#[tokio::test]
async fn session_reuse_works_across_contexts_and_der() {
    use btls::ssl::SslSession;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::pin::Pin;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut LEAF_PEM.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut LEAF_KEY.as_bytes()).unwrap().unwrap();
    let mut server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    server_config.send_tls13_tickets = 4;
    // rustls 的默认 ticketer 是 NeverProducesTickets ⇒ 不发票据、根本谈不上复用。
    server_config.ticketer = rustls::crypto::ring::Ticketer::new().unwrap();

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let resumed = Arc::new(AtomicUsize::new(0));
    let resumed_srv = resumed.clone();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
    let server = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else { break };
            let acceptor = acceptor.clone();
            let resumed = resumed_srv.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else { return };
                if stream.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed) {
                    resumed.fetch_add(1, Ordering::SeqCst);
                }
                let mut buf = [0u8; 1];
                if stream.read_exact(&mut buf).await.is_ok() {
                    let _ = stream.write_all(b"ok").await;
                    let _ = stream.flush().await;
                }
                // 保持连接，让 TLS1.3 的 NewSessionTicket 到达客户端
                let _ = stream.read(&mut buf).await;
            });
        }
    });

    async fn once(
        port: u16,
        session: Option<&SslSession>,
        via_der: bool,
    ) -> (bool, Option<SslSession>, bool) {
        let profile = parse_profile(PROFILE_JSON).unwrap();
        let mut opts = parse_options(None).unwrap();
        opts.ca = vec![CA_PEM.to_string()];
        let sink: rust_c_net::impersonate::TlsCaptureSink =
            Arc::new(Mutex::new(Default::default()));
        let sink_out = sink.clone();
        let mut ssl = build_ssl(
            &profile,
            &opts,
            "localhost",
            1,
            rust_c_net::impersonate::KeylogSink::Socket,
            Some(sink),
            None,
        )
        .unwrap();
        let mut injected = false;
        if let Some(sess) = session {
            let to_set = if via_der {
                let der = sess.to_der().unwrap();
                SslSession::from_bytes(&der, ssl.ssl_context()).unwrap()
            } else {
                sess.clone()
            };
            unsafe { ssl.set_session(&to_set) }.unwrap();
            injected = true;
        }
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
        Pin::new(&mut stream).connect().await.unwrap();
        stream.write_all(b"x").await.unwrap();
        let mut buf = [0u8; 2];
        let _ = stream.read_exact(&mut buf).await;
        let reused = stream.ssl().session_reused();
        // TLS1.3 票据可能在握手后才到；再等一小会儿让 SSL_read 处理完
        let mut extra = [0u8; 1];
        let _ = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            stream.read(&mut extra),
        )
        .await;
        let next = sink_out.lock().unwrap().session.clone();
        (reused, next, injected)
    }

    let (reused1, session1, _) = once(port, None, false).await;
    assert!(!reused1, "第一条连接不可能复用");
    let session1 = session1.expect("首次握手必须经 new-session 回调拿到 session");
    assert_eq!(
        session1.protocol_version(),
        btls::ssl::SslVersion::TLS1_3,
        "本判据针对 Chrome profile 默认的 TLS 1.3"
    );
    let der = session1.to_der().expect("session 必须可 DER 序列化");
    assert!(der.len() > 500, "session DER 太小，票据可能没到: {} bytes", der.len());

    let (reused_raw, _, injected_raw) = once(port, Some(&session1), false).await;
    assert!(injected_raw);
    assert!(reused_raw, "同一 SslSession 跨新上下文注入必须被接受并复用");

    let (reused_der, _, injected_der) = once(port, Some(&session1), true).await;
    assert!(injected_der);
    assert!(reused_der, "DER 往返后的 session 也必须能复用（JS getSession/setSession 的形态）");

    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(
        resumed.load(Ordering::SeqCst),
        2,
        "服务端必须独立看到两次 Resumed（客户端 session_reused 的自证不算）"
    );
    server.abort();
}

/// T3：impersonated 连接的 `exportKeyingMaterial` 必须与服务端导出**同一份字节**，
/// 且同一连接同一 label/context 确定、不同 label 不同。用 rustls 服务端做对照。
#[tokio::test]
async fn export_keying_material_matches_the_server() {
    use rust_c_net::impersonate::{KeylogSink, TlsCaptureSink};
    use rust_c_net::stream::{SharedBtlsStream, SharedProfileTls};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use std::pin::Pin;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const LABEL: &str = "EXPERIMENTAL-t3";
    const CONTEXT: &[u8] = b"t3-context";

    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut LEAF_PEM.as_bytes())
        .collect::<Result<_, _>>()
        .unwrap();
    let key: PrivateKeyDer<'static> =
        rustls_pemfile::private_key(&mut LEAF_KEY.as_bytes()).unwrap().unwrap();
    let config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(tcp).await.unwrap();
        let mut exported = [0u8; 32];
        stream
            .get_ref()
            .1
            .export_keying_material(&mut exported, LABEL.as_bytes(), Some(CONTEXT))
            .unwrap();
        stream.write_all(&exported).await.unwrap();
        stream.flush().await.unwrap();
    });

    let profile = parse_profile(PROFILE_JSON).unwrap();
    let mut opts = parse_options(None).unwrap();
    opts.ca = vec![CA_PEM.to_string()];
    let sink: TlsCaptureSink = Arc::new(Mutex::new(Default::default()));
    let ssl = build_ssl(
        &profile,
        &opts,
        "localhost",
        1,
        KeylogSink::Socket,
        Some(sink),
        None,
    )
    .unwrap();
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .unwrap();
    let mut stream = tokio_btls::SslStream::new(ssl, tcp).unwrap();
    Pin::new(&mut stream).connect().await.unwrap();
    let shared = SharedProfileTls::Direct(SharedBtlsStream::new(stream));

    let mut ours = [0u8; 32];
    shared
        .export_keying_material(&mut ours, LABEL, Some(CONTEXT))
        .expect("btls export_keying_material must succeed after the handshake");
    let mut again = [0u8; 32];
    shared
        .export_keying_material(&mut again, LABEL, Some(CONTEXT))
        .unwrap();
    assert_eq!(again, ours, "同一连接同一 label/context 必须确定");
    let mut other = [0u8; 32];
    shared
        .export_keying_material(&mut other, "other-label", Some(CONTEXT))
        .unwrap();
    assert_ne!(other, ours, "不同 label 必须导出不同字节");

    let mut from_server = [0u8; 32];
    let mut reader = shared.clone();
    reader.read_exact(&mut from_server).await.unwrap();
    assert_eq!(from_server, ours, "客户端与服务端必须导出同一份 keying material");
    server.abort();
}
