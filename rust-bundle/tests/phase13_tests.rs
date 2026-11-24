use rust_c_net::{
    net_init, net_create_socket, net_create_server, net_create_secure_context,
    net_get_ephemeral_key_info, net_get_shared_sigalgs, net_get_peer_certificate_json,
    net_connect_tls, net_listen_tls, net_get_server_local_address,
    net_close
};
use std::ffi::CString;
use std::ptr;

#[cfg(unix)]
use rust_c_net::{net_connect_unix_tls, net_listen_unix};

mod common;
use common::{
    init_test_env, mock_callback, wait_for_event, clear_events,
    EVENT_CONNECT
};

// Test certificates from elsewhere in the project or common ones
const TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCRLXaNwyYFxD7a
XkKeCykfP5eFnndDGOecY0g7YjyORLyzXQPGlfpakRGGQjFVBHJgZv2bDO54R0/Z
pLw23x9jFq0Fn6WI2f5Epn/ERDnAYyYye3WFJ3Q/HsjbOwnu96lx1zNN2Ehigqb8
ET5iBj74V5dimMkjjxrGdRACark3ekyfVlB5OKf5usKuFQPmyfVtprNtaIKGcWKi
4I5TxRV+MUJGwf+qo+s7KJLGVH7ODHQCn+QV7SmKbYxrMIRmBou0+R8yroYVRtqc
z1G53N4VOVJkycjBcrv8b+Do9v9Bzt/hII4A9WQTXN8HlVmcSpK2j68QqH4aD5bu
7mq1lHL3AgMBAAECggEANMXQ9aE9nhUDP//JuYeXECvemYzMD5DrCHcyl5uTJago
7A5gw/xawDdBpotDQYNXTGHDyGv/96r8hMIUROIAl9VzWbr5wnBztGLNyPt//sZL
6UflpVx9LkCzhLXGW56dcqtmk+KOFXkm2DQweBOLKl00w3uEii+H7SI6ipZe86Iu
LKoSfsoW9SQgpNF46TkcQkFSVaougtBmA5ZC2vybR5oBbfb91WNB6joUZ7Sl1ORE
hvc3oQCRIvP58Dl4OM6rrpXRriklMx6uXVaos8Zg/HG4s8eilsKa17qeJaXF4myv
Lp1y7tLBAKCxXNqOq7n1nEApn2LWRKJbl4r7T7kXeQKBgQDFM7wpxEPd1hbBqoW7
CEU3IbtjoihfeHV2zjCGlFmZGd+lC7VIRDhcHlH3bsRpoyU2ZKKOivh/qLDEqTnA
05MyZvhMz0aE/qiRnYSPVEo42+Hn8vR/1sT4IYVHIi4YlCKOCVrsX2xOFXoxKrAQ
edTlyGkdrjitEVcH52M+j48qFQKBgQC8dr42ePzaDSuF5gSXCc2H8JVZSGGWSzyd
DXoR/GXiaVAGAPElAR4OZJE+8LELnpI/KXwu7iuxI/Pas1hXxBvOrfr5I2fL1Cf0
5kO4aL30OtlalsukS7Za9e08GfsDqzTJTVCXeSJbV3+7GJGPAGNqIaMEiulmSjBn
ztTOF7ln2wKBgCplpwyrv5OQFbBpgvrlGkxyGiGfmWJ9OXPjfJdSibja0TRgwgbZ
c+yKMEEsNVoo0zVQiYpv4mE/2VFOuLX2Ru1NKhEJdzXcsk0sOnW+P37d90GxAFQD
zrEyM79JX/O01YEIDd5H3bcj8vNjJBtGtjj4z3CsJk8/LSDr5HBs2PDJAoGAfban
gyaJY9pNIfAhN67uTrOIrBnAHsTpFcobl0vJmpGtM5QFRy3LosYqrNVZA+sumrtN
fvCYbH0S+NuRHlpOQjuDohSf9DL8xDulCKm1q+hlfCwCgwGODnblXKXn7raRa4YL
MD85T7y6E098KOuVZQIy/6C5t+XdDCHHigIBRukCgYEAm3841yMFExOObQJ3DA4M
uEJQEypuSRaROOFmjZBurK59Uup2ChjEOvIh1uCl9PJmQI/0baNV5SWj1Rv1lqLr
yec2Iozk3Y747mzqDFuWp6N7sjnZZFGA9zOw9r4YRUMPyH2JHTKXh2KoqBeaO20O
ZyjcrUZudd1lJKu3jt7mFrs=
-----END PRIVATE KEY-----";

const TEST_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIDCTCCAfGgAwIBAgIUE8IKnOWp61rCTEDOmcc1TwM/1eswDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI1MTIyNzE4MjQyM1oXDTI2MTIy
NzE4MjQyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAkS12jcMmBcQ+2l5CngspHz+XhZ53QxjnnGNIO2I8jkS8
s10DxpX6WpERhkIxVQRyYGb9mwzueEdP2aS8Nt8fYxatBZ+liNn+RKZ/xEQ5wGMm
Mnt1hSd0Px7I2zsJ7vepcdczTdhIYoKm/BE+YgY++FeXYpjJI48axnUQAmq5N3pM
n1ZQeTin+brCrhUD5sn1baazbWiChnFiouCOU8UVfjFCRsH/qqPrOyiSxlR+zgx0
Ap/kFe0pim2MazCEZgaLtPkfMq6GFUbanM9RudzeFTlSZMnIwXK7/G/g6Pb/Qc7f
4SCOAPVkE1zfB5VZnEqSto+vEKh+Gg+W7u5qtZRy9wIDAQABo1MwUTAdBgNVHQ4E
FgQUlgM8+M2L8e9/oSaPZnK+uAPPBvkwHwYDVR0jBBgwFoAUlgM8+M2L8e9/oSaP
ZnK+uAPPBvkwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEALQT7
i8yxjWfB5GLWBDdoXRu8X/y2HV6vGQZc/Xp/ccohn6NMBNI34bYd9qegAlUeUSIR
Bqw2aoHvVVfpmM1nhzDelqPhG8dexNDZgJbTOcuzQpWiAidoNZ/mv8N6ezsmaxah
AJNpxq6Sv4yPSc/DEHIz2qBMtSbONgLEww4MR08geITroYs9g9s7iII6B9xI0otl
KQOFvJbFsalLetsivqI22inlx6ZOnU96BAedkglHrzyq+rp2am1bVTvn5XNkUDMt
Yuj5Wn8Q6ChTN5hj90Hqemv4AhBpuzMe8c8JjCDrj0CAMXC7Os9U0dfdphCwzLz7
RRCrVoDSEjzqDxfejQ==
-----END CERTIFICATE-----";

#[cfg(unix)]
#[tokio::test]
async fn test_unix_tls_connection() {
    init_test_env();
    clear_events();
    unsafe { net_init(Some(mock_callback), ptr::null_mut()); }

    let socket_path = format!("/tmp/rust_c_net_tls_{}_{}.sock", std::process::id(), rand::random::<u32>());
    if std::path::Path::new(&socket_path).exists() {
        let _ = std::fs::remove_file(&socket_path);
    }

    // 1. Create Secure Context
    let cert_cstr = CString::new(TEST_CERT).unwrap();
    let key_cstr = CString::new(TEST_KEY).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };

    // 2. Start Unix TLS Server (Manual for test purposes)
    use tokio::net::UnixListener;
    use tokio_rustls::TlsAcceptor;
    
    let listener = UnixListener::bind(&socket_path).unwrap();
    let sc = rust_c_net::runtime::SECURE_CONTEXT_MAP.get(&sc_id).unwrap();
    let server_config = sc.get_server_config().unwrap();
    let acceptor = TlsAcceptor::from(server_config);

    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            if let Ok(mut tls_stream) = acceptor.accept(stream).await {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                if let Ok(n) = tls_stream.read(&mut buf).await {
                    let _ = tls_stream.write_all(&buf[..n]).await;
                }
            }
        }
    });

    // 3. Connect Client via FFI
    let client_id = net_create_socket();
    let path_cstr = CString::new(socket_path.clone()).unwrap();
    let host_cstr = CString::new("localhost").unwrap();
    unsafe { net_connect_unix_tls(client_id, path_cstr.as_ptr(), host_cstr.as_ptr(), 0); }

    // 4. Verification
    let connect_evt = wait_for_event(client_id, EVENT_CONNECT, 2000).await;
    assert!(connect_evt.is_some(), "Unix TLS connection failed");

    // 5. Advanced Inspection
    use std::ffi::CStr;
    let mut ephemeral_buf = [0i8; 256];
    let len = unsafe { net_get_ephemeral_key_info(client_id, ephemeral_buf.as_mut_ptr(), ephemeral_buf.len()) };
    let ephemeral_str = unsafe { CStr::from_ptr(ephemeral_buf.as_ptr()).to_string_lossy() };
    println!("Ephemeral Key Info: {}", ephemeral_str);
    assert!(ephemeral_str.contains("\"type\":\"ECDH\""), "ephemeral 必须是 node 形状: {ephemeral_str}");

    let mut sigalgs_buf = [0i8; 1024];
    let len2 = unsafe { net_get_shared_sigalgs(client_id, sigalgs_buf.as_mut_ptr(), sigalgs_buf.len()) };
    let sigalgs_str = unsafe { CStr::from_ptr(sigalgs_buf.as_ptr()).to_string_lossy() };
    println!("Shared Sigalgs: {}", sigalgs_str);
    // T3：node 客户端实测 `getSharedSigalgs()` 返回 []（OpenSSL 的共享 sigalgs 仅服务端有值）
    assert_eq!(sigalgs_str, "[]", "客户端 shared sigalgs 应为空数组");
    let _ = (len, len2);

    // #73：Unix TLS 这条路径以前**什么都不写**（`record_client_tls_metadata` 只在 TCP 路径调），
    // 于是 JS 侧 `getPeerCertificate()` 在 Unix 连接上恒为空对象。现在两条路径共用同一份写入，
    // 这一格就是把"元数据到底有没有落到这条 socket 上"钉在原生层（设备端 R32 是另一条判据）。
    // 注意：这里 `reject_unauthorized=0` ⇒ 已验证链**不会**被记录（#75 边界②），
    // 所以断言只看"叶证书在不在"，不看链长。
    let mut cert_buf = [0i8; 8192];
    let cert_len = unsafe {
        net_get_peer_certificate_json(client_id, cert_buf.as_mut_ptr(), cert_buf.len())
    };
    let cert_json = unsafe { CStr::from_ptr(cert_buf.as_ptr()).to_string_lossy().into_owned() };
    println!("Unix TLS Peer Cert JSON len={}: {}", cert_len, cert_json);
    assert!(
        cert_len > 0 && cert_json.starts_with('['),
        "Unix TLS 必须写对端证书元数据（改动前这里是空）: len={cert_len}"
    );
    let leaf = common::peer_cert_leaf(&cert_json);
    assert_eq!(
        leaf.get("subject").and_then(|s| s.get("CN")).and_then(|v| v.as_str()),
        Some("localhost"),
        "Unix TLS 的叶证书 subject.CN 应为 localhost，实际: {leaf}"
    );
    // #77：这张测试证书**没有 SAN 扩展** ⇒ node 的 `subjectaltname` 键整个不出现
    // （实测 v22：无 SAN 的证书 14 个键、`'subjectaltname' in cert === false`）。
    assert!(
        leaf.get("subjectaltname").is_none(),
        "无 SAN 的证书不应出现 subjectaltname 键（node 形状），实际: {leaf}"
    );

    net_close(client_id);
    let _ = std::fs::remove_file(&socket_path);
}

/// **TCP 路径**的 `ephemeral_key_info` / `shared_sigalgs` 检查。
///
/// 以前这条用例连 `google.com:443`，实测 10 次挂 2 次（DNS / 连接超时）而被 `#[ignore]`
/// —— 后果不是"少跑一条"，而是 **TCP 路径的检查在默认运行里根本没跑**：
/// 默认只有 `test_unix_tls_connection` 在兜，而那是 unix socket 路径。
/// 现在改成本地自签 TLS server，不再依赖公网。
///
/// 起 server 的模式照抄 `tls_tests.rs::test_tls_metadata_inspection`：
/// `net_create_server` + `net_listen_tls(port = 0)`，再从
/// `net_get_server_local_address` 取实际端口。
#[tokio::test]
async fn test_advanced_inspection_tcp() {
    init_test_env();
    clear_events();
    unsafe { net_init(Some(mock_callback), ptr::null_mut()); }

    // 1. 本地自签 TLS server（复用 tests/cert.pem / key.pem fixture）
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "Failed to create secure context");

    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();
    println!("Local TLS server listening on {}", addr_str);

    // 2. 客户端连本地。自签证书 → reject_unauthorized = 0
    let id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();

    unsafe { net_connect_tls(id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }

    let connect_evt = wait_for_event(id, EVENT_CONNECT, 5000).await;
    assert!(connect_evt.is_some(), "Failed to connect to local TLS server");

    // 3. Test getters
    use std::ffi::CStr;
    let mut buf = [0i8; 256];
    unsafe { net_get_ephemeral_key_info(id, buf.as_mut_ptr(), buf.len()); }
    let ephemeral = unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy() };
    println!("Ephemeral Key Info: {}", ephemeral);

    let mut buf2 = [0i8; 1024];
    unsafe { net_get_shared_sigalgs(id, buf2.as_mut_ptr(), buf2.len()); }
    let sigalgs = unsafe { CStr::from_ptr(buf2.as_ptr()).to_string_lossy() };
    println!("Shared Sigalgs: {}", sigalgs);

    // —— 断言 ——
    // 公网版原本只断言 `sigalgs` 非空（`ephemeral` 只 println）。这里补上 ephemeral 的
    // 非空断言：R4 的目的就是让 **TCP 路径**的这两个 getter 在默认运行里真被检查到，
    // 只钉一个等于另一半仍然没覆盖。都只钉"非空"而不钉具体值：X25519 / 套件名取决于
    // rustls 的默认 provider，钉死具体字符串会在升级时变成噪声失败。
    //
    // T3（2026-10-23）：
    // - ephemeral 改成 node 的 `{type:'ECDH', name, size}` JSON 形状（此前是裸组名）；
    // - sigalgs 改成 node 客户端的实测值 `[]`（此前填的是协商套件名，语义是错的）。
    assert!(ephemeral.contains("\"type\":\"ECDH\""), "ephemeral 必须是 node 形状: {ephemeral}");
    assert!(ephemeral.contains("\"size\":"), "ephemeral 必须带 size: {ephemeral}");
    assert_eq!(sigalgs, "[]", "客户端 shared sigalgs 与 node 一样是空数组");

    net_close(id);
}
