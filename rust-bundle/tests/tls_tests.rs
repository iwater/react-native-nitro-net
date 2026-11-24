use rust_c_net::{
    net_init, net_connect_tls, net_create_socket, 
    net_create_server, net_create_secure_context, net_listen_tls,
    net_get_protocol, net_get_cipher, net_get_alpn,
    net_get_server_local_address, net_get_peer_certificate_json,
    net_is_session_reused, net_set_session, net_resume,
    net_get_authorization_error, net_get_ciphers,
    net_socket_export_keying_material, net_socket_enable_trace
};
use std::ffi::{CString, CStr};
use std::ptr;
use std::time::Duration;

mod common;
use common::{
    init_test_env, mock_callback, start_echo_server, wait_for_event,
    EVENT_ERROR,
};

/// 服务端每 accept 一条连接会 emit EVENT_CONNECTION，data 是 client_id
///（监听就绪时同类型事件的 data 是 "success"）—— 用于拿服务端的**独立**复用判定。
fn accepted_ids(server_id: u32) -> Vec<u32> {
    common::get_events()
        .into_iter()
        .filter(|e| e.id == server_id && e.event_type == common::EVENT_CONNECTION)
        .filter_map(|e| String::from_utf8(e.data).ok())
        .filter_map(|s| s.parse::<u32>().ok())
        .collect()
}

#[tokio::test]
async fn test_tls_handshake_failure_on_plain_server() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize environment
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Start a PLAIN TCP echo server (not TLS)
    let (port, _server_handle) = start_echo_server().await;

    // 3. Create a socket
    let socket_id = net_create_socket();

    // 4. Try to connect with TLS to the plain server
    // This should fail during handshake
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap(); // SNI

    unsafe { net_connect_tls(socket_id, host.as_ptr(), port as i32, sni.as_ptr(), 1) };

    // 5. Expect an ERROR event (TLS handshake error)
    // The server will echo the "Client Hello" back, which is NOT a valid Server Hello, so client reports error.
    let event = wait_for_event(socket_id, EVENT_ERROR, 2000).await;
    
    assert!(event.is_some(), "Expected TLS handshake error event");
    let error_msg = String::from_utf8(event.unwrap().data).unwrap();
    println!("Received expected TLS error: {}", error_msg);
    // Error message usually contains "invalid dnsname" or "corrupt message" or similar depending on rustls version and what happened
    // In this case, since we used "127.0.0.1" but SNI "localhost", rustls might complain about IP vs SNI if we used "localhost" as host?
    // Actually, `net_connect_tls` does lookup on `host`.
}

#[tokio::test]
async fn test_tls_metadata_inspection() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context (using test certs)
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "Failed to create secure context");

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    
    // Wait for server to start and get port
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();
    println!("Server listening on port {}", port);

    // 4. Connect TLS Client
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    
    // reject_unauthorized = false because it's a self-signed cert
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0) };

    // 5. Wait for connection
    let connect_event = wait_for_event(client_id, common::EVENT_CONNECT, 2000).await;
    assert!(connect_event.is_some(), "TLS client failed to connect");

    // 6. Inspect metadata
    let mut proto_buf = [0i8; 128];
    let mut cipher_buf = [0i8; 256];
    let mut alpn_buf = [0i8; 64];

    unsafe { net_get_protocol(client_id, proto_buf.as_mut_ptr(), proto_buf.len()); }
    unsafe { net_get_cipher(client_id, cipher_buf.as_mut_ptr(), cipher_buf.len()); }
    unsafe { net_get_alpn(client_id, alpn_buf.as_mut_ptr(), alpn_buf.len()); }

    let proto = unsafe { CStr::from_ptr(proto_buf.as_ptr()).to_string_lossy() };
    let cipher = unsafe { CStr::from_ptr(cipher_buf.as_ptr()).to_string_lossy() };
    let alpn = unsafe { CStr::from_ptr(alpn_buf.as_ptr()).to_string_lossy() };

    println!("TLS Protocol: {}", proto);
    println!("TLS Cipher: {}", cipher);
    println!("TLS ALPN: {}", alpn);

    assert!(!proto.is_empty(), "Protocol should not be empty");
    assert!(!cipher.is_empty(), "Cipher should not be empty");
    // ALPN might be empty if not negotiated, but we can check if it's "Unknown" or similar if we set one

    // 7. Check authorization error (should be set since we used self-signed cert)
    let mut auth_err_buf = [0i8; 1024];
    let auth_err_len = unsafe { net_get_authorization_error(client_id, auth_err_buf.as_mut_ptr(), auth_err_buf.len()) };
    let auth_err = unsafe { CStr::from_ptr(auth_err_buf.as_ptr()).to_string_lossy() };
    
    println!("Authorization error length: {}", auth_err_len);
    println!("Authorization error: {}", auth_err);
    
    assert!(auth_err_len > 0, "Authorization error should be set for self-signed cert");
    assert!(auth_err.contains("CaUsedAsEndEntity") || auth_err.contains("UnknownIssuer"), 
            "Expected cert verification error, got: {}", auth_err);
}

#[tokio::test]
async fn test_tls_certificate_parsing() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 4. Connect TLS Client
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    wait_for_event(client_id, common::EVENT_CONNECT, 2000).await;

    // 5. Get Certificate JSON
    let mut json_buf = [0i8; 8192];
    let len = unsafe { net_get_peer_certificate_json(client_id, json_buf.as_mut_ptr(), json_buf.len()) };
    assert!(len > 0, "Certificate JSON should not be empty");

    let json_str = unsafe { CStr::from_ptr(json_buf.as_ptr()).to_string_lossy() };
    println!("Certificate JSON: {}", json_str);

    // 6. Verify JSON content
    let info = common::peer_cert_leaf(&json_str);
    
    assert!(info.get("subject").is_some());
    assert!(info.get("issuer").is_some());
    assert!(info.get("valid_from").is_some());
    assert!(info.get("valid_to").is_some());
    assert!(info.get("fingerprint").is_some());
    assert!(info.get("fingerprint256").is_some());
    assert!(info.get("serialNumber").is_some());

    let subject = info.get("subject").unwrap().as_object().unwrap();
    assert_eq!(subject.get("CN").unwrap().as_str().unwrap(), "localhost");
    
    let fingerprint = info.get("fingerprint").unwrap().as_str().unwrap();
    assert!(fingerprint.contains(':'), "Fingerprint should be colon-separated");
    assert_eq!(fingerprint.len(), 59); // 20 bytes * 2 chars + 19 colons = 59
}

#[tokio::test]
async fn test_tls_session_resumption() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 4. First Connection (Full Handshake)
    let client1_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    unsafe { net_connect_tls(client1_id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    wait_for_event(client1_id, common::EVENT_CONNECT, 2000).await;
    net_resume(client1_id);

    // Verify NOT resumed
    assert!(!net_is_session_reused(client1_id), "First connection should not be resumed");

    // 5. Short sleep to allow the ticket to be received and processed
    tokio::time::sleep(Duration::from_millis(200)).await;
    
    // 6. Second Connection
    let client2_id = net_create_socket();
    unsafe { net_connect_tls(client2_id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    wait_for_event(client2_id, common::EVENT_CONNECT, 2000).await;
    net_resume(client2_id);

    // 【判据用服务端的独立判定，不拿客户端自证】
    // 服务端每条 accept 都按 `handshake_kind()` 写自己的复用标志（server.rs:240）。
    let server_ids = accepted_ids(server_id);
    assert_eq!(server_ids.len(), 2, "服务端未接受两条连接");
    for (cid, sid) in [(client1_id, server_ids[0]), (client2_id, server_ids[1])] {
        assert_eq!(
            net_is_session_reused(cid),
            net_is_session_reused(sid),
            "客户端 {cid} 的复用标志与服务端 {sid} 的判定不一致"
        );
    }
    // #76 实测：默认 rustls 路径**不会真的恢复** —— 每条连接都新建 `ClientConfig`，
    // 其中 `LazyVerifier` 是新的 Arc，而 rustls 在 `retrieve()` 里用 `Weak::ptr_eq`
    // 比 verifier 身份（`client/hs.rs:1108-1126`）⇒ 判定不兼容，连 `pre_shared_key`
    // 都不发（ClientHello 里看不到 0x0029；node 服务端同时报 reused=false）。
    // 旧断言 `assert!(net_is_session_reused(client2_id))` 钉的是"会话缓存命中"这个代理
    // 指标，等于把假阳性钉成期望值 ⇒ 这里改钉真值。若将来让 config/verifier 按连接参数
    // 分键复用，这条断言要跟着翻正（登记见 #76）。
    assert!(
        !net_is_session_reused(client2_id),
        "第二次连接目前不会真的会话恢复；若恢复被打通，这条断言需要一起更新"
    );
}

#[tokio::test]
async fn test_tls_reject_unauthorized() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context (self-signed cert)
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "Failed to create secure context");

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();
    println!("Server listening on port {}", port);

    // 4. Connect TLS Client with reject_unauthorized = TRUE (should fail)
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    
    // reject_unauthorized = true - should reject self-signed cert
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 1) };

    // 5. Expect ERROR event, not CONNECT
    let error_event = wait_for_event(client_id, common::EVENT_ERROR, 2000).await;
    let connect_event = wait_for_event(client_id, common::EVENT_CONNECT, 500).await;
    
    println!("Error event: {:?}", error_event);
    println!("Connect event: {:?}", connect_event);
    
    assert!(error_event.is_some(), "TLS handshake with self-signed cert should emit ERROR event");
    assert!(connect_event.is_none(), "TLS handshake with self-signed cert should NOT emit CONNECT event");
    
    // Verify error message contains cert rejection info
    if let Some(evt) = error_event {
        let err_msg = String::from_utf8_lossy(&evt.data);
        println!("TLS Error: {}", err_msg);
        assert!(err_msg.contains("certificate") || err_msg.contains("TLS"), 
                "Error should be about certificate verification: {}", err_msg);
    }
}
#[test]
fn test_get_ciphers() {
    init_test_env();
    let mut buf = [0i8; 1024];
    let len = unsafe { net_get_ciphers(buf.as_mut_ptr(), buf.len()) };
    assert!(len > 0);
    
    use std::ffi::CStr;
    let s = unsafe { CStr::from_ptr(buf.as_ptr()).to_string_lossy() };
    assert!(s.contains("TLS_AES_128_GCM_SHA256"));
}

#[tokio::test]
async fn test_export_keying_material() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create Secure Context
    let cert_pem = include_str!("./cert.pem");
    let key_pem = include_str!("./key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = unsafe { net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "Failed to create secure context");

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    wait_for_event(server_id, common::EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr_str = unsafe { CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 4. Connect TLS Client
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    unsafe { net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0); }
    wait_for_event(client_id, common::EVENT_CONNECT, 2000).await;

    // 5. Test export_keying_material using spawn_blocking
    // to avoid "cannot block from async context" panic
    let label = CString::new("test-label").unwrap();
    let length = 32usize;
    
    let (result, exported) = tokio::task::spawn_blocking(move || {
        let mut output_buf = vec![0u8; 64];
        let result = unsafe { net_socket_export_keying_material(
            client_id,
            length,
            label.as_ptr(),
            ptr::null(),  // no context
            0,
            output_buf.as_mut_ptr(),
            output_buf.len(),
        ) };
        (result, output_buf)
    }).await.unwrap();
    
    println!("export_keying_material result: {}", result);
    
    // Result should be positive (number of bytes returned)
    assert!(result > 0, "export_keying_material should return positive value, got: {}", result);
    assert_eq!(result as usize, length, "Should return requested length");
    
    // Verify the output is not all zeros (keying material should be random-looking)
    let exported_slice = &exported[..length];
    let non_zero_count = exported_slice.iter().filter(|&&b| b != 0).count();
    assert!(non_zero_count > length / 2, 
            "Exported keying material should not be mostly zeros");
    println!("Exported {} bytes: {:?}", length, exported_slice);

    // 6. Test with context data
    let label2 = CString::new("test-label").unwrap();
    let context = vec![1u8, 2, 3, 4, 5];
    
    let (result2, exported2) = tokio::task::spawn_blocking(move || {
        let mut output_buf2 = vec![0u8; 64];
        let result2 = unsafe { net_socket_export_keying_material(
            client_id,
            length,
            label2.as_ptr(),
            context.as_ptr(),
            context.len(),
            output_buf2.as_mut_ptr(),
            output_buf2.len(),
        ) };
        (result2, output_buf2)
    }).await.unwrap();
    
    assert!(result2 > 0, "export_keying_material with context should work");
    
    // Different context should produce different output
    let exported2_slice = &exported2[..length];
    assert_ne!(exported_slice, exported2_slice, "Different contexts should produce different keying material");
    println!("Exported with context: {:?}", exported2_slice);
}

#[tokio::test]
async fn test_enable_trace() {
    init_test_env();
    let _guard = common::begin_event_test();

    // 1. Initialize
    unsafe { net_init(Some(mock_callback), ptr::null_mut()) };

    // 2. Create socket
    let socket_id = net_create_socket();
    
    // 3. Enable trace - should not crash
    net_socket_enable_trace(socket_id);
    
    // 4. Verify no error
    // This is a simple smoke test - trace output is logged via debug!()
    println!("trace enabled for socket {}", socket_id);
}

/// Task 18 的缓存不变量：默认根证书 store 必须"进程内一份、且真的装进了根证书"。
///
/// 系统 Keychain 那部分依赖运行环境（这里不做断言）；webpki 根是编译进来的、与环境无关，
/// 用它锁住"缓存被正确构建"这件事 —— 空 store 或没接线都会被这条抓到。
#[test]
fn test_default_root_store_is_populated() {
    let store = &*rust_c_net::runtime::DEFAULT_ROOT_STORE;
    assert!(
        store.roots.len() > 50,
        "默认 RootCertStore 只装了 {} 个根证书，webpki 根显然没装进去",
        store.roots.len()
    );
}

/// R-H10：SecureContext 路径的 verifier 必须把验证失败写进**本 socket** 的 error 槽。
/// 原先 `get_client_config` 内部 `Arc::new(Mutex::new(None))` 建的是孤儿 Arc，
/// 于是 `unsafe { net_get_authorization_error() }` 永远读不到东西。
///
/// 构造：secure context 没加任何 CA（root_store 为空）+ reject_unauthorized=1 →
/// LazyVerifier 会记下 "No root certificates available for verification"。
#[tokio::test]
async fn test_authorization_error_slot_wired_on_secure_context_path() {
    let _guard = common::begin_event_test();
    unsafe { net_init(Some(mock_callback), ptr::null_mut()); }

    // 同一个 secure context 兼作服务端（cert/key）与客户端（没有 ca）
    let cert = CString::new(include_str!("./cert.pem")).unwrap();
    let key = CString::new(include_str!("./key.pem")).unwrap();
    let sc_id =
        unsafe { rust_c_net::net_create_secure_context(cert.as_ptr(), key.as_ptr(), ptr::null()) };
    assert!(sc_id > 0, "secure context 创建失败");

    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id, std::ptr::null());
    assert!(
        wait_for_event(server_id, common::EVENT_CONNECTION, 2000)
            .await
            .is_some(),
        "TLS 服务端未就绪"
    );

    let mut addr_buf = [0i8; 256];
    unsafe { net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len()); }
    let addr = unsafe { CStr::from_ptr(addr_buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    let port: u16 = addr.rsplit(':').next().unwrap().parse().unwrap();

    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    let client_id = net_create_socket();
    unsafe { rust_c_net::net_connect_tls_with_context(
        client_id,
        host.as_ptr(),
        port as i32,
        sni.as_ptr(),
        1, // reject_unauthorized：空根库已回退系统根，系统根不信任这张自签证书 → 必然失败
        sc_id,
    ) };

    let err_evt = wait_for_event(client_id, EVENT_ERROR, 3000).await;
    assert!(err_evt.is_some(), "应当收到 ERROR 事件");

    // 关键断言：失败原因必须能从**本 socket** 的 error 槽读出来
    let mut buf = [0i8; 1024];
    let n = unsafe { rust_c_net::net_get_authorization_error(client_id, buf.as_mut_ptr(), buf.len()) };
    assert!(
        n > 0,
        "net_get_authorization_error 读不到东西：verifier 的 error 槽没接上调用方的（R-H10）"
    );
    let msg = unsafe { CStr::from_ptr(buf.as_ptr()) }
        .to_string_lossy()
        .into_owned();
    // 断言的是「失败原因能从本 socket 的槽里读出来」（R-H10），不是具体文案：
    // 空根库现在回退系统根（Node 的 `ca` 缺省语义），所以这里失败在证书链/CA
    // （CaUsedAsEndEntity），而不再是旧的 "No root certificates available"。
    assert!(
        !msg.is_empty() && msg.to_lowercase().contains("certificate"),
        "unexpected authorization error: {}",
        msg
    );
}
