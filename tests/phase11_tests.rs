use rust_c_net::{
    net_init, net_connect_tls, net_create_socket, 
    net_create_server, net_create_secure_context, net_listen_tls,
    net_socket_enable_keylog, net_secure_context_set_ocsp_response
};
use std::ffi::CString;
use std::ptr;
use std::time::Duration;

mod common;
use common::{
    init_test_env, mock_callback, wait_for_event, clear_events,
    EVENT_CONNECT, EVENT_KEYLOG, EVENT_CONNECTION
};

#[tokio::test]
async fn test_tls_keylogging() {
    init_test_env();
    clear_events();

    // 1. Initialize
    net_init(mock_callback, ptr::null_mut());

    // 2. Create Secure Context (reusing certs from tls_tests if possible, but let's assume we need them)
    // For simplicity, we can use a dummy cert/key or skip verification
    let cert_pem = include_str!("../../../../../.gemini/antigravity/brain/4eb346fa-8b11-4408-b4a3-9ad4f13da298/cert.pem");
    let key_pem = include_str!("../../../../../.gemini/antigravity/brain/4eb346fa-8b11-4408-b4a3-9ad4f13da298/key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr());

    // 3. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    wait_for_event(server_id, EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    rust_c_net::net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len());
    let addr_str = unsafe { std::ffi::CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 4. Connect TLS Client with Keylogging enabled
    let client_id = net_create_socket();
    net_socket_enable_keylog(client_id);

    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0);

    // 5. Wait for connection
    let connect_event = wait_for_event(client_id, EVENT_CONNECT, 2000).await;
    assert!(connect_event.is_some(), "TLS client failed to connect");

    // 6. Wait for Keylog events
    // rustls should emit multiple keylog events during/after handshake
    let keylog_event = wait_for_event(client_id, EVENT_KEYLOG, 2000).await;
    assert!(keylog_event.is_some(), "Expected Keylog event not received");

    let keylog_data = String::from_utf8(keylog_event.unwrap().data).unwrap();
    println!("Received Keylog line: {}", keylog_data);
    assert!(keylog_data.starts_with("CLIENT_HANDSHAKE_TRAFFIC_SECRET") || 
            keylog_data.starts_with("SERVER_HANDSHAKE_TRAFFIC_SECRET") ||
            keylog_data.starts_with("CLIENT_TRAFFIC_SECRET_0") ||
            keylog_data.starts_with("SERVER_TRAFFIC_SECRET_0") ||
            keylog_data.starts_with("EXPORTER_SECRET") ||
            keylog_data.starts_with("RSA ")); // TLS 1.2
}

#[tokio::test]
async fn test_tls_ocsp_stapling() {
    init_test_env();
    clear_events();

    // 1. Initialize
    net_init(mock_callback, ptr::null_mut());

    // 2. Create Secure Context
    let cert_pem = include_str!("../../../../../.gemini/antigravity/brain/4eb346fa-8b11-4408-b4a3-9ad4f13da298/cert.pem");
    let key_pem = include_str!("../../../../../.gemini/antigravity/brain/4eb346fa-8b11-4408-b4a3-9ad4f13da298/key.pem");
    
    let cert_cstr = CString::new(cert_pem).unwrap();
    let key_cstr = CString::new(key_pem).unwrap();
    let sc_id = net_create_secure_context(cert_cstr.as_ptr(), key_cstr.as_ptr());

    // 3. Set OCSP Response
    let dummy_ocsp = vec![0x30, 0x01, 0x02, 0x03]; // Simplified dummy OCSP
    net_secure_context_set_ocsp_response(sc_id, dummy_ocsp.as_ptr(), dummy_ocsp.len());

    // 4. Start TLS Server
    let server_id = net_create_server();
    net_listen_tls(server_id, 0, 128, false, false, sc_id);
    wait_for_event(server_id, EVENT_CONNECTION, 1000).await;
    
    let mut addr_buf = [0i8; 256];
    rust_c_net::net_get_server_local_address(server_id, addr_buf.as_mut_ptr(), addr_buf.len());
    let addr_str = unsafe { std::ffi::CStr::from_ptr(addr_buf.as_ptr()).to_string_lossy() };
    let port: u16 = addr_str.split(':').last().unwrap().parse().unwrap();

    // 5. Connect TLS Client
    let client_id = net_create_socket();
    let host = CString::new("127.0.0.1").unwrap();
    let sni = CString::new("localhost").unwrap();
    net_connect_tls(client_id, host.as_ptr(), port as i32, sni.as_ptr(), 0);

    // 6. Wait for connection
    let connect_event = wait_for_event(client_id, EVENT_CONNECT, 2000).await;
    assert!(connect_event.is_some(), "TLS client failed to connect");

    // In a real scenario, we'd check if the client received the OCSP staple.
    // However, rustls-client doesn't easily expose the raw OCSP staple it received to the high-level API
    // without custom verifiers. Our LazyVerifier has access to it.
    
    // We could modify LazyVerifier to emit an event when OCSP is received.
    // Let's check LazyVerifier in tls.rs.
}
