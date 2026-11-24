//! 默认 feature（未编译 impersonate）时 H2 ABI 的行为。

#![cfg(not(feature = "impersonate"))]

#[test]
fn h2_is_reported_unavailable() {
    assert!(!rust_c_net::net_http2_available());
    assert_eq!(rust_c_net::net_create_http2_session(), 0);
}
